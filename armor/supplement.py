"""Validate user-provided observations. This format provides no authentication."""
import json
import time

from armor.rules import DIAGNOSTICS

SOURCES = {"boot", "disk", "audit"}


def parse(text, machine):
    data = json.loads(text)
    if not isinstance(data, dict) or set(data) != SOURCES | {"issues", "machine", "timestamp"}:
        raise ValueError
    if not isinstance(data["machine"], str) or data["machine"].casefold() != machine.casefold():
        raise ValueError
    if type(data["timestamp"]) is not int or not -5 <= time.time() - data["timestamp"] <= 300:
        raise ValueError
    issues = data["issues"]
    if not isinstance(issues, dict) or not set(issues) <= SOURCES:
        raise ValueError
    if any(not isinstance(v, str) or v not in DIAGNOSTICS for v in issues.values()):
        raise ValueError
    if data["boot"] is not None and type(data["boot"]) is not bool:
        raise ValueError
    audit = data["audit"]
    if audit is not None and (type(audit) is not int or audit not in range(4)):
        raise ValueError
    disk = data["disk"]
    if disk is not None:
        if not isinstance(disk, dict) or set(disk) != {"Volume", "Protection"}:
            raise ValueError
        if any(not isinstance(v, str) or len(v) > 48 for v in disk.values()):
            raise ValueError
    return data


def merge(facts, data):
    """Fill gaps only. A pasted value cannot replace a successful local read."""
    result = dict(facts, issues=dict(facts.get("issues", {})))
    used = []
    for key in sorted(SOURCES):
        if facts.get(key) is None and data[key] is not None:
            result[key] = data[key]
            result["issues"].pop(key, None)
            used.append({"boot": "Secure Boot", "disk": "BitLocker", "audit": "Audit Logon"}[key])
        elif facts.get(key) is None and key in data["issues"]:
            result["issues"][key] = data["issues"][key]
    return result, used
