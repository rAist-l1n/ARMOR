"""Local adapters. No request data ever enters a command."""
import ctypes
import json
import os
from pathlib import Path
import subprocess


def elevated():
    if os.name != "nt":
        return False
    return bool(ctypes.WinDLL("shell32.dll", winmode=0x800).IsUserAnAdmin())


def password_policy():
    # USER_MODALS_INFO_0 contains five DWORDs. Avoid localized net accounts text.
    api = ctypes.WinDLL("Netapi32.dll", winmode=0x800)
    buffer = ctypes.c_void_p()
    status = api.NetUserModalsGet(None, 0, ctypes.byref(buffer))
    if status == 5:
        raise PermissionError
    if status or not buffer.value:
        return None
    try:
        fields = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_uint32))
        return {"Minimum length": fields[0], "History": fields[4]}
    finally:
        api.NetApiBufferFree(buffer)


def collect():
    if os.name != "nt":
        raise RuntimeError("Live collection requires Windows. Try --demo.")
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = Path(__file__).with_name("collect.ps1")
    try:
        run = subprocess.run(
            [str(exe), "-NoProfile", "-NonInteractive", "-File", str(script)],
            capture_output=True, timeout=60, check=True)
        facts = json.loads(run.stdout.decode("utf-8-sig"))
        if not isinstance(facts, dict):
            raise ValueError
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("PowerShell timed out after 60 seconds.") from error
    except subprocess.CalledProcessError as error:
        if b"PSSecurityException" in (error.stderr or b""):
            raise RuntimeError("PowerShell blocked collect.ps1. See README for script verification.") from error
        raise RuntimeError("PowerShell exited with an error. Run the collector directly to diagnose.") from error
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        raise RuntimeError("Collection failed. Check PowerShell access, script policy and timeout.") from error
    try:
        facts["password"] = password_policy()
    except OSError as exc:
        facts["password"] = None
        facts.setdefault("issues", {})["password"] = "denied" if isinstance(exc, PermissionError) else "failed"
    return facts


DEMO = {
    "defender": {"AntivirusEnabled": True, "RealTimeProtectionEnabled": False},
    "firewall": {"Domain": "True", "Public": "True", "Private": "True"},
    "issues": {"disk": "denied"}, "disk": None, "boot": True, "admins": {"Members": ["LAB\\Administrator", "LAB\\Alex"]},
    "password": {"Minimum length": 8, "History": 5}, "guest": False,
    "rdp": 1, "audit": 3, "smb": {"EnableSMB1Protocol": False, "RequireSecuritySignature": False}
}
