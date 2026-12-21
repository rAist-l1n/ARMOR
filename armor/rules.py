"""Pure, deterministic workstation policy. Each condition gets its own row."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    title: str
    status: str
    evidence: str
    action: str


ORDER = ("High", "Medium", "Review", "Unknown", "Pass")


DIAGNOSTICS = {
    "denied": ("Insufficient privileges", "Check permissions. For BitLocker, Secure Boot or Logon, use the separate collector."),
    "unavailable": ("Feature unavailable", "Check whether the Windows provider or command is installed."),
    "unsupported": ("Unsupported platform", "Verify firmware and platform support for this feature."),
    "failed": ("Collection error", "Run the read-only command in the README to diagnose the provider."),
    "missing": ("No reading", "Check the provider and its output format manually."),
}


def assess(facts):
    rows = []

    def check(source, title, value, expected, action, priority="High", valid=None, minimum=False):
        if valid is None:
            valid = type(value) is type(expected)
        status = "Unknown"
        if valid:
            passed = value >= expected if minimum else value == expected
            status = "Pass" if passed else priority
        evidence = str(value) if value is not None else "No reading"
        if not valid:
            issue = facts.get("issues", {}).get(source, "missing")
            evidence, action = DIAGNOSTICS.get(issue, DIAGNOSTICS["missing"])
        rows.append(Finding(title, status, evidence, action if status != "Pass" else ""))

    def field(key, name):
        group = facts.get(key)
        return group.get(name) if isinstance(group, dict) else None

    for prop, label in [("AntivirusEnabled", "Defender antivirus"),
                        ("RealTimeProtectionEnabled", "Defender real-time protection")]:
        check("defender", label, field("defender", prop), True,
              "Confirm the active antivirus provider. Restore Defender coverage if it is the intended provider.")
    for profile in ("Public", "Private", "Domain"):
        value = field("firewall", profile)
        check("firewall", profile + " firewall", value, "True",
              "Enable this profile through the managing policy after checking required application rules.",
              valid=value in ("True", "False"))
    for prop, expected, choices in [
        ("Protection", "On", ("On", "Off")),
        ("Volume", "FullyEncrypted", ("FullyEncrypted", "FullyDecrypted", "EncryptionInProgress",
                                      "DecryptionInProgress", "EncryptionPaused", "DecryptionPaused"))]:
        value = field("disk", prop)
        check("disk", "BitLocker · OS " + prop.lower(), value, expected,
              "Confirm recovery key backup and maintenance plans before enabling or resuming OS drive encryption.",
              valid=value in choices)
    check("boot", "Secure Boot", facts.get("boot"), True,
          "Check UEFI compatibility and recovery access with the device owner before changing firmware.", "Medium")
    members = field("admins", "Members")
    if isinstance(members, list) and all(isinstance(m, str) for m in members):
        rows.append(Finding("Local administrators", "Review", ", ".join(members) or "Empty group",
                            "Match direct members against approved admins. Preserve emergency access."))
    else:
        check("admins", "Local administrators", None, [], "")
    for name, minimum in (("Minimum length", 14), ("History", 10)):
        value = field("password", name)
        check("password", "Local password · " + name.lower(), value, minimum,
              f"Review the local policy target for {name.lower()} of at least {minimum}.", "Medium",
              type(value) is int and value >= 0, minimum=True)
    check("guest", "Guest account enabled", facts.get("guest"), False, "Disable the built-in Guest account after checking dependencies.")
    deny = facts.get("rdp")
    check("rdp", "Remote Desktop denied", {0: "No", 1: "Yes"}.get(deny) if type(deny) is int else None, "Yes",
          "Disable unused RDP. If required, review access groups, network restrictions and NLA.", "Medium")
    mask = facts.get("audit")
    modes = ["Neither", "Success", "Failure", "Success and failure"]
    check("audit", "Audit Logon", modes[mask] if type(mask) is int and 0 <= mask <= 3 else None, modes[3],
          "Review log capacity and enable success and failure auditing for Logon.", "Medium")
    check("smb", "SMBv1 server enabled", field("smb", "EnableSMB1Protocol"), False,
          "Inventory legacy dependencies and retire SMBv1 server support.")
    check("smb", "SMB server signing required", field("smb", "RequireSecuritySignature"), True,
          "Test client compatibility before requiring SMB server signing.", "Medium")
    return sorted(rows, key=lambda row: ORDER.index(row.status))
