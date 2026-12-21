<img src="armor/static/shield.svg" width="74" alt="Amber shield">

# ARMOR

**Windows configuration assessment · v0.1.0 · [rAist-l1n](https://github.com/rAist-l1n)**

ARMOR reads a local workstation's settings, highlights deviations from a small defensive baseline and exports a standalone HTML report. It makes no configuration changes. One direct runtime dependency, Flask. No agent, account, external service or database.

![Synthetic assessment dashboard](docs/dashboard.png)

## 1. Start with fictional evidence

Extract the archive. Open the folder containing app.py in VS Code. Use a standard Windows PowerShell 5.1 terminal with 64-bit Python 3.12 or 3.13 on a Windows 11 workstation.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py --demo
```

Open http://127.0.0.1:5077 and select **Run demo**. Expect 1 High, 3 Medium, 1 Review, 2 Unknown and 9 Pass. Coverage should be 87.5%. Filter to High, export HTML and open the download offline. All 16 checks should appear. Stop the server with Ctrl+C.

## 2. Trace a check through the code

1. In armor/collect.ps1, find Get-NetFirewallProfile. Reading ActiveStore gives one observation per profile. The script serializes a small set of fields to JSON. Each probe catches errors independently.
2. In armor/collector.py, collect launches a fixed script with a timeout and no user-controlled arguments. The password adapter reads two numeric fields via NetUserModalsGet and releases its buffer in finally. This avoids parsing translated console labels.
3. In armor/rules.py, assess converts raw values to immutable findings. A disabled Public profile becomes High even when Private passes. An absent Domain profile becomes Unknown. Try removing Domain from DEMO and predicting the new counts before restarting.
4. In app.py, a token-protected POST replaces one in-memory snapshot. A redirect makes refresh safe. Single-threaded operation serializes scans. An unsuccessful scan clears stale evidence. Stop the process to clear memory.
5. In armor/templates/index.html, Jinja escapes findings. Only bundled CSS and shield markup are trusted. JavaScript filters the view. Export renders the same snapshot with no scripts, forms or external resources.

## 3. Verify the Windows collector

Read armor/collect.ps1 before running it. A ZIP download can carry a Windows internet origin marker. On RemoteSigned systems, check the file hash against the release, then unblock only the reviewed file if permitted. Do not relax execution policy. Managed devices may require a signed script.

```powershell
Get-ExecutionPolicy -List
Get-FileHash .\armor\collect.ps1
# v0.1.0 ZIP SHA-256 for collect.ps1
# CD8A9FDFF9978C44C31BD3F9FE97F85ECC2622F25F5FA2A28D73C8E9140B7804
```

Only after verification and review, if the downloaded script is blocked under RemoteSigned, use the following command.

```powershell
Unblock-File -LiteralPath .\armor\collect.ps1
```

The hash identifies this ZIP copy. Git line-ending conversion can change it. Stop on unexpected differences.

### Run tests and collect live readings

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe app.py
```

On Windows the integration test performs a real local read. On other platforms it skips. Open the same address and click **Run audit**. Try standard permissions first. Unsupported features, access denial or provider errors may yield Unknown. If scripts are blocked, review local policy with the system owner. ARMOR does not bypass execution policy. Check downloaded code before running it. Avoid running the web server elevated.

Use only on a trusted single-user workstation. The Flask development server binds to loopback with debug disabled. Other local processes can read the latest report. Never expose the port, run as a service or publish real reports. Reports contain plaintext account and computer names. Use demo data for screenshots.

### Limited mode and additional readings

The server refuses to run as administrator. Coverage counts all readings except Unknown, including items requiring review. It measures available evidence. The dashboard and report both show this percentage. Some Windows errors are ambiguous or localized. Unrecognized failures keep a generic label.

1. Run an audit in standard mode. If BitLocker, Secure Boot or Audit Logon lack readings, review the script and confirm its path. Avoid running any script elevated from an untrusted writable location.
2. In a separate administrator Windows PowerShell 5.1 window, change to the verified project folder and run the following command.

```powershell
powershell.exe -NoProfile -NonInteractive -File .\armor\collect.ps1 -Supplement
```

3. Copy the entire JSON line including both braces. Close the administrator window. Open **Add administrator readings**, paste the JSON and click **Scan with readings** within five minutes.
4. Check the imported source labels and export the report. **Run again** discards imported readings.

The supplement contains only the computer name, UTC timestamp, three provider results and diagnostic codes. No files or privileged services are created by the handoff. Clipboard history may retain data. The host and time checks reduce accidental mixups. Anyone can fabricate JSON, so imported evidence is marked unverified. A new local scan takes priority over conflicting imports, including disabled settings. Each provider is merged as a unit. A partial disk object requires manual review.

For troubleshooting run the same command without -Supplement in a standard terminal. Its output contains local names. Keep it private.

## 4. Interpret the workstation baseline

| Area | Target | Scope |
|---|---|---|
| Defender | Antivirus and real-time protection enabled | Verify third-party coverage separately |
| Firewall | Public, Private and Domain enabled | Profile flags only |
| BitLocker | OS volume fully encrypted and protection on | No recovery material collected |
| Secure Boot | True | Unsupported firmware can yield Unknown |
| Administrators | Human approval | Direct group members only, identified by built-in group SID |
| Password | Minimum length ≥14 and history ≥10 | Project targets for local accounts |
| Guest | Disabled | Built-in account RID 501 |
| Remote Desktop | Connections denied | Registry flag only, no reachability test |
| Audit policy | Logon success and failure | Logon subcategory only. Numeric CSV with English text fallback |
| SMB server | SMBv1 disabled and signing required | No client or session assessment |

High flags protection gaps for prompt investigation. Medium marks hardening work to schedule. Review requires human context. Unknown requires more evidence. These are project judgments. No formal compliance certification, exploit testing or risk prediction is implied. Confirm exceptions, recovery access and organizational policies before making changes.

## 5. Check the results independently

Compare live evidence with these read-only commands in Windows PowerShell. Check missing readings separately. Inspect the report offline and ensure it matches the latest scan.

```powershell
Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled
Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,Enabled
Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object VolumeStatus,ProtectionStatus
Confirm-SecureBootUEFI
Get-LocalGroupMember -Group (Get-LocalGroup -SID 'S-1-5-32-544')
net accounts
Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' }
Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections
auditpol /get /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}"
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,RequireSecuritySignature
```

### Troubleshooting Audit Logon

Some auditpol reports lack a usable numeric flag. ARMOR retries the same subcategory GUID and matches the exact English Logon row. Success and Failure maps to 3. An unrecognized translation stays Unknown. Compare the displayed result with the command above before relying on it.

## Implementation references

- [Microsoft auditpol get](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-get)
- [Microsoft USER_MODALS_INFO_0](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/ns-lmaccess-user_modals_info_0)
- [Microsoft Get-BitLockerVolume](https://learn.microsoft.com/en-us/powershell/module/bitlocker/get-bitlockervolume)
