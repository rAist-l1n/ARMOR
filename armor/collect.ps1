# Windows PowerShell 5.1. Supplement only reads the three restricted providers.
param([switch]$Supplement)
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($Supplement -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run -Supplement in a separate administrator PowerShell window.'
}
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
function Read-Probe([string]$Name, [scriptblock]$Probe) {
    try {
        $reading = & $Probe
        if ($null -eq $reading) { $issues[$Name] = 'missing' }
        return $reading
    } catch {
        $kind = [string]$_.CategoryInfo.Category
        $ex = $_.Exception
        $reason = 'failed'
        if ($kind -in 'PermissionDenied','SecurityError' -or
            $ex -is [UnauthorizedAccessException] -or $ex.HResult -eq -2147024891 -or
            $ex.Message -match 'access (is )?denied|privileges? (was |is )?denied|0x80070005|administrator privileges') {
            $reason = 'denied'
        } elseif ($ex -is [PlatformNotSupportedException] -or
                  $ex.Message -match 'not supported on this platform|unsupported firmware') {
            $reason = 'unsupported'
        } elseif ($ex -is [System.Management.Automation.CommandNotFoundException] -or
                  $kind -eq 'ObjectNotFound') {
            $reason = 'unavailable'
        }
        $issues[$Name] = $reason
        return $null
    }
}
$issues = @{}
$result = [ordered]@{}
if (-not $Supplement) {
    $result.defender = Read-Probe 'defender' {
        Get-MpComputerStatus | Select-Object -Property @('AntivirusEnabled','RealTimeProtectionEnabled')
    }
    $result.firewall = Read-Probe 'firewall' {
        $profiles = @{}
        foreach ($p in Get-NetFirewallProfile -PolicyStore ActiveStore) {
            $profiles[$p.Name] = [string]$p.Enabled
        }
        $profiles
    }
    $result.admins = Read-Probe 'admins' {
        $group = Get-LocalGroup -SID 'S-1-5-32-544'
        @{ Members = @(Get-LocalGroupMember -Group $group | ForEach-Object { $_.Name }) }
    }
    $result.guest = Read-Probe 'guest' {
        (Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' }).Enabled
    }
    $result.rdp = Read-Probe 'rdp' {
        $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        (Get-ItemProperty -LiteralPath $key -Name fDenyTSConnections).fDenyTSConnections
    }
    $result.smb = Read-Probe 'smb' {
        Get-SmbServerConfiguration | Select-Object -Property @('EnableSMB1Protocol','RequireSecuritySignature')
    }
}
$result.disk = Read-Probe 'disk' {
    $v = Get-BitLockerVolume -MountPoint $env:SystemDrive
    @{ Volume = [string]$v.VolumeStatus; Protection = [string]$v.ProtectionStatus }
}
$result.boot = Read-Probe 'boot' { Confirm-SecureBootUEFI }
$result.audit = Read-Probe 'audit' {
    $id = '{0CCE9215-69AE-11D9-BED3-505054503030}'
    $ErrorActionPreference = 'Continue'
    $rows = & "$env:SystemRoot\System32\auditpol.exe" /get "/subcategory:$id" /r 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -in 5,1314 -or ($rows -join ' ') -match '0x0*5(?![a-f0-9])|0x522\b|access is denied|privilege is not held') {
        throw [UnauthorizedAccessException]::new()
    }
    if ($code -ne 0) { throw 'Audit query failed' }
    foreach ($row in ($rows | ConvertFrom-Csv)) {
        $fields = @($row.PSObject.Properties | ForEach-Object { $_.Value })
        if ($fields -contains $id -and $fields[-1] -match '^[0-3]$') {
            return [int]$fields[-1]
        }
    }
    # Some report formats omit the numeric setting. Match only the exact
    # English Logon row. Leave unfamiliar or localized output unknown.
    $plain = & "$env:SystemRoot\System32\auditpol.exe" /get "/subcategory:$id"
    if ($LASTEXITCODE -ne 0) { throw 'Logon fallback query failed' }
    $values = @{
        'No Auditing' = 0
        'Success' = 1
        'Failure' = 2
        'Success and Failure' = 3
    }
    foreach ($line in $plain) {
        if ($line -match '^\s*Logon\s+(.+?)\s*$') {
            $setting = $Matches[1] -replace '\s+', ' '
            if ($values.ContainsKey($setting)) {
                return $values[$setting]
            }
        }
    }
}
$result.issues = $issues
if ($Supplement) {
    $result.machine = [Environment]::MachineName
    $result.timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
}
$result | ConvertTo-Json -Depth 5 -Compress
