# Emergency undo for NetWarden (used by cleanup.bat and the uninstaller).
#  - stops NetWarden (unless -NoStop)
#  - switches block-all mode off and restores Windows Firewall's normal outbound policy
#  - turns blocked-connection auditing back off if NetWarden turned it on
#  - removes every NetWarden firewall rule and QoS speed limit
#  - ends installation mode and removes its blocks for good (they don't come back at the next start)
param([switch]$Quiet, [switch]$NoStop)

$root = $PSScriptRoot
$perm = Join-Path $root "data\permissions.json"

if (-not $NoStop) {
    try { Stop-ScheduledTask -TaskName "NetWarden" -ErrorAction SilentlyContinue } catch { }
    Get-CimInstance Win32_Process -Filter "Name like 'python%'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*-m netwarden*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 800
}

$j = $null
if (Test-Path $perm) { try { $j = Get-Content $perm -Raw | ConvertFrom-Json } catch { $j = $null } }

# outbound policy: put back what was there before block-all mode, otherwise Windows' default
if ($j -and $j.saved_profiles) {
    foreach ($p in $j.saved_profiles.PSObject.Properties) {
        Set-NetFirewallProfile -Name $p.Name -DefaultOutboundAction $p.Value -ErrorAction SilentlyContinue
    }
} elseif ($j -and (($j.mode -and $j.mode -ne "off") -or $j.policy_set_by_us)) {
    Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction NotConfigured -ErrorAction SilentlyContinue
}
if ($j -and $j.audit_by_us) {
    & auditpol /set /subcategory:"{0CCE9226-69AE-11D9-BED3-505054503030}" /failure:disable | Out-Null
}
# remember block-all is off, so it doesn't switch itself back on at the next start
if ($j) {
    $j.mode = "off"; $j.saved_profiles = $null; $j.audit_by_us = $false
    if ($j.PSObject.Properties.Name -contains "policy_set_by_us") { $j.policy_set_by_us = $false }
    $j | ConvertTo-Json -Depth 10 | Set-Content -Path $perm -Encoding UTF8
}

# installation mode: end the session, put process auditing back, and drop its blocks from the saved rules
# (otherwise they would come back at the next start)
$sess = Join-Path $root "data\installmode\session.json"
if (Test-Path $sess) {
    try {
        $s = Get-Content $sess -Raw | ConvertFrom-Json
        if ($s.active) {
            $prev = $s.audit_prev
            if (-not ($prev -and $prev.success)) {
                & auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:disable | Out-Null
            }
            if ($prev -and $null -eq $prev.cmdline) {
                & reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /f 2>$null | Out-Null
            }
            $s.active = $false; $s.audit_prev = $null; $s.temp_rules = @()
        }
        foreach ($p in @($s.programs.PSObject.Properties)) { $p.Value.blocked = $false; $p.Value.rule = $null }
        $s | ConvertTo-Json -Depth 20 -Compress | Set-Content -Path $sess -Encoding UTF8
    } catch { }
}
$rulesFile = Join-Path $root "data\rules.json"
if (Test-Path $rulesFile) {
    try {
        $r = Get-Content $rulesFile -Raw | ConvertFrom-Json
        $keep = @($r.rules | Where-Object { -not $_.install_temp -and -not $_.install_block })
        if ($keep.Count -ne @($r.rules).Count) {
            $r.rules = $keep
            $r | ConvertTo-Json -Depth 20 | Set-Content -Path $rulesFile -Encoding UTF8
        }
    } catch { }
}

Get-NetFirewallRule -DisplayName "NetWarden_*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
Get-ScheduledTask -TaskPath "\NetWarden\" -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
Get-NetQosPolicy -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "NetWarden_*" } |
    Remove-NetQosPolicy -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue

if (-not $Quiet) {
    Write-Host ""
    Write-Host "Done - block-all mode is off and every NetWarden block and limit is removed." -ForegroundColor Green
    Write-Host "Your saved rules stay in data\rules.json and come back the next time NetWarden starts."
    Write-Host "Delete that file too if you want a completely fresh start."
}
