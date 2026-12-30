<#
stop.ps1: undoes what start.ps1 did, and only that. Run report.py before this, because the log is emptied, too.

In a terminal opened as administrator, in this folder:

  powershell -ExecutionPolicy Bypass -File stop.ps1

Your report and your notes stay.
#>
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$log = 'Microsoft-Windows-Sysmon/Operational'
$task = 'calling-home plant'
$changes = Join-Path $env:ProgramData 'calling-home.json'

if (-not (Test-Path $changes)) {
    Write-Host 'start.ps1 has not changed anything on this PC, so there is nothing to undo.'
    exit 0
}
$turnedOn = (Get-Content $changes -Raw | ConvertFrom-Json).turnedOn
$emptied = $true

if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $task
    Unregister-ScheduledTask -TaskName $task -Confirm:$false
    Write-Host 'The planted calls have stopped.'
}
if (Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue) {
    wevtutil cl $log                # the list of servers this PC called
    $emptied = -not $LASTEXITCODE
    $sysmon = Join-Path $PSScriptRoot 'Sysmon64.exe'
    if (-not (Test-Path -LiteralPath $sysmon)) { $sysmon = 'sysmon.exe' }
    & $sysmon -u | Out-Host
    foreach ($second in 1..15) {
        $left = Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue
        if ($left) { Start-Sleep 1 }
    }
    if ($left) {
        Write-Host 'Sysmon still runs. What it said is above. Restart the PC and run stop.ps1 again.'
        exit 1
    }
    # The log is gone for Windows now, but its empty file is still there.
    Remove-Item "$env:SystemRoot\System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx" -ErrorAction SilentlyContinue
}
if ($turnedOn) { Disable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart | Out-Null }
Remove-Item $changes
Write-Host 'Sysmon is off.'
if (-not $emptied) { Write-Host 'Its log could not be emptied. What Windows said is above.' }
