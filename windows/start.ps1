<#
start.ps1: starts the week. From now on Sysmon writes down which program on this PC connects to which server.
sysmon.xml says what exactly. It all stays in a log on this PC, and stop.ps1 undoes everything.

In a terminal opened as administrator, in this folder:

  powershell -ExecutionPolicy Bypass -File start.ps1
  powershell -ExecutionPolicy Bypass -File start.ps1 -Plant "www.example.org"

-Plant: one to three servers of your own, with commas between them. This PC then calls them on a timer, like malware
would, every time you're signed in. Later the report says if it found them.
#>
#Requires -RunAsAdministrator
param([string]$Plant = '')
$ErrorActionPreference = 'Stop'
$log = 'Microsoft-Windows-Sysmon/Operational'
$task = 'calling-home plant'
$changes = Join-Path $env:ProgramData 'calling-home.json'      # what stop.ps1 has to undo

# ---- First only look. Nothing is changed until all of this fits.

$servers = @($Plant -split '[,\s]+' | Where-Object { $_ })
if ($servers.Count -gt 3 -or ($servers -notmatch '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$')) {
    Write-Host 'After -Plant I need one to three names like www.example.org, without https:// and without a path.'
    exit 1
}

$cloud = $env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial |
    Where-Object { $_ -and "$PSScriptRoot\".StartsWith("$_\", 'OrdinalIgnoreCase') }
if ($cloud) {
    Write-Host 'This folder is in OneDrive, so your report would be uploaded. Move it to a folder outside of it and try again.'
    exit 1
}

$running = Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue
if ($running -and -not (Test-Path $changes)) {
    Write-Host 'Sysmon already runs on this PC, and start.ps1 did not start it. I left it alone.'
    exit 1
}

# The path of the real python.exe, because a scheduled task can't use a shortcut.
$python = $null
foreach ($name in 'py', 'python') {
    if (-not $python) {
        $call = $name
        try { $python = & $name -c 'import sys; print(sys.executable)' 2>$null | Select-Object -Last 1 } catch { $python = $null }
    }
}
if (-not $python -or -not (Test-Path -LiteralPath $python)) {
    Write-Host 'I need Python 3. This installs it: winget install Python.Python.3.14'
    Write-Host 'Then open a new terminal and run start.ps1 again. Nothing has been changed so far.'
    exit 1
}

# ---- Sysmon

if (-not $running) {
    # Windows 11 has had Sysmon built in since spring 2026, and it only has to be turned on. For an older Windows,
    # download it from Microsoft and put Sysmon64.exe into this folder. Then that one is used.
    $sysmon = Join-Path $PSScriptRoot 'Sysmon64.exe'
    $turnOn = $false
    if (-not (Test-Path -LiteralPath $sysmon)) {
        $sysmon = 'sysmon.exe'
        try { $feature = Get-WindowsOptionalFeature -Online -FeatureName Sysmon } catch { $feature = $null }
        if (-not "$($feature.State)") {
            Write-Host 'This Windows has no Sysmon built in. Run Windows Update and try again, or download Sysmon from Microsoft:'
            Write-Host 'https://learn.microsoft.com/sysinternals/downloads/sysmon (put Sysmon64.exe into this folder).'
            exit 1
        }
        $turnOn = "$($feature.State)" -ne 'Enabled'
    }
    # If a restart came in between, the file is there already, and it knows better if the feature was off before.
    if (-not (Test-Path $changes)) { @{ turnedOn = $turnOn } | ConvertTo-Json | Set-Content $changes }
    if ($turnOn -and (Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart).RestartNeeded) {
        Write-Host 'Windows wants a restart first. After that, run start.ps1 again.'
        exit 1
    }
    & $sysmon -i (Join-Path $PSScriptRoot 'sysmon.xml') | Out-Host
}
$running = Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue
if ($running) { try { $running.WaitForStatus('Running', '00:00:30') } catch { $running = $null } }
if (-not $running) {
    Write-Host 'Sysmon does not run. If it said why, that is above. stop.ps1 puts everything back.'
    exit 1
}
wevtutil sl $log /ms:1073741824     # room for a week: 1 GB at most, instead of 64 MB
if ($LASTEXITCODE) { Write-Host 'The log could not be made larger, so a busy week may not fit.' }
Write-Host 'Sysmon runs.'

# ---- The planted calls

if ($servers) {
    $quiet = Join-Path (Split-Path $python) 'pythonw.exe'       # the same Python without a window
    if (-not (Test-Path -LiteralPath $quiet)) { $quiet = $python }
    $me = (Get-CimInstance Win32_ComputerSystem).UserName       # who is signed in, even if somebody else is the administrator
    if (-not $me) { $me = "$env:USERDOMAIN\$env:USERNAME" }
    $settings = @{
        TaskName    = $task
        Description = 'Calls your own servers on a timer, to test report.py. stop.ps1 takes it away.'
        Action      = New-ScheduledTaskAction -Execute $quiet -Argument "`"$PSScriptRoot\plant.py`" $($servers -join ' ')" -WorkingDirectory $PSScriptRoot
        Trigger     = New-ScheduledTaskTrigger -AtLogOn -User $me
        Principal   = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive
        Settings    = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0 `
            -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    }
    Register-ScheduledTask @settings -Force | Out-Null
    Start-ScheduledTask -TaskName $task
    Write-Host "This PC now calls on a timer: $($servers -join ', ')"
}
Write-Host 'Restart the PC once, so that Windows services get their names too. Then use it as always.'
Write-Host "How much is there so far? $call report.py --check"
