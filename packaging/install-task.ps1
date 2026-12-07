# Registers Zambia Antivirus to start at logon.
# Usage (from an elevated PowerShell window for Highest privileges):
#   .\packaging\install-task.ps1 -Exe C:\Path\to\zav.exe -System
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [switch]$System
)

$exePath = (Resolve-Path $Exe).Path
$action = "`"$exePath`" watch"
$level = if ($System) { "HIGHEST" } else { "LIMITED" }

schtasks /Create /TN "ZambiaAntivirus" /SC ONLOGON /RL $level /TR $action /F
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Scheduled task ZambiaAntivirus will run at logon: $action"
