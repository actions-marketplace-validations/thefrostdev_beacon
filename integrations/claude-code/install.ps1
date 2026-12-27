# Copy the Beacon hook and Claude Code settings into a project.
# Usage: .\install.ps1 C:\path\to\project [C:\path\to\beacon-core.exe]
param(
  [Parameter(Mandatory = $true)][string]$Project,
  [string]$Binary = $env:BEACON_CORE
)
$ErrorActionPreference = "Stop"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Hooks = Join-Path $Project ".claude\hooks"
New-Item -ItemType Directory -Force $Hooks | Out-Null
Copy-Item (Join-Path $Here "..\hooks\beacon_hook.ps1") (Join-Path $Hooks "beacon_hook.ps1") -Force
if ($Binary) {
  Copy-Item $Binary (Join-Path $Hooks "beacon-core.exe") -Force
}
$Settings = Join-Path $Project ".claude\settings.json"
if (Test-Path $Settings) {
  Write-Host "Left existing $Settings unchanged."
  Write-Host "Merge the hooks from settings.windows.json yourself."
} else {
  Copy-Item (Join-Path $Here "settings.windows.json") $Settings
  Write-Host "Wrote $Settings"
}
Write-Host "Installed the Beacon hook in $Hooks"
