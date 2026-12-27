# Copy the Beacon hook and Codex hooks.json into the Codex home folder.
# Usage: .\install.ps1 [C:\path\to\beacon-core.exe]
param(
  [string]$Binary = $env:BEACON_CORE
)
$ErrorActionPreference = "Stop"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Dest = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $env:USERPROFILE ".codex" }
$Hooks = Join-Path $Dest "hooks"
New-Item -ItemType Directory -Force $Hooks | Out-Null
Copy-Item (Join-Path $Here "..\hooks\beacon_hook.ps1") (Join-Path $Hooks "beacon_hook.ps1") -Force
if ($Binary) {
  Copy-Item $Binary (Join-Path $Hooks "beacon-core.exe") -Force
}
$Settings = Join-Path $Dest "hooks.json"
if (Test-Path $Settings) {
  Write-Host "Left existing $Settings unchanged."
  Write-Host "Merge the hooks from hooks.windows.json yourself."
} else {
  Copy-Item (Join-Path $Here "hooks.windows.json") $Settings
  Write-Host "Wrote $Settings"
}
Write-Host "Installed the Beacon hook in $Hooks"
