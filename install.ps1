# Beacon Firewall one-line installer for Windows x86_64.
#
#   irm https://raw.githubusercontent.com/thefrostdev/beacon/main/install.ps1 | iex
#
# Downloads the latest GitHub release, checks its SHA-256 against
# SHA256SUMS.txt when that file is published, and installs beacon-core.exe
# and beacon-app.exe into %LOCALAPPDATA%\Beacon.
#
# Optional settings (set before running):
#   $env:BEACON_INSTALL_DIR = "C:\Tools\Beacon"   install into this folder
#   $env:BEACON_VERSION = "v0.19.0"                install a specific release
#   $env:BEACON_NO_PATH = "1"                      do not add the folder to your user PATH

$ErrorActionPreference = "Stop"

$repo = "thefrostdev/beacon"

function Fail([string]$Message) {
    Write-Host "Beacon installer: $Message" -ForegroundColor Red
    throw $Message
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { }

$arch = $env:PROCESSOR_ARCHITEW6432
if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
if ($arch -and $arch -notin @("AMD64", "x86", "ARM64")) {
    Fail "unsupported CPU '$arch'. Beacon Firewall ships a Windows x86_64 build."
}
if ($arch -eq "ARM64") {
    Write-Host "Windows ARM64 detected. Installing the Windows x86_64 build, which runs under emulation."
}

if ($env:BEACON_INSTALL_DIR) {
    $installDir = $env:BEACON_INSTALL_DIR
} elseif ($env:LOCALAPPDATA) {
    $installDir = Join-Path $env:LOCALAPPDATA "Beacon"
} else {
    Fail "LOCALAPPDATA is not set. Set BEACON_INSTALL_DIR to choose an install folder."
}

$headers = @{ "User-Agent" = "beacon-installer"; "Accept" = "application/vnd.github+json" }
if ($env:BEACON_VERSION) {
    $tag = $env:BEACON_VERSION
    if (-not $tag.StartsWith("v")) { $tag = "v$tag" }
    $releaseUrl = "https://api.github.com/repos/$repo/releases/tags/$tag"
} else {
    $releaseUrl = "https://api.github.com/repos/$repo/releases/latest"
}

Write-Host "Finding the latest Beacon Firewall release for Windows x86_64..."
try {
    $release = Invoke-RestMethod -Uri $releaseUrl -Headers $headers -UseBasicParsing
} catch {
    Fail "could not read the release list from GitHub. $($_.Exception.Message)"
}

$tag = [string]$release.tag_name
if (-not $tag) { Fail "could not find a release tag." }
$version = $tag.TrimStart("v")

$assetName = "beacon-v$version-windows-x86_64.zip"
$asset = $release.assets | Where-Object { $_.name -eq $assetName } | Select-Object -First 1
if (-not $asset) {
    $asset = $release.assets | Where-Object { $_.name -like "*windows-x86_64*.zip" } | Select-Object -First 1
}
if (-not $asset) {
    Fail "release $tag has no Windows x86_64 download. See https://github.com/$repo/releases/tag/$tag"
}
$assetName = [string]$asset.name
$sums = $release.assets | Where-Object { $_.name -eq "SHA256SUMS.txt" } | Select-Object -First 1

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("beacon-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null

try {
    $zipPath = Join-Path $tmp $assetName
    Write-Host "Downloading $assetName from Beacon Firewall $tag..."
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zipPath -Headers $headers -UseBasicParsing

    if ($sums) {
        $sumsPath = Join-Path $tmp "SHA256SUMS.txt"
        Invoke-WebRequest -Uri $sums.browser_download_url -OutFile $sumsPath -Headers $headers -UseBasicParsing
        $expected = $null
        foreach ($line in Get-Content $sumsPath) {
            $parts = $line.Trim() -split "\s+", 2
            if ($parts.Count -eq 2) {
                $name = $parts[1].Trim().TrimStart("*")
                if ($name -eq $assetName) { $expected = $parts[0].ToLower(); break }
            }
        }
        if (-not $expected) {
            Write-Host "SHA256SUMS.txt has no entry for $assetName. Skipping the checksum check."
        } else {
            $actual = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLower()
            if ($actual -ne $expected) {
                Fail "checksum mismatch for $assetName. Expected $expected, got $actual. Nothing was installed."
            }
            Write-Host "SHA-256 verified: $actual"
        }
    } else {
        Write-Host "This release has no SHA256SUMS.txt. Skipping the checksum check."
    }

    $unpack = Join-Path $tmp "unpack"
    Expand-Archive -Path $zipPath -DestinationPath $unpack -Force

    $core = Get-ChildItem -Path $unpack -Recurse -Filter "beacon-core.exe" | Select-Object -First 1
    $app = Get-ChildItem -Path $unpack -Recurse -Filter "beacon-app.exe" | Select-Object -First 1
    if (-not $core) { Fail "beacon-core.exe was not found inside $assetName." }

    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    Copy-Item -Path $core.FullName -Destination (Join-Path $installDir "beacon-core.exe") -Force
    if ($app) {
        Copy-Item -Path $app.FullName -Destination (Join-Path $installDir "beacon-app.exe") -Force
    }
} finally {
    Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

$onPath = $false
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$pathParts = @()
if ($userPath) { $pathParts = $userPath -split ";" | Where-Object { $_ } }
$normalized = $installDir.TrimEnd("\")
foreach ($p in $pathParts) {
    if ($p.TrimEnd("\") -ieq $normalized) { $onPath = $true }
}
foreach ($p in ($env:Path -split ";")) {
    if ($p -and $p.TrimEnd("\") -ieq $normalized) { $onPath = $true }
}

if (-not $onPath -and -not $env:BEACON_NO_PATH) {
    $newUserPath = if ($userPath) { $userPath.TrimEnd(";") + ";" + $installDir } else { $installDir }
    [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
    $env:Path = $env:Path.TrimEnd(";") + ";" + $installDir
    $onPath = $true
    Write-Host "Added $installDir to your user PATH. Open a new terminal if the command is not found."
}

Write-Host ""
Write-Host "Installed Beacon Firewall $tag to $installDir"
& (Join-Path $installDir "beacon-core.exe") --version

Write-Host ""
if ($onPath) {
    Write-Host "Next, run:"
    Write-Host "  beacon-core demo"
} else {
    Write-Host "Next, run:"
    Write-Host ('  & "' + $installDir + '\beacon-core.exe" demo')
}
