# Run the Beacon test kit on Windows.
$ErrorActionPreference = "Stop"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Script = Join-Path $Here "test_beacon.py"
if (Get-Command python -ErrorAction SilentlyContinue) {
  & python $Script @args
  exit $LASTEXITCODE
}
if (Get-Command py -ErrorAction SilentlyContinue) {
  & py -3 $Script @args
  exit $LASTEXITCODE
}
Write-Error "Python 3 was not found. Install Python 3 and rerun."
exit 1
