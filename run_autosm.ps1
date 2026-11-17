$ErrorActionPreference = "Stop"

$reproRoot = $PSScriptRoot
$python = Join-Path $reproRoot "envs\autosm\Scripts\python.exe"
$sourceDir = Join-Path $reproRoot "repos\AutoSM\src"

if (-not (Test-Path -LiteralPath $python)) {
    throw "AutoSM virtual environment was not found: $python"
}

if (-not (Test-Path -LiteralPath (Join-Path $sourceDir "frontend.py"))) {
    throw "AutoSM source was not found: $sourceDir"
}

Write-Host "Starting AutoSM at http://127.0.0.1:5000"
Write-Host "Press Ctrl+C to stop it. LLM calls require your own API configuration."

Push-Location $sourceDir
try {
    & $python -m flask --app frontend run --host 127.0.0.1 --port 5000
}
finally {
    Pop-Location
}
