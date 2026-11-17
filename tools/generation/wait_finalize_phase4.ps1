param(
    [Parameter(Mandatory = $true)][int]$RunnerProcessId,
    [Parameter(Mandatory = $true)][string]$AblationDirectory,
    [Parameter(Mandatory = $true)][string]$SmokeId,
    [Parameter(Mandatory = $true)][string]$TamarinJobId
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$log = Join-Path $AblationDirectory "finalizer.log"
Wait-Process -Id $RunnerProcessId -ErrorAction SilentlyContinue
$ablation = Join-Path $AblationDirectory "ABLATION-RESULTS.json"
if (-not (Test-Path -LiteralPath $ablation)) {
    "runner ended without ABLATION-RESULTS.json; resume the same directory" | Out-File -LiteralPath $log -Encoding utf8
    exit 2
}
if (-not $env:SYLPH_TR_CONSOLE_TOKEN) {
    "console token was not inherited; final report was not generated" | Out-File -LiteralPath $log -Encoding utf8
    exit 3
}
$env:PYTHONPATH = Join-Path $root "src"
Push-Location $root
try {
    & python tools/generation/build_phase4_report.py `
        --smoke-id $SmokeId `
        --tamarin-job-id $TamarinJobId `
        --ablation $ablation *>&1 | Out-File -LiteralPath $log -Encoding utf8
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
