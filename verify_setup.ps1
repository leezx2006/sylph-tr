$ErrorActionPreference = "Stop"

$reproRoot = $PSScriptRoot
$python = Join-Path $reproRoot "envs\autosm\Scripts\python.exe"
$sourceDir = Join-Path $reproRoot "repos\AutoSM\src"
$benchmarkDir = Join-Path $reproRoot "repos\AutoSM\benchmark"
$env:PYTHONPYCACHEPREFIX = Join-Path $reproRoot "cache\pycache"

& $python --version
& $python -m pip check

Push-Location $sourceDir
try {
    & $python -c "from frontend import app; from gpt.benchmark import DB; c=app.test_client(); home=c.get('/'); case=c.post('/get-loadtext', data={'option':'kemtls'}); assert home.status_code == 200; assert case.status_code == 200; print(f'AutoSM OK: home={home.status_code}, benchmark_route={case.status_code}, cases={len(DB)}')"
}
finally {
    Pop-Location
}

$models = Get-ChildItem -LiteralPath $benchmarkDir -File -Filter "*.spthy"
$badModels = foreach ($model in $models) {
    $content = Get-Content -Raw -LiteralPath $model.FullName
    if ($content -notmatch "(?m)^\s*theory\s+" -or $content -notmatch "(?m)^\s*end\s*$") {
        $model.Name
    }
}

if (@($badModels).Count -ne 0) {
    throw "Malformed Tamarin model envelopes: $($badModels -join ', ')"
}

Write-Host "Benchmark model envelopes OK: $($models.Count) .spthy files"

if (Get-Command tamarin-prover -ErrorAction SilentlyContinue) {
    & tamarin-prover --version
}
else {
    Write-Warning "tamarin-prover is not installed. On Windows, the official project recommends WSL2."
}
