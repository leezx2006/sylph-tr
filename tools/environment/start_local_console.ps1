param(
    [string]$Python = '',
    [string]$Node = 'node',
    [int]$BackendPort = 8788,
    [int]$FrontendPort = 3000,
    [switch]$VerifyOnly
)

$ErrorActionPreference = 'Stop'
$taskRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$taskWeb = Join-Path $taskRoot 'apps/benchmark-web'
if (-not $Python) { $Python = Join-Path $taskRoot '.venv/Scripts/python.exe' }
$taskPython = (Get-Command $Python -ErrorAction Stop).Source
$env:PYTHONPATH = Join-Path $taskRoot 'src'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$taskImportRaw = & $taskPython (Join-Path $taskRoot 'tools/environment/verify_repo_import.py') --repository-root $taskRoot
if ($LASTEXITCODE -ne 0) {
    throw "Python import path does not resolve to this repository: $($taskImportRaw -join ' ')"
}
$taskImport = $taskImportRaw | ConvertFrom-Json
if (-not $taskImport.passed) {
    throw 'Python repository import verification did not pass.'
}
$taskFaissDrive = [IO.Path]::GetPathRoot([string]$taskImport.package_root)
$taskFaissCache = Join-Path $taskRoot '.local/faiss-path-cache'
if ($taskFaissCache -match '[^\x00-\x7F]') {
    throw 'FAISS path cache must be ASCII-only.'
}
if ($VerifyOnly) {
    [pscustomobject]@{
        mode = 'verify_only'
        passed = $true
        package_root = $taskImport.package_root
        modules = $taskImport.modules
        python_executable = $taskImport.python_executable
        faiss_path_cache = $taskFaissCache
    } | ConvertTo-Json -Depth 5
    return
}
$env:SYLPH_TR_FAISS_PATH_CACHE = $taskFaissCache
New-Item -ItemType Directory -Path $taskFaissCache -Force | Out-Null
$taskNode = (Get-Command $Node -ErrorAction Stop).Source
foreach ($taskPort in @($FrontendPort, $BackendPort)) {
    if (Get-NetTCPConnection -State Listen -LocalPort $taskPort -ErrorAction SilentlyContinue) {
        throw "Port $taskPort is already listening; existing services were not stopped."
    }
}
if (-not (Test-Path (Join-Path $taskWeb 'node_modules/vinext/dist/cli.js'))) {
    throw 'Existing frontend dependencies are missing; install the locked dependencies before starting.'
}
$taskLogs = Join-Path $taskRoot ('.local/local-console-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $taskLogs | Out-Null

# Server-only session credential. Never put it in URLs, arguments or browser data.
$env:SYLPH_TR_CONSOLE_TOKEN = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$env:SYLPH_TR_BACKEND_URL = "http://127.0.0.1:$BackendPort"
$env:SYLPH_TR_PROXY_ALLOW_ANONYMOUS = '0'
$env:SYLPH_TR_LOCAL_SESSION_TOKEN = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
# Separate browser session secret; never expose the backend bearer credential.
[IO.File]::WriteAllText((Join-Path $taskLogs 'local-session-token.txt'), $env:SYLPH_TR_LOCAL_SESSION_TOKEN)
$env:TAMARIN_PROVER = Join-Path $taskRoot 'tools/environment/tamarin-wsl.cmd'

$taskBackend = Start-Process -FilePath $taskPython -WorkingDirectory $taskRoot -WindowStyle Hidden -PassThru `
    -ArgumentList @('-u', '-m', 'sylph_tr', 'benchmark', 'serve', '--host', '127.0.0.1', '--port', [string]$BackendPort,
        '--repository-root', '.', '--cases', 'benchmarks/sylph_tr_legacy/cases',
        '--artifacts-dir', 'artifacts/benchmark-api', '--allowed-origin', "http://localhost:$FrontendPort",
        '--allowed-origin', "http://127.0.0.1:$FrontendPort") `
    -RedirectStandardOutput (Join-Path $taskLogs 'backend.stdout.log') `
    -RedirectStandardError (Join-Path $taskLogs 'backend.stderr.log')
$taskFrontend = Start-Process -FilePath $taskNode -WorkingDirectory $taskWeb -WindowStyle Hidden -PassThru `
    -ArgumentList @('node_modules/vinext/dist/cli.js', 'dev', '--hostname', '127.0.0.1', '--port', [string]$FrontendPort) `
    -RedirectStandardOutput (Join-Path $taskLogs 'frontend.stdout.log') `
    -RedirectStandardError (Join-Path $taskLogs 'frontend.stderr.log')

[pscustomobject]@{
    backend_pid = $taskBackend.Id
    frontend_pid = $taskFrontend.Id
    logs = $taskLogs
    url = "http://127.0.0.1:$FrontendPort/"
    backend_url = $env:SYLPH_TR_BACKEND_URL
    authentication = 'local session login plus separate server-only backend bearer token'
} | ConvertTo-Json
