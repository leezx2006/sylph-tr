param(
    [string]$Python = 'python',
    [string]$Node = 'node'
)

$ErrorActionPreference = 'Stop'
$taskRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$taskWeb = Join-Path $taskRoot 'apps/benchmark-web'
$taskPython = (Get-Command $Python -ErrorAction Stop).Source
$taskNode = (Get-Command $Node -ErrorAction Stop).Source
foreach ($taskPort in @(3000, 8788)) {
    if (Get-NetTCPConnection -State Listen -LocalPort $taskPort -ErrorAction SilentlyContinue) {
        throw "Port $taskPort is already listening; existing services were not stopped."
    }
}
if (-not (Test-Path (Join-Path $taskWeb 'node_modules/vinext/dist/cli.js'))) {
    throw 'Existing frontend dependencies are missing; install the locked dependencies before starting.'
}
$taskLogs = Join-Path $taskRoot ('artifacts/local-console-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $taskLogs | Out-Null

# Stable per-workspace credentials; never put backend tokens in URLs or browser data.
. (Join-Path $PSScriptRoot 'local_console_secrets.ps1')
$taskAuth = Join-Path $taskRoot '.local/console-auth'
$env:SYLPH_TR_CONSOLE_TOKEN = Get-LocalConsoleSecret -Directory $taskAuth -Name 'backend-token.txt'
$env:SYLPH_TR_BACKEND_URL = 'http://127.0.0.1:8788'
$env:SYLPH_TR_PROXY_ALLOW_ANONYMOUS = '0'
$env:SYLPH_TR_LOCAL_SESSION_TOKEN = Get-LocalConsoleSecret -Directory $taskAuth -Name 'browser-session-token.txt'
$env:SYLPH_TR_PROXY_AUTH_MODE = 'local'
# Safe only with the explicit loopback listeners below; hosted mode stays opt-in off.
$env:SYLPH_TR_LOCAL_AUTO_LOGIN = '1'
$env:PYTHONPATH = Join-Path $taskRoot 'src'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$env:TAMARIN_PROVER = Join-Path $taskRoot 'tools/environment/tamarin-wsl.cmd'

$taskBackend = Start-Process -FilePath $taskPython -WorkingDirectory $taskRoot -WindowStyle Hidden -PassThru `
    -ArgumentList @('-u', '-m', 'sylph_tr', 'benchmark', 'serve', '--host', '127.0.0.1', '--port', '8788',
        '--repository-root', '.', '--cases', 'benchmarks/sylph_tr_legacy/cases',
        '--artifacts-dir', 'artifacts/benchmark-api', '--allowed-origin', 'http://localhost:3000',
        '--allowed-origin', 'http://127.0.0.1:3000') `
    -RedirectStandardOutput (Join-Path $taskLogs 'backend.stdout.log') `
    -RedirectStandardError (Join-Path $taskLogs 'backend.stderr.log')
$taskFrontend = Start-Process -FilePath $taskNode -WorkingDirectory $taskWeb -WindowStyle Hidden -PassThru `
    -ArgumentList @('node_modules/vinext/dist/cli.js', 'dev', '--hostname', '127.0.0.1', '--port', '3000') `
    -RedirectStandardOutput (Join-Path $taskLogs 'frontend.stdout.log') `
    -RedirectStandardError (Join-Path $taskLogs 'frontend.stderr.log')

$taskState = [pscustomobject]@{
    repository_root = $taskRoot
    backend_pid = $taskBackend.Id
    frontend_pid = $taskFrontend.Id
    logs = $taskLogs
    url = 'http://127.0.0.1:3000/'
    authentication = 'automatic loopback-only local session plus separate server-only backend bearer token'
    session_token_file = Join-Path $taskAuth 'browser-session-token.txt'
}
$taskState | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $taskRoot '.local/console-state.json') -Encoding utf8
$taskState | ConvertTo-Json
