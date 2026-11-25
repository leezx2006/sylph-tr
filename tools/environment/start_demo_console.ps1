param([string]$Node = '', [switch]$CheckOnly)
$ErrorActionPreference = 'Stop'
$taskRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$taskPython = Join-Path $taskRoot '.venv/Scripts/python.exe'
if (-not $Node) {
    $taskCommand = Get-Command node.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($taskCommand) { $Node = $taskCommand.Source }
    elseif (Test-Path (Join-Path $taskRoot '.local/environment.json')) {
        $Node = (Get-Content (Join-Path $taskRoot '.local/environment.json') -Raw | ConvertFrom-Json).node
    }
}
if (-not $Node -or -not (Test-Path -LiteralPath $Node)) { throw 'Node not found. Supply -Node with the installed executable path.' }
if (-not (Test-Path -LiteralPath $taskPython)) { throw 'Project Python is missing.' }
. (Join-Path $PSScriptRoot 'local_console_processes.ps1')
$taskStatePath = Join-Path $taskRoot '.local/console-state.json'
$taskAlive = $false
if (Test-Path -LiteralPath $taskStatePath) {
    $taskState = Get-Content -LiteralPath $taskStatePath -Raw | ConvertFrom-Json
    if ($taskState.schema_version -eq 'sylph-tr.local-console/2' -and $taskState.repository_root -eq $taskRoot) {
        $taskAlive = ($null -ne (Get-MatchingConsoleProcess -Identity $taskState.processes.frontend)) -and
            ($null -ne (Get-MatchingConsoleProcess -Identity $taskState.processes.backend))
    }
}
$taskVerification = & $taskPython (Join-Path $PSScriptRoot 'console_build.py') verify --node $Node
if ($LASTEXITCODE -ne 0) {
    if ($taskAlive -or $CheckOnly) { throw "Production build needs rebuilding. Stop owned services first: $taskVerification" }
    & $taskPython (Join-Path $PSScriptRoot 'console_build.py') build --node $Node
    if ($LASTEXITCODE -ne 0) { throw 'Production build failed.' }
}
if ($taskAlive) {
    Write-Output "Console is already running: $($taskState.url)"
    return
}
& (Join-Path $PSScriptRoot 'start_local_console.ps1') -Node $Node -RuntimeProfile auto -Mode production -CheckOnly:$CheckOnly
if (-not $CheckOnly) { Write-Output 'Open http://127.0.0.1:3000/ and load the public signed-challenge demo.' }
