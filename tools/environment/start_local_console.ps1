param(
    [string]$Python = '',
    [string]$Node = '',
    [string]$Pnpm = '',
    [ValidateSet('auto', 'core', 'vector')][string]$RuntimeProfile = 'auto',
    [ValidateSet('development', 'production')][string]$Mode = 'development',
    [switch]$Offline,
    [ValidateRange(1024, 65535)][int]$FrontendPort = 3000,
    [ValidateRange(1024, 65535)][int]$BackendPort = 8788,
    [switch]$CheckOnly,
    [ValidateRange(1, 120)][int]$StartupTimeoutSeconds = 45
)

$ErrorActionPreference = 'Stop'
$taskRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$taskWeb = Join-Path $taskRoot 'apps/benchmark-web'
if ($FrontendPort -eq $BackendPort) { throw 'FrontendPort and BackendPort must differ.' }
if ($Offline -and $Mode -ne 'production') { throw 'Offline requires -Mode production and a verified local build.' }
. (Join-Path $PSScriptRoot 'local_console_processes.ps1')
. (Join-Path $PSScriptRoot 'local_console_secrets.ps1')
$taskLocalConfig = $null
$taskConfigPath = Join-Path $taskRoot '.local/environment.json'
if (Test-Path -LiteralPath $taskConfigPath -PathType Leaf) {
    Assert-ConsoleRegularFile -Path $taskConfigPath
    $taskLocalConfig = Get-Content -LiteralPath $taskConfigPath -Raw | ConvertFrom-Json
}

function Resolve-ConsoleTool {
    param([string]$Name, [string]$Override, [string[]]$Candidates, [switch]$Optional)
    if ($Override) { $Candidates = @($Override) }
    foreach ($taskCandidate in $Candidates) {
        if (-not $taskCandidate) { continue }
        if (([IO.Path]::IsPathRooted($taskCandidate)) -and (Test-Path -LiteralPath $taskCandidate -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $taskCandidate).Path
        }
        $taskCommand = Get-Command $taskCandidate -CommandType Application,ExternalScript -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($taskCommand -and (Test-Path -LiteralPath $taskCommand.Source -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $taskCommand.Source).Path
        }
    }
    if (-not $Optional -or $Override) { throw "$Name was not found. Supply -$Name with its absolute executable path." }
    return $null
}

# Never silently start under a global Python or the Microsoft Store alias.
$taskVectorPython = Join-Path $taskRoot '.venv-vector/Scripts/python.exe'
$taskCorePython = Join-Path $taskRoot '.venv/Scripts/python.exe'
$taskPythonCandidates = if ($RuntimeProfile -eq 'core') { @($taskCorePython) }
    elseif ($RuntimeProfile -eq 'vector') { @($taskVectorPython) }
    elseif (Test-Path -LiteralPath $taskVectorPython -PathType Leaf) { @($taskVectorPython) }
    else { @($taskCorePython) }
$taskPython = Resolve-ConsoleTool -Name Python -Override $Python -Candidates $taskPythonCandidates
$taskNode = Resolve-ConsoleTool -Name Node -Override $Node -Candidates @('node.exe',
    (Join-Path $env:ProgramFiles 'nodejs/node.exe'), $taskLocalConfig.node)
$taskNodeDirectory = Split-Path $taskNode -Parent
$taskPnpmCandidates = @('pnpm.cmd', 'pnpm.exe', (Join-Path $taskNodeDirectory 'pnpm.cmd'),
    (Join-Path $taskNodeDirectory 'node_modules/pnpm/bin/pnpm.cjs'),
    (Join-Path $taskNodeDirectory '../node_modules/pnpm/bin/pnpm.cjs'))
if ($env:PNPM_HOME) { $taskPnpmCandidates += Join-Path $env:PNPM_HOME 'pnpm.cmd' }
if ($env:LOCALAPPDATA) { $taskPnpmCandidates += Join-Path $env:LOCALAPPDATA 'pnpm/pnpm.cmd' }
$taskPnpmCandidates += @($taskLocalConfig.pnpm_cli, $taskLocalConfig.pnpm_wrapper)
$taskPnpm = Resolve-ConsoleTool -Name Pnpm -Override $Pnpm -Candidates $taskPnpmCandidates -Optional
foreach ($taskExecutable in @($taskPython, $taskNode)) {
    if ([IO.Path]::GetExtension($taskExecutable) -ne '.exe') { throw "Expected a direct .exe for process ownership: $taskExecutable" }
}
foreach ($taskPort in @($FrontendPort, $BackendPort)) {
    if (Get-NetTCPConnection -State Listen -LocalPort $taskPort -ErrorAction SilentlyContinue) {
        throw "Port $taskPort is already listening; existing services were not stopped."
    }
}
if (-not (Test-Path -LiteralPath (Join-Path $taskWeb 'node_modules/vinext/dist/cli.js') -PathType Leaf)) {
    throw 'Frontend dependencies are missing. In apps/benchmark-web run pnpm install --frozen-lockfile with the configured pnpm executable.'
}
if ($Mode -eq 'production') {
    $taskBuildCheck = & $taskPython (Join-Path $PSScriptRoot 'console_build.py') verify --node $taskNode
    if ($LASTEXITCODE -ne 0) { throw "Production build verification failed: $taskBuildCheck" }
}
if ($CheckOnly) {
    [pscustomobject]@{ repository_root = $taskRoot; python = $taskPython; node = $taskNode; pnpm = $taskPnpm
        python_version = ((& $taskPython --version) -join ''); node_version = ((& $taskNode --version) -join '')
        frontend_dependencies = 'present'; ports = 'available'; services_started = $false
        mode = $Mode; offline = [bool]$Offline; frontend_port = $FrontendPort; backend_port = $BackendPort } | ConvertTo-Json
    return
}

$taskLocal = Join-Path $taskRoot '.local'
$taskLock = Enter-ConsoleControlLock -Directory $taskLocal
$taskStatePath = Join-Path $taskLocal 'console-state.json'
$taskBackendIdentity, $taskFrontendIdentity = $null, $null
$taskState = $null
$taskPreviousEnvironment = @{}
try {
    Assert-ConsoleRegularFile -Path $taskStatePath
    if (Test-Path -LiteralPath $taskStatePath) {
        $taskOldState = Get-Content -LiteralPath $taskStatePath -Raw | ConvertFrom-Json
        if ($taskOldState.schema_version -ne 'sylph-tr.local-console/2' -or
                $taskOldState.repository_root -ne $taskRoot -or
                $taskOldState.owner_script -ne $PSCommandPath) {
            throw 'Existing console state has no compatible ownership record. Inspect it before removing the stale state; no process was stopped.'
        }
        foreach ($taskOldIdentity in @($taskOldState.processes.backend, $taskOldState.processes.frontend)) {
            if ($null -ne (Get-MatchingConsoleProcess -Identity $taskOldIdentity)) {
                throw 'A recorded console process is still running. Use stop_local_console.ps1 before restarting.'
            }
        }
    }
    foreach ($taskPort in @($FrontendPort, $BackendPort)) {
        if (Get-NetTCPConnection -State Listen -LocalPort $taskPort -ErrorAction SilentlyContinue) {
            throw "Port $taskPort became occupied; no existing service was stopped."
        }
    }
    $taskLogs = Join-Path $taskRoot ('artifacts/local-console-' + [Guid]::NewGuid().ToString('N'))
    Assert-ConsoleDirectory -Directory $taskLogs
    $taskAuth = Join-Path $taskLocal 'console-auth'
    Assert-ConsoleDirectory -Directory $taskAuth
    $taskEnvironment = @{
        SYLPH_TR_CONSOLE_TOKEN = Get-LocalConsoleSecret -Directory $taskAuth -Name 'backend-token.txt'
        SYLPH_TR_BACKEND_URL = "http://127.0.0.1:$BackendPort"
        SYLPH_TR_PROXY_ALLOW_ANONYMOUS = '0'
        SYLPH_TR_PROXY_AUTH_MODE = 'local'
        SYLPH_TR_OFFLINE_CONSOLE = $(if ($Offline) { '1' } else { '0' })
        PYTHONPATH = Join-Path $taskRoot 'src'
        PYTHONUTF8 = '1'; PYTHONIOENCODING = 'utf-8'
    }
    if ($Offline) {
        $taskEnvironment.HF_HUB_OFFLINE = '1'
        $taskEnvironment.TRANSFORMERS_OFFLINE = '1'
    }
    if ($Mode -eq 'production') { $taskEnvironment.SYLPH_TR_DEPLOY_TARGET = 'node' }
    foreach ($taskKey in $taskEnvironment.Keys) {
        $taskPreviousEnvironment[$taskKey] = [Environment]::GetEnvironmentVariable($taskKey, 'Process')
        [Environment]::SetEnvironmentVariable($taskKey, $taskEnvironment[$taskKey], 'Process')
    }
    $taskBackend = Start-Process -FilePath $taskPython -WorkingDirectory $taskRoot -WindowStyle Hidden -PassThru `
        -ArgumentList @('-u', '-m', 'sylph_tr', 'benchmark', 'serve', '--host', '127.0.0.1', '--port', "$BackendPort",
            '--repository-root', '.', '--cases', 'benchmarks/sylph_tr_legacy/cases',
            '--artifacts-dir', 'artifacts/benchmark-api', '--allowed-origin', "http://localhost:$FrontendPort",
            '--allowed-origin', "http://127.0.0.1:$FrontendPort") `
        -RedirectStandardOutput (Join-Path $taskLogs 'backend.stdout.log') `
        -RedirectStandardError (Join-Path $taskLogs 'backend.stderr.log')
    $taskBackendIdentity = Get-ConsoleProcessIdentity -ProcessId $taskBackend.Id
    if ($null -eq $taskBackendIdentity) { throw "Backend exited immediately; inspect $taskLogs" }
    # Launch the locked local CLI directly; no global pnpm/node process wrapper.
    $taskFrontendArguments = if ($Mode -eq 'production') {
        @('../../tools/environment/start_node_console.mjs', '--hostname', '127.0.0.1', '--port', "$FrontendPort")
    } else { @('node_modules/vinext/dist/cli.js', 'dev', '--hostname', '127.0.0.1', '--port', "$FrontendPort") }
    $taskFrontend = Start-Process -FilePath $taskNode -WorkingDirectory $taskWeb -WindowStyle Hidden -PassThru `
        -ArgumentList $taskFrontendArguments `
        -RedirectStandardOutput (Join-Path $taskLogs 'frontend.stdout.log') `
        -RedirectStandardError (Join-Path $taskLogs 'frontend.stderr.log')
    $taskFrontendIdentity = Get-ConsoleProcessIdentity -ProcessId $taskFrontend.Id
    if ($null -eq $taskFrontendIdentity) { throw "Frontend exited immediately; inspect $taskLogs" }
    $taskState = [pscustomobject]@{
        schema_version = 'sylph-tr.local-console/2'; repository_root = $taskRoot; owner_script = $PSCommandPath
        run_id = [Guid]::NewGuid().ToString('N'); started_utc = [datetime]::UtcNow.ToString('o'); status = 'starting'
        processes = @{ backend = $taskBackendIdentity; frontend = $taskFrontendIdentity }
        backend_pid = $taskBackendIdentity.pid; frontend_pid = $taskFrontendIdentity.pid
        python = $taskPython; node = $taskNode; pnpm = $taskPnpm; logs = $taskLogs; url = "http://127.0.0.1:$FrontendPort/"
        mode = $Mode; offline = [bool]$Offline; frontend_port = $FrontendPort; backend_port = $BackendPort
        authentication = 'loopback-only frontend without login; server-only backend token'
    }
    Write-ConsoleState -Path $taskStatePath -State $taskState
    $taskDeadline = (Get-Date).AddSeconds($StartupTimeoutSeconds)
    $taskReadinessError = 'Owned listeners or application responses are not ready.'
    do {
        if ($null -eq (Get-MatchingConsoleProcess $taskBackendIdentity) -or
                $null -eq (Get-MatchingConsoleProcess $taskFrontendIdentity)) { throw "A console process exited; inspect $taskLogs" }
        $taskReady = (Test-ConsoleListenerOwned -Identity $taskFrontendIdentity -Port $FrontendPort) -and
            (Test-ConsoleListenerOwned -Identity $taskBackendIdentity -Port $BackendPort)
        if ($taskReady -and $Mode -eq 'production') {
            try {
                $taskPing = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$BackendPort/api/health?probe=liveness" -TimeoutSec 2 -MaximumRedirection 0
                $taskPage = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$FrontendPort/" -TimeoutSec 2 -MaximumRedirection 0
                $taskAlive = $taskPing.Content | ConvertFrom-Json
                $taskReady = $taskPing.StatusCode -eq 200 -and $taskAlive.status -eq 'alive' -and $taskPage.StatusCode -eq 200
                # SSR HTML alone can conceal failed hydration (e.g. Windows
                # static-cache path separators). Check every emitted JS/CSS.
                $taskAssets = @(Get-ChildItem -LiteralPath (Join-Path $taskWeb 'dist/client/assets') -File | Where-Object { $_.Extension -in '.js', '.css' })
                if (-not $taskAssets.Count) { $taskReady = $false }
                foreach ($taskAsset in $taskAssets) {
                    $taskAssetReply = Invoke-WebRequest -UseBasicParsing -Uri ("http://127.0.0.1:$FrontendPort/assets/" + [Uri]::EscapeDataString($taskAsset.Name)) -TimeoutSec 2 -MaximumRedirection 0
                    $taskAssetBytes = $taskAssetReply.RawContentStream.ToArray()
                    if ($taskAssetReply.StatusCode -ne 200 -or -not (Test-ConsoleAssetBytes -Received $taskAssetBytes -Path $taskAsset.FullName)) {
                        $taskReady = $false
                        $taskReadinessError = "Static asset response differs from build: $($taskAsset.Name)"
                    }
                }
            } catch { $taskReady = $false; $taskReadinessError = $_.Exception.Message }
        }
        if ($taskReady) { break }
        Start-Sleep -Milliseconds 300
    } while ((Get-Date) -lt $taskDeadline)
    if (-not $taskReady) { throw "Console startup timed out: $taskReadinessError; inspect $taskLogs" }
    $taskState.status = 'running'
    Write-ConsoleState -Path $taskStatePath -State $taskState
    $taskState | ConvertTo-Json -Depth 5
} catch {
    $taskFailure = $_
    $taskCleaned = $true
    foreach ($taskIdentity in @($taskFrontendIdentity, $taskBackendIdentity)) {
        if ($null -ne $taskIdentity) {
            try { Stop-ConsoleOwnedProcess -Identity $taskIdentity }
            catch { $taskCleaned = $false; Write-Warning "Could not clean up a recorded console process: $($_.Exception.Message)" }
        }
    }
    if ($taskCleaned -and $null -ne $taskState -and (Test-Path -LiteralPath $taskStatePath)) {
        $taskSavedState = Get-Content -LiteralPath $taskStatePath -Raw | ConvertFrom-Json
        if ($taskSavedState.run_id -eq $taskState.run_id) { Remove-Item -LiteralPath $taskStatePath }
    }
    throw $taskFailure
} finally {
    foreach ($taskKey in $taskPreviousEnvironment.Keys) {
        if ($null -eq $taskPreviousEnvironment[$taskKey]) {
            # PowerShell 7.5+ distinguishes an empty environment value from a
            # removed one; ordinary $null is converted to an empty string.
            [Environment]::SetEnvironmentVariable($taskKey, [System.Management.Automation.Language.NullString]::Value, 'Process')
        } else {
            [Environment]::SetEnvironmentVariable($taskKey, $taskPreviousEnvironment[$taskKey], 'Process')
        }
    }
    $taskLock.Dispose()
}
