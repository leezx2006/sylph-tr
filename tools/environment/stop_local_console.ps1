param([switch]$CheckOnly)
$ErrorActionPreference = 'Stop'
$taskRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
. (Join-Path $PSScriptRoot 'local_console_processes.ps1')
$taskLocal = Join-Path $taskRoot '.local'
$taskLock = Enter-ConsoleControlLock -Directory $taskLocal
try {
    $taskStatePath = Join-Path $taskLocal 'console-state.json'
    Assert-ConsoleRegularFile -Path $taskStatePath
    if (-not (Test-Path -LiteralPath $taskStatePath)) { Write-Output 'No recorded local console; no process was stopped.'; return }
    $taskState = Get-Content -LiteralPath $taskStatePath -Raw | ConvertFrom-Json
    $taskOwnerScript = Join-Path $PSScriptRoot 'start_local_console.ps1'
    if ($taskState.schema_version -ne 'sylph-tr.local-console/2' -or
            $taskState.repository_root -ne $taskRoot -or $taskState.owner_script -ne $taskOwnerScript) {
        throw 'Console state is not owned by this workspace launcher; no process was stopped.'
    }
    # Validate ALL roots before stopping any. Creation time defeats PID reuse;
    # executable and exact command line guard against unrelated process records.
    $taskIdentities = @($taskState.processes.frontend, $taskState.processes.backend)
    $taskRunning = @($taskIdentities | ForEach-Object { Get-MatchingConsoleProcess -Identity $_ })
    if ($CheckOnly) {
        [pscustomobject]@{ owned_running_pids = @($taskRunning | ForEach-Object { $_.pid }); services_stopped = $false } | ConvertTo-Json
        return
    }
    foreach ($taskIdentity in $taskIdentities) { Stop-ConsoleOwnedProcess -Identity $taskIdentity }
    Remove-Item -LiteralPath $taskStatePath
    Write-Output 'Recorded local console processes stopped. Credentials and logs were preserved.'
} finally { $taskLock.Dispose() }
