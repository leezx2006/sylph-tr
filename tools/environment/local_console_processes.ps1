# Shared process bookkeeping. No service is started when this file is dot-sourced.
function Test-ConsoleAssetBytes {
    param([Parameter(Mandatory = $true)][byte[]]$Received,
          [Parameter(Mandatory = $true)][string]$Path)
    # A Python-launched Windows PowerShell can inherit a PS7 module path where
    # Get-FileHash is unavailable. Hash both streams without module autoload.
    $taskDigest = [Security.Cryptography.SHA256]::Create()
    $taskFile = $null
    try {
        $taskFile = [IO.File]::OpenRead($Path)
        $taskExpected = [BitConverter]::ToString($taskDigest.ComputeHash($taskFile))
        $taskReceived = [BitConverter]::ToString($taskDigest.ComputeHash($Received))
        return $taskExpected -ceq $taskReceived
    } finally {
        if ($null -ne $taskFile) { $taskFile.Dispose() }
        $taskDigest.Dispose()
    }
}

function Assert-ConsoleDirectory {
    param([Parameter(Mandatory = $true)][string]$Directory)
    $taskDirectory = [IO.Path]::GetFullPath($Directory)
    $taskAncestor = $taskDirectory
    while ($taskAncestor) {
        if ((Test-Path -LiteralPath $taskAncestor) -and
                ((Get-Item -LiteralPath $taskAncestor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Console paths must not traverse a link: $taskAncestor"
        }
        $taskParent = Split-Path -Parent $taskAncestor
        if ($taskParent -eq $taskAncestor) { break }
        $taskAncestor = $taskParent
    }
    New-Item -ItemType Directory -Path $taskDirectory -Force | Out-Null
}

function Assert-ConsoleRegularFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    if ((Test-Path -LiteralPath $Path) -and
            ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Console files must not be links: $Path"
    }
}

function Get-ConsoleProcessIdentity {
    param([Parameter(Mandatory = $true)][int]$ProcessId)
    $taskProcess = Get-CimInstance Win32_Process -Filter "ProcessId = $ProcessId" -ErrorAction Stop
    if ($null -eq $taskProcess) { return $null }
    if (-not $taskProcess.ExecutablePath -or -not $taskProcess.CommandLine -or -not $taskProcess.CreationDate) {
        throw "Cannot establish process identity for PID $ProcessId; no process was stopped."
    }
    [pscustomobject]@{
        pid = [int]$taskProcess.ProcessId
        started_utc = $taskProcess.CreationDate.ToUniversalTime().ToString('o')
        executable_path = [string]$taskProcess.ExecutablePath
        command_line = [string]$taskProcess.CommandLine
    }
}

function Get-MatchingConsoleProcess {
    param([Parameter(Mandatory = $true)]$Identity)
    if (-not $Identity.pid -or -not $Identity.started_utc -or -not $Identity.executable_path -or -not $Identity.command_line) {
        throw 'Console process record lacks its creation time, executable, or command line; refusing to stop it.'
    }
    $taskCurrent = Get-ConsoleProcessIdentity -ProcessId ([int]$Identity.pid)
    if ($null -eq $taskCurrent) { return $null }
    # ConvertFrom-Json in newer PowerShell can materialize ISO strings as
    # DateTime values. Compare the canonical UTC instant on both versions.
    $taskExpectedStarted = ([datetime]$Identity.started_utc).ToUniversalTime().ToString('o')
    if ($taskCurrent.started_utc -cne $taskExpectedStarted -or
            $taskCurrent.command_line -cne $Identity.command_line -or
            -not [string]::Equals($taskCurrent.executable_path, $Identity.executable_path, [StringComparison]::OrdinalIgnoreCase)) {
        throw "PID $($Identity.pid) no longer matches the recorded console process; refusing to stop it."
    }
    return $taskCurrent
}

function Get-ConsoleOwnedProcesses {
    param([Parameter(Mandatory = $true)]$Identity)
    if ($null -eq (Get-MatchingConsoleProcess -Identity $Identity)) { return }
    # Capture descendants while the verified parent is alive. Do not discover
    # new descendants after killing it: its PID could already have been reused.
    $taskSnapshot = @(Get-CimInstance Win32_Process -ErrorAction Stop)
    $taskOwned = @($Identity)
    $taskFrontier = @($Identity)
    $taskSeen = @{}
    $taskSeen[[int]$Identity.pid] = $true
    while ($taskFrontier.Count -gt 0) {
        $taskNext = @()
        foreach ($taskParent in $taskFrontier) {
            foreach ($taskChild in $taskSnapshot) {
                if (-not $taskSeen.ContainsKey([int]$taskChild.ProcessId) -and $taskChild.CreationDate -and
                        $taskChild.ParentProcessId -eq $taskParent.pid -and
                        $taskChild.CreationDate.ToUniversalTime() -ge [datetime]::Parse($taskParent.started_utc).ToUniversalTime()) {
                    $taskChildIdentity = Get-ConsoleProcessIdentity -ProcessId ([int]$taskChild.ProcessId)
                    if ($null -ne $taskChildIdentity -and
                            $taskChildIdentity.started_utc -ceq $taskChild.CreationDate.ToUniversalTime().ToString('o')) {
                        $taskNext += $taskChildIdentity
                        $taskSeen[[int]$taskChild.ProcessId] = $true
                    }
                }
            }
        }
        $taskOwned += $taskNext
        $taskFrontier = $taskNext
    }
    return $taskOwned
}

function Test-ConsoleListenerOwned {
    param([Parameter(Mandatory = $true)]$Identity, [Parameter(Mandatory = $true)][int]$Port)
    $taskListeners = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
    if (-not $taskListeners.Count) { return $false }
    $taskOwnedIds = @(Get-ConsoleOwnedProcesses -Identity $Identity | ForEach-Object { $_.pid })
    foreach ($taskListener in $taskListeners) {
        if ($taskOwnedIds -notcontains [int]$taskListener.OwningProcess) {
            throw "Port $Port is owned by another process; no existing service will be stopped."
        }
    }
    return $true
}

function Stop-ConsoleOwnedProcess {
    param([Parameter(Mandatory = $true)]$Identity)
    $taskOwned = @(Get-ConsoleOwnedProcesses -Identity $Identity)
    # Stop the parent first so it cannot keep launching workers. Recheck every
    # captured child's full identity immediately before touching that PID.
    foreach ($taskEntry in $taskOwned) {
        if ($null -ne (Get-MatchingConsoleProcess -Identity $taskEntry)) {
            Stop-Process -Id ([int]$taskEntry.pid) -Force -ErrorAction Stop
        }
    }
}

function Write-ConsoleState {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)]$State)
    Assert-ConsoleRegularFile -Path $Path
    $taskTemporary = Join-Path (Split-Path $Path -Parent) ('console-state-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($taskTemporary, ($State | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding $false))
        Move-Item -LiteralPath $taskTemporary -Destination $Path -Force
    } finally {
        if (Test-Path -LiteralPath $taskTemporary) { Remove-Item -LiteralPath $taskTemporary }
    }
}

function Enter-ConsoleControlLock {
    param([Parameter(Mandatory = $true)][string]$Directory)
    Assert-ConsoleDirectory -Directory $Directory
    $taskLockPath = Join-Path $Directory 'console-control.lock'
    Assert-ConsoleRegularFile -Path $taskLockPath
    try {
        return [IO.File]::Open($taskLockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    } catch {
        throw 'Another console start/stop operation is running, or its lock cannot be opened.'
    }
}
