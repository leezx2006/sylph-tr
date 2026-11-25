# This is a transparent argv adapter, not an advanced PowerShell function.
# Common parameter binding would interpret Lean's -o as -OutVariable/-OutBuffer.
$LakeArguments = @($args)

$ErrorActionPreference = 'Stop'
$taskDistribution = if ($null -ne $env:SYLPH_TR_WSL_DISTRIBUTION) { $env:SYLPH_TR_WSL_DISTRIBUTION } else { 'Ubuntu-24.04' }
if ($taskDistribution -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$') { throw 'Invalid SYLPH_TR_WSL_DISTRIBUTION.' }

function Convert-ToLakeWslPath {
    param([Parameter(Mandatory = $true)][string]$WindowsPath)
    $taskResolved = [System.IO.Path]::GetFullPath($WindowsPath)
    if ($taskResolved.Length -lt 3 -or $taskResolved[1] -ne ':') {
        throw "Only drive-qualified Windows paths can be bridged to WSL: $taskResolved"
    }
    $taskDrive = [char]::ToLowerInvariant($taskResolved[0])
    $taskSuffix = $taskResolved.Substring(3).Replace('\', '/')
    if ($taskSuffix) { return "/mnt/$taskDrive/$taskSuffix" }
    return "/mnt/$taskDrive"
}

$taskWslCwd = Convert-ToLakeWslPath -WindowsPath (Get-Location).Path
$taskMappedArguments = foreach ($taskArgument in $LakeArguments) {
    # LeanKernelClient creates a Windows temporary Probe.lean file.  Both
    # cwd and absolute file arguments must refer to that same file in WSL.
    if ($taskArgument -match '^[A-Za-z]:[\\/]') {
        Convert-ToLakeWslPath -WindowsPath $taskArgument
    } else {
        $taskArgument
    }
}
$taskLakeCommand = @('/opt/lean-4.33.0-linux/bin/lake')
if ($env:LEAN_PATH) {
    $taskSearchPaths = @($env:LEAN_PATH.Split(';') | ForEach-Object {
        if ($_ -match '^[A-Za-z]:[\\/]') { Convert-ToLakeWslPath -WindowsPath $_ } else { $_ }
    })
    $taskLakeCommand = @('/usr/bin/env', ('LEAN_PATH=' + ($taskSearchPaths -join ':'))) + $taskLakeCommand
}
$taskCommandArguments = @(
    '-d', $taskDistribution, '--cd', $taskWslCwd,
    '--'
) + $taskLakeCommand + $taskMappedArguments
if ($env:SYLPH_TR_LEAN_LEASE_FILE) {
    $taskSupervisor = Convert-ToLakeWslPath -WindowsPath (Join-Path $PSScriptRoot 'lean_process_supervisor.py')
    $taskLease = Convert-ToLakeWslPath -WindowsPath $env:SYLPH_TR_LEAN_LEASE_FILE
    $taskCommandArguments = @(
        '-d', $taskDistribution, '--cd', $taskWslCwd, '--exec', '/usr/bin/python3',
        $taskSupervisor, '--lease', $taskLease, '--timeout', $env:SYLPH_TR_LEAN_TIMEOUT_SECONDS,
        '--token', $env:SYLPH_TR_LEAN_OWNER_TOKEN, '--command-sha256', $env:SYLPH_TR_LEAN_COMMAND_SHA256,
        '--'
    ) + $taskLakeCommand + $taskMappedArguments
}
& wsl.exe @taskCommandArguments
exit $LASTEXITCODE
