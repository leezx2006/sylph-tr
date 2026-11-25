param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$TamarinArguments
)

$ErrorActionPreference = "Stop"
$taskDistribution = if ($null -ne $env:SYLPH_TR_WSL_DISTRIBUTION) { $env:SYLPH_TR_WSL_DISTRIBUTION } else { 'Ubuntu-24.04' }
if ($taskDistribution -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$') { throw 'Invalid SYLPH_TR_WSL_DISTRIBUTION.' }

function Convert-ToWslPath {
    param([Parameter(Mandatory = $true)][string]$WindowsPath)

    $resolved = [System.IO.Path]::GetFullPath($WindowsPath)
    if ($resolved.Length -lt 3 -or $resolved[1] -ne ':') {
        throw "Only drive-qualified Windows paths can be bridged to WSL: $resolved"
    }
    $drive = [char]::ToLowerInvariant($resolved[0])
    $suffix = $resolved.Substring(3).Replace('\', '/')
    if ($suffix) {
        return "/mnt/$drive/$suffix"
    }
    return "/mnt/$drive"
}

$wslWorkingDirectory = Convert-ToWslPath -WindowsPath (Get-Location).Path
$commandArguments = @(
    '-d', $taskDistribution,
    '--cd', $wslWorkingDirectory,
    '--', '/usr/local/bin/tamarin-prover'
) + $TamarinArguments

& wsl.exe @commandArguments
exit $LASTEXITCODE
