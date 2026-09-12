param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$TamarinArguments
)

$ErrorActionPreference = "Stop"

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
    '-d', 'Ubuntu-24.04',
    '--cd', $wslWorkingDirectory,
    '--', '/usr/local/bin/tamarin-prover'
) + $TamarinArguments

& wsl.exe @commandArguments
exit $LASTEXITCODE
