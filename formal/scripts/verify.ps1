param(
    [string]$LakePath = ""
)

$ErrorActionPreference = "Stop"
$artifactRoot = Split-Path -Parent $PSScriptRoot

if ($LakePath) {
    $lakeExecutable = $LakePath
} elseif ($env:ELAN_HOME -and (Test-Path (Join-Path $env:ELAN_HOME "bin\lake.exe"))) {
    $lakeExecutable = Join-Path $env:ELAN_HOME "bin\lake.exe"
} else {
    $lakeCommand = Get-Command lake -ErrorAction SilentlyContinue
    if (-not $lakeCommand) {
        throw "lake was not found; install the pinned Lean toolchain with elan"
    }
    $lakeExecutable = $lakeCommand.Source
}

Push-Location $artifactRoot
try {
    $checksumManifest = Join-Path $artifactRoot "SOURCE_SHA256SUMS"
    foreach ($line in Get-Content -LiteralPath $checksumManifest) {
        if (-not $line.Trim()) {
            continue
        }
        $parts = $line -split '\s{2}', 2
        if ($parts.Count -ne 2) {
            throw "Malformed checksum manifest line: $line"
        }
        $expectedHash = $parts[0].ToLowerInvariant()
        $sourcePath = Join-Path $artifactRoot ($parts[1] -replace '/', '\')
        if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
            throw "Manifest source file is missing: $($parts[1])"
        }
        $actualHash = (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "Checksum mismatch: $($parts[1])"
        }
    }
    Write-Output "integrity=pass"

    & $lakeExecutable build
    if ($LASTEXITCODE -ne 0) {
        throw "Lean build failed"
    }

    & $lakeExecutable env lean Audit.lean
    if ($LASTEXITCODE -ne 0) {
        throw "Axiom audit failed"
    }

    $leanFiles = Get-ChildItem (Join-Path $artifactRoot "SylphTRFormal") -Filter "*.lean" -File
    $theoremCount = ($leanFiles | Select-String -Pattern '^theorem\s+' | Measure-Object).Count
    $auditCount = (Select-String -Path (Join-Path $artifactRoot "Audit.lean") -Pattern '^#print axioms\s+' | Measure-Object).Count
    $placeholderPattern = '(^|\s)(sorry|admit)(\s|$)|^\s*axiom\s+'
    $placeholders = ($leanFiles | Select-String -Pattern $placeholderPattern | Measure-Object).Count

    Write-Output "theorems=$theoremCount"
    Write-Output "audited=$auditCount"
    Write-Output "placeholders=$placeholders"

    if ($theoremCount -ne 151) {
        throw "Expected 151 theorem declarations"
    }
    if ($auditCount -ne $theoremCount) {
        throw "Every theorem must have a #print axioms entry"
    }
    if ($placeholders -ne 0) {
        throw "Proof placeholders or project axioms were found"
    }

    Write-Output "RESULT=PASS"
} finally {
    Pop-Location
}
