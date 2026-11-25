"""Exercise Windows launcher ownership without starting any service or model."""
from pathlib import Path
import json
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
SHELLS = [path for path in (shutil.which('powershell'), shutil.which('pwsh')) if path]
NODE = shutil.which('node')
pytestmark = pytest.mark.skipif(sys.platform != 'win32' or not SHELLS or not NODE, reason='Windows launcher with Node')


@pytest.mark.parametrize('shell', SHELLS)
def test_static_asset_bytes_with_unavailable_hash_cmdlet(tmp_path, shell):
    asset = tmp_path/'asset.js'
    asset.write_bytes(b'actual browser asset')
    module = ROOT/'tools/environment/local_console_processes.ps1'
    command = r'''
$ErrorActionPreference='Stop'
. '__MODULE__'
$PSModuleAutoLoadingPreference='None'
function Get-FileHash { throw 'Hash cmdlet must not be invoked by startup' }
$bytes=[IO.File]::ReadAllBytes('__ASSET__')
if (-not (Test-ConsoleAssetBytes -Received $bytes -Path '__ASSET__')) { throw 'matching bytes rejected' }
$bytes[0]=0
if (Test-ConsoleAssetBytes -Received $bytes -Path '__ASSET__') { throw 'wrong bytes accepted' }
$rejected=$false
try { $null=Test-ConsoleAssetBytes -Received $bytes -Path '__ASSET__.missing' } catch { $rejected=$true }
if (-not $rejected) { throw 'missing asset accepted' }
'asset content checked without optional hash module'
'''.replace('__MODULE__', str(module).replace("'", "''")).replace('__ASSET__', str(asset).replace("'", "''"))
    result = subprocess.run([shell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', command],
                            capture_output=True, text=True, encoding='utf-8', timeout=15)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'asset content checked without optional hash module'


@pytest.mark.parametrize('shell', SHELLS)
def test_launcher_lifecycle_ownership_and_failure_cleanup_without_real_services(tmp_path, shell):
    scripts = tmp_path / 'tools' / 'environment'
    scripts.mkdir(parents=True)
    for name in ('start_local_console.ps1', 'stop_local_console.ps1', 'local_console_secrets.ps1', 'local_console_processes.ps1'):
        shutil.copy2(ROOT / 'tools' / 'environment' / name, scripts / name)
    interpreter = tmp_path / '.venv' / 'Scripts' / 'python.exe'
    interpreter.parent.mkdir(parents=True)
    interpreter.write_bytes(b'Not executable: Start-Process is mocked in this fixture.')
    frontend = tmp_path / 'apps' / 'benchmark-web' / 'node_modules' / 'vinext' / 'dist' / 'cli.js'
    frontend.parent.mkdir(parents=True)
    frontend.write_text('// Never executed by this test.\n')
    command = r'''
$ErrorActionPreference = 'Stop'
$fixtureRoot = '__ROOT__'
$fixtureStart = Join-Path $fixtureRoot 'tools/environment/start_local_console.ps1'
$fixtureStop = Join-Path $fixtureRoot 'tools/environment/stop_local_console.ps1'
$fixtureStatePath = Join-Path $fixtureRoot '.local/console-state.json'
$fixtureData = @{ next = 500000; processes = @{}; stopped = (New-Object 'Collections.Generic.List[int]'); frontend_fail = $false; port_race = $false; timeout = $false }
function Assert-Fixture { param($Condition, [string]$Message); if (-not $Condition) { throw $Message } }
function Start-Process {
    param($FilePath, $WorkingDirectory, $WindowStyle, [switch]$PassThru, $ArgumentList, $RedirectStandardOutput, $RedirectStandardError)
    Assert-Fixture ($WindowStyle -eq 'Hidden') 'visible child process'
    Assert-Fixture ($env:TAMARIN_PROVER -eq 'fixture-explicit-tamarin') 'explicit prover configuration was replaced'
    Assert-Fixture ($env:SYLPH_TR_PROXY_AUTH_MODE -eq 'local') 'frontend did not use loopback-only access'
    Assert-Fixture ($env:SYLPH_TR_CONSOLE_TOKEN -match '^[a-fA-F0-9]{64}$') 'server-only backend token missing'
    $fixturePort = if ($ArgumentList -contains '8788') { 8788 } else { 3000 }
    if ($fixturePort -eq 3000 -and $fixtureData.frontend_fail) { throw 'fixture frontend launch failure' }
    $fixtureData.next++
    $fixtureId = $fixtureData.next
    $fixtureData.processes[$fixtureId] = [pscustomobject]@{
        ProcessId = $fixtureId; ParentProcessId = 0; CreationDate = [datetime]::UtcNow
        ExecutablePath = $FilePath; CommandLine = ('mock owned command ' + $fixtureId); Port = $fixturePort
    }
    [pscustomobject]@{ Id = $fixtureId }
}
function Get-CimInstance {
    param($ClassName, $Filter)
    if ($Filter -match '^ProcessId = (\d+)$') { return $fixtureData.processes[[int]$Matches[1]] }
    return @($fixtureData.processes.Values)
}
function Get-NetTCPConnection {
    param($State, $LocalPort)
    if ($fixtureData.timeout) { return }
    foreach ($fixtureProcess in @($fixtureData.processes.Values)) {
        if ($fixtureProcess.Port -eq $LocalPort) {
            $fixtureOwner = if ($fixtureData.port_race) { 1 } else { $fixtureProcess.ProcessId }
            [pscustomobject]@{ OwningProcess = $fixtureOwner }
        }
    }
}
function Stop-Process {
    param([int]$Id, [switch]$Force)
    Assert-Fixture ($fixtureData.processes.ContainsKey($Id)) 'attempted to stop an unowned process'
    $fixtureData.stopped.Add($Id)
    $fixtureData.processes.Remove($Id)
}
$env:TAMARIN_PROVER = 'fixture-explicit-tamarin'
$fixtureOriginalConsoleToken = $env:SYLPH_TR_CONSOLE_TOKEN
$fixtureJson = & $fixtureStart -Node '__NODE__'
$fixtureState = $fixtureJson | ConvertFrom-Json
Assert-Fixture ($fixtureState.python -eq (Join-Path $fixtureRoot '.venv/Scripts/python.exe')) 'did not choose workspace venv'
Assert-Fixture ($fixtureState.status -eq 'running' -and $fixtureData.processes.Count -eq 2) 'did not record both owned roots'
Assert-Fixture ($env:SYLPH_TR_CONSOLE_TOKEN -ceq $fixtureOriginalConsoleToken) 'launcher leaked its token into caller environment'
$fixtureBackendToken = [IO.File]::ReadAllText((Join-Path $fixtureRoot '.local/console-auth/backend-token.txt'))
$fixtureLegacyPath = Join-Path $fixtureRoot '.local/console-auth/browser-session-token.txt'
Assert-Fixture (-not (Test-Path -LiteralPath $fixtureLegacyPath)) 'launcher created an obsolete browser login secret'
Assert-Fixture (-not $fixtureJson.Contains($fixtureBackendToken)) 'state disclosed a credential'
$fixtureRejected = $false
try { & $fixtureStart -Node '__NODE__' | Out-Null } catch { $fixtureRejected = $true }
Assert-Fixture ($fixtureRejected -and $fixtureData.processes.Count -eq 2 -and $fixtureData.stopped.Count -eq 0) 'duplicate start touched existing services'
foreach ($fixtureField in @('started_utc', 'executable_path', 'command_line')) {
    $fixtureBadState = $fixtureJson | ConvertFrom-Json
    $fixtureBadState.processes.backend.$fixtureField = 'unrelated or reused process'
    $fixtureBadState | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $fixtureStatePath -Encoding UTF8
    $fixtureRejected = $false
    try { & $fixtureStop | Out-Null } catch { $fixtureRejected = $true }
    Assert-Fixture ($fixtureRejected -and $fixtureData.stopped.Count -eq 0) 'stop touched a process before validating every root'
}
[IO.File]::WriteAllText($fixtureStatePath, $fixtureJson)
& $fixtureStop -CheckOnly | Out-Null
Assert-Fixture ($fixtureData.stopped.Count -eq 0 -and (Test-Path -LiteralPath $fixtureStatePath)) 'stop CheckOnly modified service state'
& $fixtureStop | Out-Null
Assert-Fixture ($fixtureData.processes.Count -eq 0 -and $fixtureData.stopped.Count -eq 2) 'owned roots not stopped'
Assert-Fixture (-not (Test-Path -LiteralPath $fixtureStatePath)) 'stopped state remained active'
$fixtureSessionToken = 'f' * 64
[IO.File]::WriteAllText($fixtureLegacyPath, $fixtureSessionToken)
& $fixtureStart -Node '__NODE__' | Out-Null
Assert-Fixture ([IO.File]::ReadAllText($fixtureLegacyPath) -ceq $fixtureSessionToken) 'restart modified a pre-existing historical secret'
Assert-Fixture ([IO.File]::ReadAllText((Join-Path $fixtureRoot '.local/console-auth/backend-token.txt')) -ceq $fixtureBackendToken) 'restart rotated the backend credential'
# Descendants are owned through the verified live root, whereas a process with
# the same executable but a different parent must survive stop.
$fixtureRestarted = Get-Content -LiteralPath $fixtureStatePath -Raw | ConvertFrom-Json
$fixtureBackend = $fixtureData.processes[[int]$fixtureRestarted.backend_pid]
$fixtureData.processes[600001] = [pscustomobject]@{ ProcessId = 600001; ParentProcessId = $fixtureBackend.ProcessId; CreationDate = $fixtureBackend.CreationDate.AddMilliseconds(1); ExecutablePath = '__NODE__'; CommandLine = 'owned child'; Port = 0 }
$fixtureData.processes[600002] = [pscustomobject]@{ ProcessId = 600002; ParentProcessId = 600001; CreationDate = $fixtureBackend.CreationDate.AddMilliseconds(2); ExecutablePath = '__NODE__'; CommandLine = 'owned grandchild'; Port = 0 }
$fixtureData.processes[600003] = [pscustomobject]@{ ProcessId = 600003; ParentProcessId = 0; CreationDate = [datetime]::UtcNow; ExecutablePath = '__NODE__'; CommandLine = 'unrelated same executable'; Port = 0 }
& $fixtureStop | Out-Null
Assert-Fixture ($fixtureData.stopped.Contains(600001) -and $fixtureData.stopped.Contains(600002)) 'owned descendants not stopped'
Assert-Fixture ($fixtureData.processes.Count -eq 1 -and -not $fixtureData.stopped.Contains(600003)) 'unrelated same-name process was stopped'
$fixtureData.processes.Remove(600003)
foreach ($fixtureFailure in @('frontend_fail', 'port_race', 'timeout')) {
    $fixtureData[$fixtureFailure] = $true
    $fixtureRejected = $false
    try { & $fixtureStart -Node '__NODE__' -StartupTimeoutSeconds 1 | Out-Null } catch { $fixtureRejected = $true }
    Assert-Fixture ($fixtureRejected -and $fixtureData.processes.Count -eq 0) 'failed startup left its own process running'
    Assert-Fixture (-not (Test-Path -LiteralPath $fixtureStatePath)) 'failed startup left an active state record'
    Assert-Fixture (-not $fixtureData.stopped.Contains(1)) 'port race stopped another service'
    $fixtureData[$fixtureFailure] = $false
}
Write-Output 'launcher ownership checks passed without starting services'
'''.replace('__ROOT__', str(tmp_path).replace("'", "''")).replace('__NODE__', str(NODE).replace("'", "''"))
    result = subprocess.run([shell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', command],
                            capture_output=True, text=True, encoding='utf-8', timeout=45)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'launcher ownership checks passed without starting services'


@pytest.mark.parametrize('shell', SHELLS)
def test_production_launcher_rejects_missing_or_stale_build_before_start(tmp_path, shell):
    from unit.test_console_build_receipt import module
    scripts = tmp_path / 'tools/environment'
    scripts.mkdir(parents=True)
    for name in ('start_local_console.ps1', 'local_console_secrets.ps1', 'local_console_processes.ps1', 'console_build.py'):
        shutil.copy2(ROOT / 'tools/environment' / name, scripts / name)
    web = tmp_path / 'apps/benchmark-web'
    for name in ('app/page.tsx', 'node_modules/vinext/dist/cli.js', 'dist/server/index.js', 'dist/client/main.js'):
        path = web / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('fixture, not executed')
    command = [shell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', str(scripts/'start_local_console.ps1'), '-Python', sys.executable,
        '-Node', NODE, '-Mode', 'production', '-Offline', '-FrontendPort', '43300',
        '-BackendPort', '49788', '-CheckOnly']
    missing = subprocess.run(command, capture_output=True, timeout=20)
    assert missing.returncode != 0 and b'console.build_receipt_missing' in missing.stderr
    receipt = tmp_path/'.local/console-build.json'
    receipt.parent.mkdir()
    receipt.write_text(json.dumps({'schema_version': 'sylph-tr.console-build/1', 'target': 'node',
        'sources': module.source_files(web), 'assets': module.assets(web), 'node_sha256': module.digest(Path(NODE))}))
    valid = subprocess.run(command, capture_output=True, timeout=20)
    assert valid.returncode == 0, valid.stderr
    report = json.loads(valid.stdout)
    assert report['offline'] and report['mode'] == 'production' and not report['services_started']
    (web/'app/page.tsx').write_text('changed after build')
    stale = subprocess.run(command, capture_output=True, timeout=20)
    assert stale.returncode != 0 and b'console.frontend_source_changed' in stale.stderr
    assert not (tmp_path/'.local/console-state.json').exists()
