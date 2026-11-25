"""Configure and supervise one native Linux Sylph-TR deployment."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / '.local/server-deployment'
NODE_VERSION = '24.19.0'


def write_private(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    with path.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(text)
    path.chmod(0o600)


def configure():
    STATE.mkdir(parents=True, exist_ok=True)
    STATE.chmod(0o700)
    for name in ('backend-token.txt', 'browser-session-token.txt'):
        path = ROOT / '.local/console-auth' / name
        if not path.exists():
            write_private(path, secrets.token_hex(32) + '\n')
        elif path.is_symlink() or not path.read_text(encoding='utf-8').strip():
            raise ValueError('Invalid authentication file: ' + str(path))
        path.chmod(0o600)
    runtime = ROOT / '.local/lora/runtime.json'
    if not runtime.exists():
        payload = {'schema_version': 'sylph-tr.local-lora-runtime/1', 'enabled': True,
                   'python_executable': str(ROOT / '.venv-lora/bin/python'),
                   'base_model': str(ROOT / '.local/lora/base/Qwen2.5-Coder-7B-Instruct-c03e6d3'),
                   'base_manifest': str(ROOT / '.local/lora/base/base-identity.json'),
                   'artifacts': str(ROOT / '.local/lora/v7'), 'execution_profile': 'cuda_nf4_bf16',
                   'cpu_threads': 8, 'worker_mode': 'one_shot'}
        write_private(runtime, json.dumps(payload, indent=2) + '\n')
    provider = STATE / 'provider.env'
    if not provider.exists():
        write_private(provider, '# Optional upstream natural-language planning provider. LoRA only proposes Tamarin code.\nDEEPSEEK_API_KEY=\nDEEPSEEK_BASE_URL=https://api.deepseek.com\nDEEPSEEK_MODEL=deepseek-chat\n# Optional host-owned acceptance configuration:\n# SYLPH_TR_HOST_TASK_REGISTRY=/absolute/path/to/registry.json\n# SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE=/absolute/path/to/public-key-trust.json\n')
    print('Configuration ready. Browser login token file: ' + str(ROOT / '.local/console-auth/browser-session-token.txt'))


def environment():
    env = dict(os.environ)
    pointer = json.loads((STATE / 'rag-pointer.json').read_text(encoding='utf-8'))
    rag_release = (ROOT / pointer['release']).resolve()
    if not rag_release.is_relative_to(STATE.resolve()):
        raise ValueError('Native RAG release must stay in the deployment directory')
    paper_config = selected_paper_config(ROOT, STATE)
    toolroot = STATE / 'tools'
    temp = Path(tempfile.gettempdir()) / ('sylph-tr-' + hashlib.sha256(str(ROOT).encode()).hexdigest()[:16])
    if temp.is_symlink():
        raise ValueError('Runtime temporary directory must not be linked')
    temp.mkdir(mode=0o700, exist_ok=True)
    if temp.resolve().is_relative_to(ROOT.resolve()):
        raise ValueError('Runtime temporary directory must be outside the checkout')
    env.update(PATH=os.pathsep.join([str(toolroot / f'node-v{NODE_VERSION}-linux-x64/bin'),
                                   str(toolroot / 'toolchains/bin'), env.get('PATH', '')]),
               PYTHONPATH=str(ROOT / 'src'), PYTHONUNBUFFERED='1',
               TMPDIR=str(temp), TEMP=str(temp), TMP=str(temp), GHCRTS='-N2',
               SYLPH_TR_DEPLOY_TARGET='node', SYLPH_TR_PROXY_AUTH_MODE='local',
               SYLPH_TR_LOCAL_AUTO_LOGIN='0', SYLPH_TR_BACKEND_URL='http://127.0.0.1:8788',
               SYLPH_TR_CONSOLE_TOKEN=(ROOT / '.local/console-auth/backend-token.txt').read_text().strip(),
               SYLPH_TR_LOCAL_SESSION_TOKEN=(ROOT / '.local/console-auth/browser-session-token.txt').read_text().strip(),
               SYLPH_TR_LORA_CONFIG=str(ROOT / '.local/lora/runtime.json'),
               SYLPH_TR_RAG_RELEASE=str(rag_release),
               SYLPH_TR_PAPER_RAG_CONFIG=str(paper_config),
               OPENBLAS_NUM_THREADS='2', OMP_NUM_THREADS='2', MKL_NUM_THREADS='2', NUMEXPR_NUM_THREADS='2',
               TOKENIZERS_PARALLELISM='false',
               SYLPH_TR_LAKE_PATH=str(toolroot / 'toolchains/bin/lake'),
               SYLPH_TR_LEAN_LAKE_PATH=str(toolroot / 'toolchains/bin/lake'),
               TAMARIN_PROVER=str(toolroot / 'toolchains/bin/tamarin-prover'),
               HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1', HF_DATASETS_OFFLINE='1')
    # Credentials are configured on the rented machine and never bundled.
    for line in (STATE / 'provider.env').read_text(encoding='utf-8').splitlines():
        name, separator, value = line.strip().partition('=')
        if separator and name and not name.startswith('#'):
            env[name] = value.strip().strip('\"\'')
    return env


def selected_paper_config(root, state):
    pointer = json.loads((state / 'paper-rag-pointer.json').read_text(encoding='utf-8'))
    relative = pointer['config']
    if (not isinstance(relative, str) or not relative or '\\' in relative or ':' in relative
            or relative.startswith('/') or any(p in ('', '.', '..') for p in relative.split('/'))):
        raise ValueError('Paper RAG configuration must use a portable relative path')
    path = root / relative
    current = path
    while current != root:
        if current.is_symlink():
            raise ValueError('Paper RAG configuration cannot be linked')
        current = current.parent
    if not path.resolve().is_relative_to(state.resolve()):
        raise ValueError('Paper RAG configuration must stay in the deployment directory')
    with path.open('rb') as stream:
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    if actual != pointer['sha256']:
        raise ValueError('Selected paper RAG configuration identity mismatch')
    return path


def process_identity(pid):
    try:
        raw = Path(f'/proc/{pid}/stat').read_text()
        fields = raw.rsplit(')', 1)[1].split()
        return None if fields[0] == 'Z' else fields[19]
    except (OSError, IndexError):
        return None


def owned(row):
    actual = process_identity(row['pid'])
    return actual is not None and actual == row.get('start_ticks')


def stop_rows(rows):
    for row in rows:
        if owned(row):
            os.killpg(row['pid'], signal.SIGTERM)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and any(owned(row) for row in rows):
        time.sleep(0.2)
    for row in rows:
        if owned(row):
            os.killpg(row['pid'], signal.SIGKILL)


def request_json(path, env):
    request = Request('http://127.0.0.1:8788' + path,
                      headers={'Authorization': 'Bearer ' + env['SYLPH_TR_CONSOLE_TOKEN']})
    try:
        response = urlopen(request, timeout=120)
    except HTTPError as error:
        response = error
    with response:
        return response.status, json.load(response)


def start(host, port):
    env = environment()
    if (STATE / 'processes.json').exists():
        old = json.loads((STATE / 'processes.json').read_text())
        if any(owned(row) for row in old):
            raise ValueError('This deployment has a running process. Use status or stop first.')
    for bind_host, bind_port in [('127.0.0.1', 8788), (host, port)]:
        with socket.socket() as probe:
            probe.bind((bind_host, bind_port))
    commands = [
        ('api', [str(ROOT / '.venv-vector/bin/python'), '-m', 'sylph_tr', 'benchmark', 'serve',
                 '--host', '127.0.0.1', '--port', '8788', '--repository-root', str(ROOT),
                 '--cases', 'benchmarks/sylph_tr_legacy/cases', '--artifacts-dir', str(STATE / 'artifacts')], ROOT),
        ('web', [str(STATE / f'tools/node-v{NODE_VERSION}-linux-x64/bin/node'),
                 str(ROOT / 'apps/benchmark-web/node_modules/vinext/dist/cli.js'), 'start',
                 '--hostname', host, '--port', str(port)], ROOT / 'apps/benchmark-web'),
    ]
    rows = []
    children = []
    (STATE / 'logs').mkdir(exist_ok=True)
    try:
        for name, command, directory in commands:
            with (STATE / f'logs/{name}.log').open('ab') as log:
                child = subprocess.Popen(command, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                                         stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            children.append(child)
            rows.append({'name': name, 'pid': child.pid, 'start_ticks': process_identity(child.pid)})
            (STATE / 'processes.json').write_text(json.dumps(rows, indent=2) + '\n')
        deadline = time.monotonic() + 90
        web_url = f'http://127.0.0.1:{port}'
        while True:
            if any(child.poll() is not None for child in children):
                raise RuntimeError('A service exited; inspect .local/server-deployment/logs/')
            try:
                with socket.create_connection(('127.0.0.1', 8788), timeout=1):
                    pass
                with urlopen(web_url, timeout=3) as response:
                    if response.status == 200:
                        break
            except (OSError, ValueError):
                pass
            if time.monotonic() >= deadline:
                raise TimeoutError('Service startup timed out; inspect the service logs')
            time.sleep(1)
    except BaseException:
        stop_rows(rows)
        raise
    print('Services started: ' + web_url)
    print('Browser login token: .local/console-auth/browser-session-token.txt')
    print('Dependency/readiness check: bash deploy/linux4090/deploy.sh check')


def check(offline):
    env = environment()
    sys.path.insert(0, str(ROOT / 'src'))
    from sylph_tr.rag.deployment import load_release
    from sylph_tr.training.local_candidate import runtime_packages, verify_local_base
    from sylph_tr.training.v7 import verify_adapters
    release = load_release(ROOT, filename=env['SYLPH_TR_RAG_RELEASE'])
    sys.path.insert(0, str(ROOT / 'deploy/linux4090'))
    from prepare_paper_rag import probe
    paper_report = probe(ROOT, Path(env['SYLPH_TR_PAPER_RAG_CONFIG']))
    verify_adapters(ROOT / '.local/lora/v7')
    verify_local_base(ROOT / '.local/lora/base/Qwen2.5-Coder-7B-Instruct-c03e6d3',
                      json.loads((ROOT / '.local/lora/base/base-identity.json').read_text()))
    runtime = runtime_packages(python_executable=ROOT / '.venv-lora/bin/python')
    if not runtime['versions_match']:
        raise RuntimeError('Pinned model runtime versions do not match')
    subprocess.run([str(ROOT / '.venv-lora/bin/python'), '-c',
                    'import torch; assert torch.cuda.is_available(); assert torch.cuda.is_bf16_supported(); print(torch.cuda.get_device_name(0))'],
                   check=True, env=env)
    subprocess.run([sys.executable, 'tools/environment/check_proof_runtime.py'], cwd=ROOT, env=env, check=True)
    report = {'dependencies_verified': True, 'rag_release_sha256': release['release_sha256'],
              'paper_rag': paper_report,
              'model_runtime': runtime, 'actual_7b_inference_verified': False,
              'upstream_planning_provider_configured': bool(env.get('DEEPSEEK_API_KEY'))}
    if not offline:
        status, health = request_json('/api/health', env)
        report['api_http_status'] = status
        report['api_status'] = health.get('status')
        report['checks'] = {name: {'ready': item.get('ready'), 'message': item.get('message')}
                            for name, item in health.get('checks', {}).items()}
    print(json.dumps(report, ensure_ascii=False, indent=2))


@contextmanager
def lock():
    if sys.platform != 'linux':
        raise RuntimeError('Service management requires native Linux')
    import fcntl
    STATE.mkdir(parents=True, exist_ok=True)
    with (STATE / 'manage.lock').open('a') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['configure', 'start', 'stop', 'status', 'check', 'smoke'])
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=3000)
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--request', type=Path, default=ROOT / 'examples/lora-v7/request.json')
    args = parser.parse_args()
    if args.action == 'configure':
        configure()
        return
    if args.action == 'check':
        check(args.offline)
        return
    if args.action == 'smoke':
        destination = STATE / ('gpu-smoke-' + time.strftime('%Y%m%d-%H%M%S') + '-' + secrets.token_hex(3))
        command = [str(ROOT / '.venv-lora/bin/python'), 'tools/training/run_v7_adapter.py', 'generate',
                   '--profile', 'cuda_nf4_bf16', '--request', str(args.request),
                   '--base-model', str(ROOT / '.local/lora/base/Qwen2.5-Coder-7B-Instruct-c03e6d3'),
                   '--base-manifest', str(ROOT / '.local/lora/base/base-identity.json'),
                   '--artifacts', str(ROOT / '.local/lora/v7'), '--max-new-tokens', '4096',
                   '--timeout', '900', '--output', str(destination)]
        raise SystemExit(subprocess.call(command, cwd=ROOT, env=environment()))
    with lock():
        if args.action == 'start':
            if not 1 <= args.port <= 65535 or args.port == 8788:
                raise ValueError('Invalid frontend port')
            start(args.host, args.port)
        else:
            path = STATE / 'processes.json'
            rows = json.loads(path.read_text()) if path.exists() else []
            if args.action == 'stop':
                stop_rows(rows)
                path.unlink(missing_ok=True)
                print('Deployment processes stopped')
            else:
                print(json.dumps([dict(row, running=owned(row)) for row in rows], indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(2)
