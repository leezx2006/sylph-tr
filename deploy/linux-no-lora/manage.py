"""Run the existing API and Node console with LoRA disabled and SSH-only access."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from deploy.linux4090 import manage as supervisor

STATE = ROOT / ".local/server-deployment"
NODE_VERSION = supervisor.NODE_VERSION
PROVIDER_KEYS = {"DEEPSEEK_API_KEY", "DEEPSEEK_BASE_URL", "DEEPSEEK_MODEL",
                 "SYLPH_TR_HOST_TASK_REGISTRY", "SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE"}


def configure():
    STATE.mkdir(parents=True, exist_ok=True)
    STATE.chmod(0o700)
    token = ROOT / ".local/console-auth/backend-token.txt"
    if not token.exists():
        supervisor.write_private(token, secrets.token_hex(32) + "\n")
    if token.is_symlink() or len(token.read_text(encoding="utf8").strip()) < 32:
        raise ValueError("Invalid backend token file")
    provider = STATE / "provider.env"
    if not provider.exists():
        supervisor.write_private(provider, "# Server-local provider; never included in the bundle.\n"
            "DEEPSEEK_API_KEY=\nDEEPSEEK_BASE_URL=https://api.deepseek.com\nDEEPSEEK_MODEL=deepseek-chat\n"
            "# SYLPH_TR_HOST_TASK_REGISTRY=/absolute/path/registry.json\n"
            "# SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE=/absolute/path/public-key-trust.json\n")
    disabled = STATE / "lora-disabled.json"
    body = {"schema_version": "sylph-tr.local-lora-runtime/1", "enabled": False,
            "python_executable": "", "base_model": "", "base_manifest": "", "artifacts": "",
            "execution_profile": "cuda_nf4_bf16"}
    if not disabled.exists():
        supervisor.write_private(disabled, json.dumps(body, indent=2) + "\n")
    elif disabled.is_symlink() or json.loads(disabled.read_text(encoding="utf8")) != body:
        raise ValueError("No-LoRA profile configuration changed; refusing to enable another runtime")
    print("Server configuration ready. No browser login is needed over SSH forwarding.")


def environment():
    # Avoid inheriting local credentials, another deployment's paths or LoRA selection.
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("SYLPH_TR_", "DEEPSEEK_"))}
    provider = STATE / "provider.env"
    if provider.is_symlink():
        raise ValueError("Linked provider configuration")
    for line in provider.read_text(encoding="utf8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or key.strip() not in PROVIDER_KEYS:
            raise ValueError("Unknown provider setting; use only documented keys")
        env[key.strip()] = value.strip().strip("\"'")
    pointer = json.loads((STATE / "rag-pointer.json").read_text(encoding="utf8"))
    relative = pointer["release"]
    if not isinstance(relative, str) or "\\" in relative or ":" in relative or relative.startswith("/") or any(
            x in ("", ".", "..") for x in relative.split("/")):
        raise ValueError("RAG release needs a portable confined path")
    release = ROOT / relative
    if release.is_symlink() or not release.resolve().is_relative_to(STATE.resolve()):
        raise ValueError("RAG release escapes this deployment")
    paper = supervisor.selected_paper_config(ROOT, STATE)
    disabled = STATE / "lora-disabled.json"
    if json.loads(disabled.read_text(encoding="utf8")).get("enabled") is not False:
        raise ValueError("LoRA must remain disabled in this profile")
    temp = Path(tempfile.gettempdir()) / ("sylph-tr-" + hashlib.sha256(str(ROOT).encode()).hexdigest()[:16])
    if temp.is_symlink() or temp.resolve().is_relative_to(ROOT.resolve()):
        raise ValueError("Temporary directory must be unlinked and outside this deployment")
    temp.mkdir(mode=0o700, exist_ok=True)
    tools = STATE / "tools"
    env.update(PATH=os.pathsep.join([str(tools / f"node-v{NODE_VERSION}-linux-x64/bin"),
                                    str(tools / "toolchains/bin"), env.get("PATH", "")]),
        PYTHONPATH=str(ROOT / "src"), PYTHONUNBUFFERED="1",
        TMPDIR=str(temp), TEMP=str(temp), TMP=str(temp), GHCRTS="-N2",
        SYLPH_TR_DEPLOY_TARGET="node", SYLPH_TR_PROXY_AUTH_MODE="local",
        SYLPH_TR_BACKEND_URL="http://127.0.0.1:8788",
        SYLPH_TR_CONSOLE_TOKEN=(ROOT / ".local/console-auth/backend-token.txt").read_text().strip(),
        SYLPH_TR_LORA_CONFIG=str(disabled), SYLPH_TR_RAG_RELEASE=str(release),
        SYLPH_TR_PAPER_RAG_CONFIG=str(paper),
        SYLPH_TR_LAKE_PATH=str(tools / "toolchains/bin/lake"),
        SYLPH_TR_LEAN_LAKE_PATH=str(tools / "toolchains/bin/lake"),
        TAMARIN_PROVER=str(tools / "toolchains/bin/tamarin-prover"),
        OPENBLAS_NUM_THREADS="2", OMP_NUM_THREADS="2", MKL_NUM_THREADS="2", NUMEXPR_NUM_THREADS="2",
        TOKENIZERS_PARALLELISM="false", HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1")
    return env


def validate_listener(host, port):
    if host != "127.0.0.1":
        raise ValueError("This profile uses SSH forwarding. Public listeners require a separate authenticated gateway.")
    if not 1 <= port <= 65535 or port == 8788:
        raise ValueError("Invalid frontend port")


def start(host, port):
    validate_listener(host, port)
    env = environment()
    path = STATE / "processes.json"
    if path.exists() and any(supervisor.owned(r) for r in json.loads(path.read_text())):
        raise ValueError("Deployment already running; use status or stop")
    for endpoint in [("127.0.0.1", 8788), (host, port)]:
        with socket.socket() as probe:
            probe.bind(endpoint)
    commands = [
        ("api", [str(ROOT / ".venv-vector/bin/python"), "-m", "sylph_tr", "benchmark", "serve",
                 "--host", "127.0.0.1", "--port", "8788", "--repository-root", str(ROOT),
                 "--cases", "benchmarks/sylph_tr_legacy/cases", "--artifacts-dir", str(STATE / "artifacts")], ROOT),
        ("web", [str(STATE / f"tools/node-v{NODE_VERSION}-linux-x64/bin/node"),
                 str(ROOT / "apps/benchmark-web/node_modules/vinext/dist/cli.js"), "start",
                 "--hostname", host, "--port", str(port)], ROOT / "apps/benchmark-web")]
    rows, children = [], []
    (STATE / "logs").mkdir(exist_ok=True)
    try:
        for name, command, directory in commands:
            with (STATE / f"logs/{name}.log").open("ab") as log:
                child = subprocess.Popen(command, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                                         stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            children.append(child)
            rows.append({"name": name, "pid": child.pid, "start_ticks": supervisor.process_identity(child.pid)})
            path.write_text(json.dumps(rows, indent=2) + "\n")
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            if any(c.poll() is not None for c in children):
                raise RuntimeError("A service exited; inspect .local/server-deployment/logs/")
            try:
                # Exercise the actual frontend proxy and the authenticated backend.
                with urlopen(f"http://127.0.0.1:{port}/api/sylph/api/health", timeout=5) as response:
                    health = json.load(response)
                    if response.status == 200 and isinstance(health, dict):
                        print(f"Started: http://127.0.0.1:{port} (access via SSH forwarding)")
                        print("LoRA disabled; provider configuration and strict acceptance remain separate.")
                        return
            except (OSError, ValueError):
                pass
            time.sleep(1)
        raise TimeoutError("Frontend/API proxy readiness timed out")
    except BaseException:
        supervisor.stop_rows(rows)
        raise


def check(offline=False):
    env = environment()
    sys.path.insert(0, str(ROOT / "src"))
    from sylph_tr.rag.deployment import load_release
    from deploy.linux4090.prepare_paper_rag import probe
    release = load_release(ROOT, filename=env["SYLPH_TR_RAG_RELEASE"])
    paper = probe(ROOT, Path(env["SYLPH_TR_PAPER_RAG_CONFIG"]))
    # Child uses exactly the configured release and proves no security property.
    subprocess.run([sys.executable, "tools/environment/check_proof_runtime.py"], cwd=ROOT, env=env, check=True)
    nvidia = shutil.which("nvidia-smi")
    gpu = subprocess.run([nvidia, "--query-gpu=name,driver_version", "--format=csv,noheader"],
                         capture_output=True, text=True, timeout=15) if nvidia else None
    result = {"profile": "no-lora", "rag_release_sha256": release["release_sha256"],
              "paper_rag": paper, "lora_enabled": False, "paid_model_calls": 0,
              "provider_configured": bool(env.get("DEEPSEEK_API_KEY")),
              "gpu_driver_query_ok": bool(gpu and gpu.returncode == 0),
              "gpu_inference_tested": False, "strict_acceptance": False}
    if not offline:
        status, health = supervisor.request_json("/api/health", env)
        if status != 200:
            raise RuntimeError("API health request failed")
        result["api_http_status"] = status
        result["api_status"] = health.get("status")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["configure", "start", "stop", "status", "check"])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    supervisor.ROOT, supervisor.STATE = ROOT, STATE
    if args.action == "configure":
        configure()
    elif args.action == "check":
        check(args.offline)
    else:
        with supervisor.lock():
            if args.action == "start":
                start(args.host, args.port)
            else:
                path = STATE / "processes.json"
                rows = json.loads(path.read_text()) if path.exists() else []
                if args.action == "stop":
                    supervisor.stop_rows(rows)
                    path.unlink(missing_ok=True)
                    print("Deployment processes stopped")
                else:
                    print(json.dumps([dict(r, running=supervisor.owned(r)) for r in rows], indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2)
