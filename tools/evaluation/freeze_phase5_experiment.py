"""Freeze a hash-bound Sylph-TR phase-five experiment version."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
from typing import Any
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[2]


def sha_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha_file(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def canonical(value: Any) -> str:
    return sha_bytes(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode())


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True, encoding="utf-8").strip()


def source_snapshot() -> dict[str, Any]:
    roots = [ROOT / "src", ROOT / "tools" / "evaluation", ROOT / "tools" / "generation"]
    files = sorted(
        path for base in roots for path in base.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts and path.suffix in {".py", ".ps1"}
    )
    rows = [{"path": path.relative_to(ROOT).as_posix(), "sha256": sha_file(path)} for path in files]
    return {"file_count": len(rows), "tree_sha256": canonical(rows), "files": rows}


def api_health() -> dict[str, Any]:
    token = os.environ.get("SYLPH_TR_CONSOLE_TOKEN", "").strip()
    headers = {"Authorization": "Bearer " + token} if token else {}
    with urlopen(Request("http://127.0.0.1:8788/api/health", headers=headers), timeout=120) as response:
        value = json.load(response)
    if not isinstance(value, dict):
        raise RuntimeError("invalid health response")
    return value


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--experiment-version", required=True)
    parser.add_argument("--benchmark", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    health = api_health()
    governance_path = ROOT / "knowledge_base" / "governance" / "manifest.json"
    vector_path = ROOT / "knowledge_base" / "vector_store" / "manifest.json"
    graph_path = ROOT / "knowledge_base" / "governance" / "cross_protocol_graph_manifest.json"
    governance = json.loads(governance_path.read_text(encoding="utf-8"))
    vector = json.loads(vector_path.read_text(encoding="utf-8"))
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    status = git("status", "--porcelain=v1", "--untracked-files=all")
    prompt_files = [
        ROOT / "src" / "sylph_tr" / "benchmark" / "server.py",
        ROOT / "src" / "sylph_tr" / "generation" / "workflow_contracts.py",
        ROOT / "src" / "sylph_tr" / "generation" / "repair_decision.py",
        ROOT / "src" / "sylph_tr" / "generation" / "test_time_search.py",
    ]
    prompt_rows = [{"path": p.relative_to(ROOT).as_posix(), "sha256": sha_file(p)} for p in prompt_files]
    benchmark = args.benchmark.resolve() if args.benchmark else None
    manifest = {
        "schema_version": "sylph-tr.phase5-experiment-manifest/1.0",
        "experiment_version": args.experiment_version,
        "frozen_at": datetime.now(timezone.utc).isoformat(),
        "git_commit": git("rev-parse", "HEAD"),
        "dirty_source": bool(status),
        "git_status_sha256": sha_bytes(status.encode()),
        "source_snapshot": source_snapshot(),
        "build_id": health.get("release", {}).get("build_id"),
        "build_verified": health.get("release", {}).get("verified"),
        "benchmark": {
            "path": benchmark.relative_to(ROOT).as_posix() if benchmark else None,
            "sha256": sha_file(benchmark) if benchmark else None,
            "dataset_sha256": (
                json.loads(benchmark.read_text(encoding="utf-8")).get("dataset_sha256")
                if benchmark else None
            ),
        },
        "corpus_hash": health.get("checks", {}).get("rag", {}).get("corpus_hash"),
        "governance_hash": governance.get("corpus_hash"),
        "governance_manifest_sha256": sha_file(governance_path),
        "vector_index_hash": vector.get("artifacts_sha256", {}).get("vectors.faiss"),
        "vector_manifest_sha256": sha_file(vector_path),
        "graph_hash": graph.get("graph_hash"),
        "graph_manifest_sha256": sha_file(graph_path),
        "prompt_template_hash": canonical(prompt_rows),
        "prompt_template_files": prompt_rows,
        "tamarin_version": health.get("checks", {}).get("tamarin", {}).get("version"),
        "tamarin_binary_sha256": health.get("checks", {}).get("tamarin", {}).get("binary_sha256"),
        "deepseek_model": health.get("capabilities", {}).get("deepseek_model"),
        "workflow_schema_version": "1.0",
        "readiness": {
            name: health.get("checks", {}).get(name, {}).get("ready")
            for name in ("tamarin", "rag", "deepseek")
        },
        "mutation_policy": "Any code/corpus/graph/prompt/dataset change requires a new experiment_version and manifest.",
    }
    manifest["manifest_sha256"] = canonical(manifest)
    args.output.resolve().parent.mkdir(parents=True, exist_ok=True)
    args.output.resolve().write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"output": str(args.output.resolve()), "experiment_version": args.experiment_version, "manifest_sha256": manifest["manifest_sha256"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
