"""Non-destructive deployment readiness checks for the benchmark API."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import hashlib
from pathlib import Path
from typing import Any, Sequence

from sylph_tr import __version__
from sylph_tr.runtime.api.security import validate_bind_security


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _model_cache_probe(cache_path: Path, repository_root: Path) -> dict[str, Any]:
    try:
        manifest = json.loads(
            (repository_root / "knowledge_base" / "vector_store" / "manifest.json").read_text(encoding="utf-8")
        )
        expected = manifest["model_file_sha256"]
        matches = sorted(cache_path.rglob("model_optimized.onnx"))
        if len(matches) != 1:
            raise ValueError("pinned encoder file is missing or ambiguous")
        actual = _sha256_file(matches[0])
        if actual != expected:
            raise ValueError("pinned encoder hash mismatch")
        return _row(
            ready=True,
            message="pinned encoder hash verified",
            configured=True,
            path=str(cache_path.resolve()),
            model_sha256=actual,
        )
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as exc:
        return _row(
            ready=False,
            message=f"pinned model cache invalid: {type(exc).__name__}",
            configured=cache_path.is_dir(),
            path=str(cache_path.resolve()),
        )


def _row(*, ready: bool, message: str, **facts: Any) -> dict[str, Any]:
    return {"ready": ready, "message": message, **facts}


def deployment_doctor(
    *, repository_root: Path, cases_path: Path, artifacts_root: Path,
    tamarin: str | None, host: str, port: int, allowed_origins: Sequence[str],
) -> dict[str, Any]:
    """Run bounded local probes without calling a model API or proving a theory."""

    from sylph_tr.runtime.api.server import BenchmarkApiRuntime

    checks: dict[str, dict[str, Any]] = {
        "python": _row(ready=sys.version_info >= (3, 10), message=sys.version.split()[0], executable=str(Path(sys.executable).resolve())),
        "sylph_tr": _row(ready=True, message=__version__),
        "api_binding": _row(ready=bool(host) and 1 <= port <= 65535, message=f"{host}:{port}"),
        "cors": _row(ready=bool(allowed_origins), message=f"{len(allowed_origins)} allowed origins", allowed_origins=list(allowed_origins)),
    }
    console_token = os.environ.get("SYLPH_TR_CONSOLE_TOKEN")
    try:
        validate_bind_security(host, console_token)
        checks["api_security"] = _row(
            ready=True,
            message="bearer token configured" if console_token else "loopback-only development mode",
            authentication_required=bool(console_token),
        )
    except ValueError:
        checks["api_security"] = _row(
            ready=False,
            message="non-loopback listeners require SYLPH_TR_CONSOLE_TOKEN",
            authentication_required=False,
        )
    vector_modules = {name: importlib.util.find_spec(name) is not None for name in ("faiss", "fastembed", "onnxruntime")}
    checks["vector_dependencies"] = _row(ready=all(vector_modules.values()), message="available" if all(vector_modules.values()) else "install sylph-tr[vector]", modules=vector_modules)
    cache_value = os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE")
    cache_path = Path(cache_value).expanduser() if cache_value else repository_root / "knowledge_base" / "vector_store" / "model_cache"
    checks["vector_model_cache"] = _model_cache_probe(cache_path, repository_root)
    checks["vector_model_cache"]["configured"] = bool(cache_value)
    try:
        artifacts_root.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=artifacts_root, prefix="doctor-", delete=True):
            pass
        checks["artifacts"] = _row(ready=True, message="writable", path=str(artifacts_root.resolve()))
    except OSError as exc:
        checks["artifacts"] = _row(ready=False, message=f"not writable: {type(exc).__name__}", path=str(artifacts_root.resolve()))
    try:
        with sqlite3.connect(":memory:") as connection:
            integrity = connection.execute("PRAGMA quick_check").fetchone()[0]
            connection.execute("CREATE VIRTUAL TABLE doctor_fts USING fts5(text)")
        checks["sqlite"] = _row(ready=integrity == "ok", message="SQLite and FTS5 available", version=sqlite3.sqlite_version)
    except sqlite3.Error as exc:
        checks["sqlite"] = _row(ready=False, message=f"SQLite/FTS5 unavailable: {type(exc).__name__}", version=sqlite3.sqlite_version)
    runtime = BenchmarkApiRuntime(repository_root=repository_root, cases_path=cases_path, artifacts_root=artifacts_root, tamarin=tamarin, allowed_origins=frozenset(allowed_origins))
    try:
        _status, health = runtime.health()
    finally:
        runtime.close()
    for name in ("tamarin", "rag", "corpus", "release"):
        checks[name] = dict(health["checks"][name])
    for name, binary in (("maude", "maude"), ("graphviz", "dot")):
        resolved = shutil.which(binary)
        checks[name] = _row(ready=resolved is not None, message=resolved or f"{binary} is not on PATH", path=resolved)
    checks["configuration"] = _row(
        ready=True, message="secret presence only; values are not inspected or reported",
        deepseek_configured=bool(os.environ.get("DEEPSEEK_API_KEY")),
        agent_token_configured=bool(os.environ.get("SYLPH_TR_AGENT_TOKEN")),
        checker_token_configured=bool(os.environ.get("SYLPH_TR_CHECKER_TOKEN")),
        console_token_configured=bool(console_token),
    )
    required = (
        "python", "sylph_tr", "api_binding", "api_security", "cors", "vector_dependencies",
        "vector_model_cache", "artifacts", "sqlite", "tamarin", "rag",
        "corpus", "release", "maude", "graphviz",
    )
    ready = all(bool(checks[name].get("ready")) for name in required)
    return {"schema_version": "1.0", "ready": ready, "exit_code": 0 if ready else 1, "checks": checks, "recovery": health.get("recovery", {})}


def render_doctor(report: dict[str, Any], *, as_json: bool) -> str:
    if as_json:
        return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)
    lines = [f"Sylph-TR deployment doctor: {'READY' if report['ready'] else 'NOT READY'}"]
    lines.extend(f"[{'OK' if row.get('ready') else 'FAIL'}] {name}: {row.get('message', '')}" for name, row in report["checks"].items())
    return "\n".join(lines)


__all__ = ["deployment_doctor", "render_doctor"]
