#!/usr/bin/env python3
"""Validate the persisted vector store without running a retrieval query."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.hybrid import _validate_local_neural_store  # noqa: E402


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--repository-root", type=Path, default=ROOT)
    parser.add_argument("--model-cache", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        from sylph_tr.rag.neural_vector import require_neural_dependencies
        require_neural_dependencies()
    except (ImportError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": "dependencies_missing", "message": str(exc),
            "python_executable": sys.executable, "ready": False}))
        return 2
    try:
        _validate_local_neural_store(args.repository_root.resolve(), root, model_cache=args.model_cache)
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        from sylph_tr.rag.index_integrity import validate_index_file
        numerical = validate_index_file(root, manifest)
    except (ValueError, OSError, RuntimeError, KeyError) as exc:
        print(json.dumps({"ok": False, "error": "source_contract_invalid", "message": str(exc)}))
        return 2
    with sqlite3.connect(root / "metadata.sqlite3") as connection:
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        row_count, trusted_count = connection.execute(
            "SELECT COUNT(*), SUM(trusted) FROM documents"
        ).fetchone()
        type_counts = dict(connection.execute(
            "SELECT document_type, COUNT(*) FROM documents GROUP BY document_type"
        ).fetchall())
    artifact_hashes = {
        name: sha256_file(root / name) for name in manifest["artifacts_sha256"]
    }
    report = {
        "metadata_source_bound": True,
        "vector_embedding_attested": False,
        "ok": bool(
            integrity == "ok"
            and row_count == manifest["document_count"]
            and type_counts == manifest["document_types"]
            and trusted_count == manifest["access_policy"]["trusted"]
            and artifact_hashes == manifest["artifacts_sha256"]
        ),
        "faiss": numerical,
        "encoding_contract": manifest.get("encoding_contract"),
        "encoding_audit": manifest.get("encoding_audit"),
        "sqlite": {
            "integrity": integrity, "rows": row_count,
            "trusted": trusted_count, "document_types": type_counts,
        },
        "artifact_sha256": artifact_hashes,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
