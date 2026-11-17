#!/usr/bin/env python3
"""Validate the persisted vector store without running a retrieval query."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

import faiss


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.neural_vector import faiss_readable_index_path, _vector_id_mapping_hash  # noqa: E402


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve()
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    index = faiss.read_index(str(faiss_readable_index_path(
        root / "vectors.faiss",
        expected_sha256=manifest.get("artifacts_sha256", {}).get("vectors.faiss"),
    )))
    with sqlite3.connect(root / "metadata.sqlite3") as connection:
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        row_count, trusted_count = connection.execute(
            "SELECT COUNT(*), SUM(trusted) FROM documents"
        ).fetchone()
        type_counts = dict(connection.execute(
            "SELECT document_type, COUNT(*) FROM documents GROUP BY document_type"
        ).fetchall())
        id_rows = list(connection.execute("SELECT vector_id, doc_id FROM documents"))
    mapping_valid = (
        {int(vector_id) for vector_id, _ in id_rows} == set(range(index.ntotal))
        and (manifest.get("schema_version") == "1.0"
             or manifest.get("vector_id_doc_id_sha256") == _vector_id_mapping_hash(id_rows))
    )
    artifact_hashes = {
        name: sha256_file(root / name) for name in manifest["artifacts_sha256"]
    }
    report = {
        "ok": bool(
            integrity == "ok"
            and index.ntotal == row_count == manifest["document_count"]
            and index.d == manifest["dimensions"]
            and type_counts == manifest["document_types"]
            and (trusted_count or 0) == manifest["access_policy"].get("trusted", 0)
            and artifact_hashes == manifest["artifacts_sha256"]
            and mapping_valid
        ),
        "faiss": {"vectors": index.ntotal, "dimensions": index.d},
        "sqlite": {
            "integrity": integrity, "rows": row_count,
            "trusted": trusted_count, "document_types": type_counts,
            "id_mapping_valid": mapping_valid,
        },
        "artifact_sha256": artifact_hashes,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
