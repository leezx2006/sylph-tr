#!/usr/bin/env python3
"""Independently validate every isolated legacy view against its exact source span."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from fastembed.common.preprocessor_utils import load_tokenizer  # noqa: E402
from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.rag.legacy_encoding_view import (  # noqa: E402
    LEGACY_VIEW_VERSION, validate_legacy_view_projection,
)
from sylph_tr.rag.neural_vector import (  # noqa: E402
    _document_rows, _encoder_fingerprint, _verify_cached_model_file,
)


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def jsonl_rows(path: Path):
    with path.open("r", encoding="utf-8") as source:
        for line in source:
            if line.strip():
                yield json.loads(line)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--projection-dir", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True,
                        help="New report path; existing evidence is never overwritten")
    parser.add_argument("--model-cache", type=Path,
                        default=ROOT / "knowledge_base/vector_store/model_cache")
    args = parser.parse_args(argv)
    if args.report.exists():
        parser.error("report already exists; refusing to overwrite evidence")
    projection_dir = args.projection_dir.resolve()
    manifest_path = projection_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (manifest.get("schema_version") != "sylph-tr.legacy-complete-view-projection/1.0"
            or manifest.get("status") != "views_only_no_embeddings_or_formal_admission"
            or manifest.get("namespace") != "legacy-isolated"
            or manifest.get("view_contract_version") != LEGACY_VIEW_VERSION):
        raise ValueError("legacy projection contract or isolation status is invalid")
    source_paths = {key: Path(path) for key, path in manifest["source_paths"].items()}
    actual_sources = {key: file_sha256(path) for key, path in source_paths.items()}
    if actual_sources != manifest["source_sha256"]:
        raise ValueError("legacy source hash differs from projection manifest")
    if file_sha256(Path(manifest["audit_path"])) != manifest["audit_sha256"]:
        raise ValueError("legacy token audit hash differs from projection manifest")
    views_path = projection_dir / manifest["views_file"]
    if file_sha256(views_path) != manifest["views_sha256"]:
        raise ValueError("legacy view file hash differs from projection manifest")
    model_file = _verify_cached_model_file(args.model_cache, required=True)
    if model_file is None:
        raise ValueError("pinned embedding model is unavailable")
    fingerprint = _encoder_fingerprint(args.model_cache)
    if (fingerprint != manifest["encoder_fingerprint"]
            or canonical_sha256(fingerprint) != manifest["encoder_fingerprint_sha256"]):
        raise ValueError("encoder fingerprint differs from projection manifest")
    tokenizer, _special = load_tokenizer(model_file.parent)
    tokenizer.no_truncation()
    tokenizer.no_padding()
    started = time.perf_counter()
    result = validate_legacy_view_projection(
        documents=_document_rows(source_paths["chunks_jsonl"],
                                 source_paths["models_jsonl"],
                                 source_paths["templates_jsonl"]),
        views=jsonl_rows(views_path), tokenizer=tokenizer,
        max_input_tokens=manifest["max_input_tokens"],
    )
    for key, value in result.items():
        if manifest.get(key) != value:
            raise ValueError(f"legacy projection manifest count mismatch: {key}")
    report = {
        "schema_version": "sylph-tr.legacy-complete-view-validation/1.0",
        "status": "valid_projection_only_no_embeddings_or_formal_admission",
        "validated_at_utc": datetime.now(timezone.utc).isoformat(),
        "projection_dir": str(projection_dir),
        "manifest_sha256": file_sha256(manifest_path),
        "views_sha256": manifest["views_sha256"],
        "source_sha256": actual_sources,
        "encoder_fingerprint_sha256": manifest["encoder_fingerprint_sha256"],
        **result,
        "elapsed_seconds": round(time.perf_counter() - started, 3),
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    print(json.dumps({"report": str(args.report), "documents": result["documents"],
                      "views": result["views"], "max_view_tokens": result["max_view_tokens"],
                      "elapsed_seconds": report["elapsed_seconds"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
