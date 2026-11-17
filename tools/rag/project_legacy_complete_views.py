#!/usr/bin/env python3
"""Project frozen legacy texts into complete, bounded, isolated encoding views.

This step does not create vectors, index the views, or authorize the legacy
corpus for the reviewed public-card runtime.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from fastembed.common.preprocessor_utils import load_tokenizer  # noqa: E402
from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.rag.legacy_encoding_view import (  # noqa: E402
    LEGACY_VIEW_VERSION, write_legacy_view_projection,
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


def audit_rows(path: Path):
    with path.open("r", encoding="utf-8") as source:
        for line in source:
            if line.strip():
                yield json.loads(line)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="New D-drive directory; never overwrites an existing result")
    parser.add_argument("--plan", type=Path, required=True,
                        help="Frozen prior no-truncation per-record token audit plan")
    parser.add_argument("--model-cache", type=Path,
                        default=ROOT / "knowledge_base/vector_store/model_cache")
    args = parser.parse_args(argv)
    output_dir = args.output_dir.resolve()
    if output_dir.drive.upper() != "D:":
        parser.error("legacy projection must be written on D: drive")
    if output_dir.exists():
        parser.error("output directory already exists; refusing to overwrite evidence")
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    input_paths = {
        "chunks_jsonl": ROOT / "knowledge_base/active/chunks.jsonl",
        "models_jsonl": ROOT / "knowledge_base/active/models.jsonl",
        "templates_jsonl": ROOT / "knowledge_base/security_property_templates/templates.jsonl",
    }
    actual_sources = {key: file_sha256(path) for key, path in input_paths.items()}
    if actual_sources != plan["source_sha256"]:
        raise ValueError("legacy source files changed since frozen token audit")
    audit_path = Path(plan["per_record_path"])
    if file_sha256(audit_path) != plan["per_record_sha256"]:
        raise ValueError("legacy per-record token audit changed")
    model_file = _verify_cached_model_file(args.model_cache, required=True)
    if model_file is None:
        raise ValueError("pinned embedding model is unavailable")
    encoder_fingerprint = _encoder_fingerprint(args.model_cache)
    if canonical_sha256(encoder_fingerprint) != plan["encoder_fingerprint_sha256"]:
        raise ValueError("encoder contract changed since frozen token audit")
    maximum = encoder_fingerprint["max_input_tokens"]
    budget = plan["example_payload_budget_tokens"]
    if maximum != plan["max_input_tokens"] or not 1 <= budget <= maximum - 2:
        raise ValueError("invalid model token budget")
    tokenizer, _special = load_tokenizer(model_file.parent)
    tokenizer.no_truncation()
    tokenizer.no_padding()
    stage = output_dir.with_name(f".{output_dir.name}.building-{os.getpid()}")
    if stage.exists():
        raise ValueError(f"projection stage already exists: {stage}")
    stage.mkdir(parents=True)
    started = time.perf_counter()
    views_path = stage / "views.jsonl"
    with views_path.open("x", encoding="utf-8", newline="\n") as destination:
        result = write_legacy_view_projection(
            documents=_document_rows(input_paths["chunks_jsonl"],
                                     input_paths["models_jsonl"],
                                     input_paths["templates_jsonl"]),
            audits=audit_rows(audit_path), tokenizer=tokenizer,
            output=destination, max_input_tokens=maximum,
            target_payload_tokens=budget,
            progress_callback=lambda documents, views: print(
                json.dumps({"documents": documents, "views": views}),
                file=sys.stderr, flush=True),
        )
    if (result["documents"] != plan["total_documents"]
            or result["over_limit_documents"] != plan["over_limit_documents"]
            or result["source_tokens"] != plan["total_tokens"]
            or result["max_view_tokens"] > maximum):
        raise ValueError("projection totals do not match the frozen token audit")
    manifest = {
        "schema_version": "sylph-tr.legacy-complete-view-projection/1.0",
        "status": "views_only_no_embeddings_or_formal_admission",
        "namespace": "legacy-isolated",
        "view_contract_version": LEGACY_VIEW_VERSION,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "repository_root": str(ROOT),
        "source_paths": {key: str(path) for key, path in input_paths.items()},
        "source_sha256": actual_sources,
        "audit_path": str(audit_path),
        "audit_sha256": plan["per_record_sha256"],
        "encoder_fingerprint": encoder_fingerprint,
        "encoder_fingerprint_sha256": plan["encoder_fingerprint_sha256"],
        "max_input_tokens": maximum,
        "target_payload_tokens": budget,
        "views_file": "views.jsonl",
        "views_sha256": file_sha256(views_path),
        **result,
        "elapsed_seconds": round(time.perf_counter() - started, 3),
    }
    (stage / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    stage.rename(output_dir)
    print(json.dumps({"output_dir": str(output_dir), "documents": result["documents"],
                      "views": result["views"], "views_sha256": manifest["views_sha256"],
                      "elapsed_seconds": manifest["elapsed_seconds"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
