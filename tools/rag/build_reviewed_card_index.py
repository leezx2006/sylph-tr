#!/usr/bin/env python3
"""Build an isolated development or genuinely reviewed public-card vector index."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.rag.card_vector_index import build_card_vector_index  # noqa: E402
from sylph_tr.rag.knowledge_release import load_reviewed_public_release, RELEASE_SCHEMA_V2  # noqa: E402
from sylph_tr.rag.source_ledger import (  # noqa: E402
    validate_card_source_bindings, verify_source_ledger,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--namespace", choices=("development", "formal"), required=True)
    parser.add_argument("--catalog", type=Path, default=ROOT / "knowledge_base/rag_cards/development/initial-10.json")
    parser.add_argument("--release", type=Path)
    parser.add_argument("--expected-release-sha256")
    parser.add_argument("--revocations", type=Path)
    parser.add_argument("--source-ledger", type=Path, default=ROOT / "knowledge_base/rag_sources/source_ledger.json")
    parser.add_argument("--expected-source-ledger-sha256")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--model-cache", type=Path, default=ROOT / "knowledge_base/vector_store/model_cache")
    parser.add_argument("--temporary-parent", type=Path)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--threads", type=int, default=1)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    try:
        if args.batch_size < 1 or args.threads < 1:
            raise ValueError("batch size and threads must be positive")
        output_dir = args.output_dir.resolve()
        if output_dir == (ROOT / "knowledge_base/vector_store").resolve():
            raise ValueError("public card index cannot overwrite the legacy full-corpus index")
        ledger_report = verify_source_ledger(args.source_ledger, root=ROOT)
        if not ledger_report["ok"]:
            raise ValueError("source ledger failed path, hash or passage verification")
        ledger = json.loads(args.source_ledger.read_text(encoding="utf-8"))
        ledger_sha = canonical_sha256(ledger)
        if args.expected_source_ledger_sha256 is not None and ledger_sha != args.expected_source_ledger_sha256:
            raise ValueError("source ledger differs from the independent host pin")
        release_sha = None
        if args.namespace == "formal":
            if (args.release is None or args.expected_release_sha256 is None
                    or args.expected_source_ledger_sha256 is None or args.revocations is None):
                raise ValueError("formal index requires host-pinned reviewed release, source ledger and revocations")
            revocation_body = json.loads(args.revocations.read_text(encoding="utf-8"))
            if (not isinstance(revocation_body, dict)
                    or set(revocation_body) != {"schema_version", "revoked_release_sha256"}
                    or revocation_body["schema_version"] != "sylph-tr.rag-revocations/1.0"
                    or not isinstance(revocation_body["revoked_release_sha256"], list)):
                raise ValueError("formal host revocation list schema is invalid")
            revoked = revocation_body["revoked_release_sha256"]
            release = load_reviewed_public_release(args.release,
                expected_release_sha256=args.expected_release_sha256,
                revoked_release_sha256=revoked)
            if json.loads(args.release.read_text(encoding="utf-8")).get("schema_version") != RELEASE_SCHEMA_V2:
                raise ValueError("formal index requires release 2.0 with per-claim reviews")
            release_sha = release.release_sha256
            catalog = {"documents": release.documents, "source_ledger_sha256": ledger_sha,
                       "reviewed_release_sha256": release_sha}
        else:
            if args.release is not None or args.expected_release_sha256 is not None:
                raise ValueError("development index does not accept a formal release pin")
            catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
            if (catalog.get("status") != "analyst_development_pending_independent_review"
                    or catalog.get("runtime_admission_granted") is not False):
                raise ValueError("development index requires a pending, non-runtime catalog")
        card_report = validate_card_source_bindings(catalog["documents"], ledger)
        if not card_report["ok"]:
            raise ValueError("card source passage binding failed: " + json.dumps(card_report["cards"], ensure_ascii=False))
        manifest = build_card_vector_index(
            catalog=catalog, namespace=args.namespace, output_dir=output_dir,
            model_cache=args.model_cache, source_ledger_sha256=ledger_sha,
            release_sha256=release_sha, temporary_parent=args.temporary_parent,
            batch_size=args.batch_size, threads=args.threads,
        )
        payload = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(payload, encoding="utf-8")
        print(payload, end="")
        return 0
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"card index build rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
