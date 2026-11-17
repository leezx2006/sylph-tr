#!/usr/bin/env python3
"""Build an isolated development or genuinely reviewed public-card vector index."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.card_vector_index import build_card_vector_index  # noqa: E402
from sylph_tr.rag.card_index_admission import load_card_snapshot  # noqa: E402
from sylph_tr.rag.card_encoding_view import VIEW_VERSION, ENCODING_VIEW_VERSIONS
from card_hierarchy_arguments import add_hierarchy_arguments, load_hierarchy_arguments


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
    parser.add_argument('--encoder-profile', choices=('minilm','e5-small'), default='minilm',
                        help='Explicit pinned encoder; E5 model-cache is its prepared model directory')
    parser.add_argument("--temporary-parent", type=Path)
    parser.add_argument('--encoding-view-version',choices=ENCODING_VIEW_VERSIONS,default=VIEW_VERSION)
    parser.add_argument("--checkpoint-dir", type=Path,
                        help="Separate SQLite checkpoint directory; resume only the exact build contract")
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--threads", type=int, default=1)
    parser.add_argument("--report", type=Path)
    add_hierarchy_arguments(parser)
    args = parser.parse_args()
    try:
        if args.batch_size < 1 or args.threads < 1:
            raise ValueError("batch size and threads must be positive")
        output_dir = args.output_dir.resolve()
        if args.checkpoint_dir is not None:
            checkpoint_dir = args.checkpoint_dir.resolve()
            if (checkpoint_dir == output_dir or checkpoint_dir.is_relative_to(output_dir)
                    or output_dir.is_relative_to(checkpoint_dir)):
                raise ValueError("card checkpoint directory must be separate from the index directory")
        if output_dir == (ROOT / "knowledge_base/vector_store").resolve():
            raise ValueError("public card index cannot overwrite the legacy full-corpus index")
        revoked = ()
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
            revoked = tuple(revocation_body["revoked_release_sha256"])
        snapshot = load_card_snapshot(namespace=args.namespace,
            source_ledger=args.source_ledger, repository_root=ROOT,
            catalog_path=args.catalog if args.namespace == "development" else None,
            release_path=args.release, expected_release_sha256=args.expected_release_sha256,
            expected_source_ledger_sha256=args.expected_source_ledger_sha256,
            revoked_release_sha256=revoked)
        catalog = snapshot.catalog
        ledger_sha = snapshot.source_ledger_sha256
        release_sha = snapshot.release.release_sha256 if snapshot.release else None
        hierarchy, routing = load_hierarchy_arguments(args, snapshot=snapshot, repository_root=ROOT)
        manifest = build_card_vector_index(
            catalog=catalog, namespace=args.namespace, output_dir=output_dir,
            model_cache=args.model_cache, source_ledger_sha256=ledger_sha,
            release_sha256=release_sha, temporary_parent=args.temporary_parent,
            batch_size=args.batch_size, threads=args.threads,
            checkpoint_dir=args.checkpoint_dir,
            knowledge_hierarchy=hierarchy, hierarchy_routing=routing,
            encoder_profile=args.encoder_profile,
            encoding_view_version=args.encoding_view_version,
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
