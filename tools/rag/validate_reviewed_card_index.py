#!/usr/bin/env python3
"""Validate a source-bound public-card FAISS/SQLite index before using it."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.rag.card_index_admission import load_card_snapshot, open_card_index  # noqa: E402
from sylph_tr.rag.card_encoding_view import VIEW_VERSION, ENCODING_VIEW_VERSIONS
from card_hierarchy_arguments import add_hierarchy_arguments, load_hierarchy_arguments


def add_admission_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--namespace", choices=("development", "formal"), required=True)
    parser.add_argument("--index-dir", type=Path, required=True)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--release", type=Path)
    parser.add_argument("--expected-release-sha256")
    parser.add_argument("--source-ledger", type=Path,
                        default=ROOT / "knowledge_base/rag_sources/source_ledger.json")
    parser.add_argument("--expected-source-ledger-sha256")
    parser.add_argument("--revocations", type=Path)
    parser.add_argument("--model-cache", type=Path,
                        default=ROOT / "knowledge_base/vector_store/model_cache")
    parser.add_argument("--expected-index-manifest-sha256")
    parser.add_argument("--expected-encoder-fingerprint-sha256")
    parser.add_argument('--encoder-profile', choices=('minilm','e5-small'), default='minilm')
    parser.add_argument('--encoding-view-version',choices=ENCODING_VIEW_VERSIONS,default=VIEW_VERSION)
    add_hierarchy_arguments(parser)


def load_checked(args):
    if args.namespace == "formal" and args.revocations is None:
        raise ValueError("formal card admission requires the host revocation list")
    revoked: tuple[str, ...] = ()
    if args.revocations is not None:
        body = json.loads(args.revocations.read_text(encoding="utf-8"))
        if (not isinstance(body, dict)
                or set(body) != {"schema_version", "revoked_release_sha256"}
                or body["schema_version"] != "sylph-tr.rag-revocations/1.0"
                or not isinstance(body["revoked_release_sha256"], list)):
            raise ValueError("host revocation list schema is invalid")
        revoked = tuple(body["revoked_release_sha256"])
    catalog = args.catalog
    if args.namespace == "development" and catalog is None:
        catalog = ROOT / "knowledge_base/rag_cards/development/initial-10.json"
    snapshot = load_card_snapshot(namespace=args.namespace,
        source_ledger=args.source_ledger, repository_root=ROOT,
        catalog_path=catalog, release_path=args.release,
        expected_release_sha256=args.expected_release_sha256,
        expected_source_ledger_sha256=args.expected_source_ledger_sha256,
        revoked_release_sha256=revoked)
    hierarchy, routing = load_hierarchy_arguments(args, snapshot=snapshot, repository_root=ROOT)
    index = open_card_index(snapshot=snapshot, namespace=args.namespace,
        index_dir=args.index_dir, model_cache=args.model_cache,
        expected_index_manifest_sha256=args.expected_index_manifest_sha256,
        expected_encoder_fingerprint_sha256=args.expected_encoder_fingerprint_sha256,
        knowledge_hierarchy=hierarchy, hierarchy_routing=routing,
        **({'encoder_profile': args.encoder_profile} if getattr(args,'encoder_profile','minilm') != 'minilm' else {}),
        **({'encoding_view_version': args.encoding_view_version} if getattr(args,'encoding_view_version',VIEW_VERSION) != VIEW_VERSION else {}))
    return snapshot, index


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_admission_arguments(parser)
    parser.add_argument("--task-id", help="Host task for formal allowed-set check")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    try:
        snapshot, index = load_checked(args)
        with index:
            allowed = snapshot.allowed_documents(args.task_id)
            report = {"ok": True, "namespace": args.namespace,
                      "index_manifest_sha256": canonical_sha256(index.manifest),
                      "catalog_sha256": canonical_sha256(snapshot.catalog),
                      "source_ledger_sha256": snapshot.source_ledger_sha256,
                      "release_sha256": snapshot.release.release_sha256 if snapshot.release else None,
                      "encoder_fingerprint_sha256": canonical_sha256(
                          index.manifest["binding"]["encoder_fingerprint"]),
                      "document_count": index.manifest["document_count"],
                      "vector_count": index.manifest["vector_count"],
                      "allowed_document_ids": [row["document_id"] for row in allowed],
                      "artifact_sha256": index.manifest["artifacts_sha256"]}
            metadata = index.manifest["binding"].get("knowledge_hierarchy")
            if metadata is not None:
                report.update(knowledge_hierarchy_sha256=metadata["hierarchy_sha256"],
                    hierarchy_routing_sha256=metadata["routing_sha256"])
        payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(payload, encoding="utf-8")
        print(payload, end="")
        return 0
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"card index validation rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
