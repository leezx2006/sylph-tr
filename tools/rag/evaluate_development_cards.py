#!/usr/bin/env python3
"""Pin, then run a provisional same-view comparison of development cards.

The 12 initial query labels are machine proposals, so this command must not
produce formal relevance or answer-quality claims.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from fastembed.common.preprocessor_utils import load_tokenizer  # noqa: E402

from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.rag.card_development_eval import compare_development_retrieval  # noqa: E402
from sylph_tr.rag.card_encoding_view import project_card_encoding_views  # noqa: E402
from sylph_tr.rag.card_index_admission import load_card_snapshot, open_card_index  # noqa: E402
from sylph_tr.rag.card_query import CardIndexQueryEngine  # noqa: E402
from sylph_tr.rag.neural_vector import _verify_cached_model_file  # noqa: E402


SPEC_SCHEMA = "sylph-tr.rag-development-comparison-spec/1.0"


def _material(args):
    snapshot = load_card_snapshot(namespace="development", source_ledger=args.source_ledger,
        repository_root=ROOT, catalog_path=args.catalog)
    index = open_card_index(snapshot=snapshot, namespace="development",
        index_dir=args.index_dir, model_cache=args.model_cache)
    try:
        query_file = json.loads(args.queries.read_text(encoding="utf-8"))
        if (not isinstance(query_file, dict)
                or query_file.get("schema_version") != "sylph-tr.rag-development-queries/1.0"
                or not isinstance(query_file.get("queries"), list)):
            raise ValueError("development query file schema is invalid")
        model_file = _verify_cached_model_file(args.model_cache, required=True)
        assert model_file is not None
        tokenizer, _special = load_tokenizer(model_file.parent)
        tokenizer.no_truncation()
        tokenizer.no_padding()
        count = lambda text: len(tokenizer.encode(text).ids)
        max_tokens = index.manifest["binding"]["encoder_fingerprint"]["max_input_tokens"]
        for query in query_file["queries"]:
            if not isinstance(query, dict) or not isinstance(query.get("text"), str) or count(query["text"]) > max_tokens:
                raise ValueError("development query is missing or exceeds the pinned encoder limit")
        views = []
        for card in snapshot.documents:
            for view in project_card_encoding_views(card, token_count=count, max_tokens=max_tokens):
                views.append({"document_id": card["document_id"],
                              "view_id": view["view_id"], "text": view["text"]})
        if len(views) != index.manifest["vector_count"]:
            raise ValueError("development view count differs from the validated index")
        allowed = {card["document_id"] for card in snapshot.documents}
        spec = {"schema_version": SPEC_SCHEMA, "namespace": "development",
                "label_status": "machine_proposed_unverified",
                "catalog_sha256": canonical_sha256(snapshot.catalog),
                "source_ledger_sha256": snapshot.source_ledger_sha256,
                "query_file_sha256": canonical_sha256(query_file),
                "index_manifest_sha256": canonical_sha256(index.manifest),
                "encoder_fingerprint_sha256": canonical_sha256(
                    index.manifest["binding"]["encoder_fingerprint"]),
                "allowed_document_ids": sorted(allowed), "view_count": len(views),
                "query_count": len(query_file["queries"]), "top_k": args.top_k,
                "min_dense_score": args.min_dense_score,
                "channels": ["no_rag", "bm25", "dense", "bm25_dense_rrf"],
                "fusion": {"algorithm": "equal_weight_rrf", "rrf_k": 60},
                "metric_scope": "provisional_machine_proposed_evidence_hits_only"}
        return snapshot, index, query_file, views, allowed, spec
    except BaseException:
        index.close()
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("create-spec", "run"))
    parser.add_argument("--catalog", type=Path, default=ROOT / "knowledge_base/rag_cards/development/initial-10.json")
    parser.add_argument("--source-ledger", type=Path, default=ROOT / "knowledge_base/rag_sources/source_ledger.json")
    parser.add_argument("--queries", type=Path, required=True)
    parser.add_argument("--index-dir", type=Path, required=True)
    parser.add_argument("--model-cache", type=Path, default=ROOT / "knowledge_base/vector_store/model_cache")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--min-dense-score", type=float, default=0.0)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    try:
        if args.mode == "run" and args.report is None:
            raise ValueError("a separate report path is required for the evaluation run")
        snapshot, index, query_file, views, allowed, spec = _material(args)
        with index:
            if args.mode == "create-spec":
                if args.spec.exists():
                    raise ValueError("development comparison spec already exists; choose a new pinned run")
                args.spec.parent.mkdir(parents=True, exist_ok=True)
                args.spec.write_text(json.dumps(spec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                print(json.dumps(spec, ensure_ascii=False, indent=2))
                return 0
            pinned = json.loads(args.spec.read_text(encoding="utf-8"))
            if pinned != spec:
                raise ValueError("development comparison artifacts or parameters differ from the pre-run spec")
            if args.report.exists():
                raise ValueError("development comparison report already exists")
            engine = CardIndexQueryEngine(index, model_cache=args.model_cache, threads=1)
            report = compare_development_retrieval(queries=query_file["queries"], views=views,
                dense_search=engine.search, allowed_document_ids=allowed,
                top_k=args.top_k, min_dense_score=args.min_dense_score)
            report["run_spec_sha256"] = canonical_sha256(pinned)
            report["index_manifest_sha256"] = spec["index_manifest_sha256"]
            report["encoder_fingerprint_sha256"] = spec["encoder_fingerprint_sha256"]
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(json.dumps({"report": str(args.report), "query_count": report["query_count"],
                              "provisional_aggregates": report["provisional_aggregates"]},
                             ensure_ascii=False, indent=2))
            return 0
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"development comparison rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
