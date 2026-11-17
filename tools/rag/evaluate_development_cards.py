#!/usr/bin/env python3
"""Pin, then run a provisional same-view comparison of development cards.

The development query labels are machine proposals, so this command must not
produce formal relevance or answer-quality claims.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from fastembed.common.preprocessor_utils import load_tokenizer  # noqa: E402

from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.rag.card_development_eval import compare_development_retrieval  # noqa: E402
from sylph_tr.rag.card_encoding_view import VIEW_VERSION, ENCODING_VIEW_VERSIONS, project_card_encoding_views, validate_encoding_view_version  # noqa: E402
from sylph_tr.rag.card_index_admission import load_card_snapshot, open_card_index  # noqa: E402
from sylph_tr.rag.card_query import CardIndexQueryEngine  # noqa: E402
from sylph_tr.rag.neural_vector import _verify_cached_model_file  # noqa: E402
from card_hierarchy_arguments import add_hierarchy_arguments, load_hierarchy_arguments  # noqa: E402
from sylph_tr.rag.card_hierarchy_evaluation import compare_development_hierarchy  # noqa: E402
from sylph_tr.rag.knowledge_hierarchy_routing import plan_hierarchy_routes  # noqa: E402


SPEC_SCHEMA = "sylph-tr.rag-development-comparison-spec/1.0"


def _material(args):
    profile = getattr(args, "encoder_profile", "minilm")
    profile_options = {"encoder_profile": profile} if profile != "minilm" else {}
    view_version=validate_encoding_view_version(getattr(args,'encoding_view_version',VIEW_VERSION))
    view_options={'encoding_view_version':view_version} if view_version != VIEW_VERSION else {}
    profile_options.update(view_options)
    snapshot = load_card_snapshot(namespace="development", source_ledger=args.source_ledger,
        repository_root=ROOT, catalog_path=args.catalog,
        expected_source_ledger_sha256=args.expected_source_ledger_sha256)
    hierarchy, routing = load_hierarchy_arguments(args, snapshot=snapshot, repository_root=ROOT)
    if hierarchy is not None:
        if (not args.expected_index_manifest_sha256 or not args.expected_encoder_fingerprint_sha256
                or not args.expected_source_ledger_sha256 or args.phase is None):
            raise ValueError("hierarchy evaluation requires independent index, encoder, source pins and explicit phase")
        if not 1 <= args.max_preview_cards <= 8 or not 64 <= args.delivery_byte_budget <= 16000:
            raise ValueError("hierarchy evaluation preview budgets exceed the existing host bounds")
    elif args.phase is not None:
        raise ValueError("hierarchy evaluation phase requires an independently pinned classification and route")
    if not 1 <= args.top_k <= 64 or not math.isfinite(args.min_dense_score) or not -1 <= args.min_dense_score <= 1:
        raise ValueError("development comparison cutoff or dense threshold is invalid")
    index = open_card_index(snapshot=snapshot, namespace="development",
        index_dir=args.index_dir, model_cache=args.model_cache,
        expected_index_manifest_sha256=args.expected_index_manifest_sha256,
        expected_encoder_fingerprint_sha256=args.expected_encoder_fingerprint_sha256,
        knowledge_hierarchy=hierarchy, hierarchy_routing=routing, **profile_options)
    try:
        query_file = json.loads(args.queries.read_text(encoding="utf-8"))
        if (not isinstance(query_file, dict)
                or query_file.get("schema_version") != "sylph-tr.rag-development-queries/1.0"
                or not isinstance(query_file.get("queries"), list)):
            raise ValueError("development query file schema is invalid")
        if profile == "e5-small":
            from sylph_tr.rag.e5_encoder import E5CardEncoder
            count = E5CardEncoder(args.model_cache, mode="document", **view_options).count_tokens
            query_count = E5CardEncoder(args.model_cache, mode="query", **view_options).count_tokens
        else:
            model_file = _verify_cached_model_file(args.model_cache, required=True)
            assert model_file is not None
            tokenizer, _special = load_tokenizer(model_file.parent)
            tokenizer.no_truncation()
            tokenizer.no_padding()
            count = lambda text: len(tokenizer.encode(text).ids)
            query_count = count
        max_tokens = index.manifest["binding"]["encoder_fingerprint"]["max_input_tokens"]
        for query in query_file["queries"]:
            if not isinstance(query, dict) or not isinstance(query.get("text"), str) or query_count(query["text"]) > max_tokens:
                raise ValueError("development query is missing or exceeds the pinned encoder limit")
        views = []
        for card in snapshot.documents:
            for view in project_card_encoding_views(card, token_count=count, max_tokens=max_tokens, **view_options):
                views.append({"document_id": card["document_id"],
                              "view_id": view["view_id"], "text": view["text"]})
        if len(views) != index.manifest["vector_count"]:
            raise ValueError("development view count differs from the validated index")
        lexical_views=views
        if view_version != VIEW_VERSION:
            lexical_views=[{'document_id':card['document_id'],'view_id':view['view_id'],'text':view['text']}
                for card in snapshot.documents for view in project_card_encoding_views(card,token_count=count,max_tokens=max_tokens)]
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
        if hierarchy is not None:
            modules = {query["query_id"]: [query.get("module")] for query in query_file["queries"]}
            # Validate public module labels without deriving them from expected evidence.
            for query_id, module_ids in modules.items():
                plan_hierarchy_routes(hierarchy=hierarchy, documents=snapshot.documents,
                    query_modules={query_id: module_ids}, phase=args.phase, config=routing)
            spec.update(schema_version="sylph-tr.rag-development-comparison-spec/1.1", formal_admission=False,
                hierarchy_preview={"hierarchy_sha256": hierarchy.hierarchy_sha256,
                    "routing_sha256": canonical_sha256(routing), "routing": routing,
                    "query_module_ids": modules, "phase": args.phase,
                    "max_preview_cards": args.max_preview_cards, "delivery_byte_budget": args.delivery_byte_budget,
                    "requirement_environment": None, "dependency_completion": False,
                    "paired_design": "same_validated_index_and_engine_both_arms;only_module_layer_routing_and_stage_selection_change",
                    "annotation_format": "same_layer_and_applicability_annotations_in_both_preview_envelopes",
                    "forbidden_source_ids": sorted(args.forbidden_source_id),
                    "revoked_hierarchy_sha256": sorted(args.revoked_hierarchy_sha256)})
        if profile != "minilm":
            spec.update(schema_version="sylph-tr.rag-development-comparison-spec/1.2",
                        encoder_profile=profile)
        if view_version != VIEW_VERSION:
            spec.update(schema_version='sylph-tr.rag-development-comparison-spec/1.3',
                encoding_view_version=view_version,lexical_view_version=VIEW_VERSION,
                lexical_view_count=len(lexical_views),lexical_views_sha256=canonical_sha256(lexical_views))
        return snapshot, index, query_file, lexical_views, allowed, spec, hierarchy, routing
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
    parser.add_argument("--encoder-profile", choices=("minilm", "e5-small"), default="minilm")
    parser.add_argument('--encoding-view-version',choices=ENCODING_VIEW_VERSIONS,default=VIEW_VERSION)
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--min-dense-score", type=float, default=0.0)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--expected-source-ledger-sha256")
    parser.add_argument("--expected-index-manifest-sha256")
    parser.add_argument("--expected-encoder-fingerprint-sha256")
    add_hierarchy_arguments(parser)
    parser.add_argument("--phase", choices=("initial", "retry", "repair"))
    parser.add_argument("--max-preview-cards", type=int, default=8)
    parser.add_argument("--delivery-byte-budget", type=int, default=16000)
    parser.set_defaults(namespace="development")
    args = parser.parse_args()
    try:
        if args.mode == "run" and args.report is None:
            raise ValueError("a separate report path is required for the evaluation run")
        snapshot, index, query_file, views, allowed, spec, hierarchy, routing = _material(args)
        with index:
            if args.mode == "create-spec":
                if args.spec.exists():
                    raise ValueError("development comparison spec already exists; choose a new pinned run")
                args.spec.parent.mkdir(parents=True, exist_ok=True)
                with args.spec.open("x", encoding="utf-8") as stream:
                    stream.write(json.dumps(spec, ensure_ascii=False, indent=2, allow_nan=False) + "\n")
                print(json.dumps(spec, ensure_ascii=False, indent=2))
                return 0
            pinned = json.loads(args.spec.read_text(encoding="utf-8"))
            if pinned != spec:
                raise ValueError("development comparison artifacts or parameters differ from the pre-run spec")
            if args.report.exists():
                raise ValueError("development comparison report already exists")
            profile_options = ({"encoder_profile": args.encoder_profile}
                               if args.encoder_profile != "minilm" else {})
            if args.encoding_view_version != VIEW_VERSION:
                profile_options['encoding_view_version']=args.encoding_view_version
            with CardIndexQueryEngine(index, model_cache=args.model_cache, threads=1,
                                     **profile_options) as engine:
                if hierarchy is None:
                    report = compare_development_retrieval(queries=query_file["queries"], views=views,
                        dense_search=engine.search, allowed_document_ids=allowed,
                        top_k=args.top_k, min_dense_score=args.min_dense_score)
                else:
                    report = compare_development_hierarchy(queries=query_file["queries"], views=views,
                        documents=snapshot.documents, knowledge_hierarchy=hierarchy, hierarchy_routing=routing,
                        dense_search=engine.search, phase=args.phase, top_k=args.top_k,
                        min_dense_score=args.min_dense_score, max_preview_cards=args.max_preview_cards,
                        delivery_byte_budget=args.delivery_byte_budget)
            report["run_spec_sha256"] = canonical_sha256(pinned)
            report["index_manifest_sha256"] = spec["index_manifest_sha256"]
            report["encoder_fingerprint_sha256"] = spec["encoder_fingerprint_sha256"]
            if args.encoding_view_version != VIEW_VERSION:
                report.update(dense_encoding_view_version=args.encoding_view_version,
                    dense_view_count=spec['view_count'],lexical_view_version=spec['lexical_view_version'],
                    lexical_view_count=spec['lexical_view_count'],lexical_views_sha256=spec['lexical_views_sha256'],
                    comparison_scope='fixed V1 lexical views; selected dense layout; same queries, allowed cards and budgets')
            args.report.parent.mkdir(parents=True, exist_ok=True)
            with args.report.open("x", encoding="utf-8") as stream:
                stream.write(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n")
            print(json.dumps({"report": str(args.report), "query_count": report["query_count"],
                              "provisional_aggregates": report.get("provisional_aggregates"),
                              **({"post_budget_provisional_aggregates": {arm: report[arm][
                                  "post_budget_provisional_aggregates"] for arm in ("flat", "hierarchical")},
                                  "formal_admission": False, "actual_model_delivery_executed": False}
                                  if hierarchy is not None else {})},
                             ensure_ascii=False, indent=2))
            return 0
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"development comparison rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
