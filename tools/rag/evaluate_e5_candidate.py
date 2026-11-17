#!/usr/bin/env python3
"""Isolated, machine-label-only E5 ONNX comparison for development cards."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import sys
import time
from typing import Any, Mapping, Sequence

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer
import tokenizers

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from fastembed.common.preprocessor_utils import load_tokenizer  # noqa: E402
from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.rag.card_development_eval import compare_development_retrieval  # noqa: E402
from sylph_tr.rag.card_encoding_view import VIEW_VERSION, project_card_encoding_views  # noqa: E402
from sylph_tr.rag.card_index_admission import load_card_snapshot, open_card_index  # noqa: E402
from sylph_tr.rag.neural_vector import _verify_cached_model_file  # noqa: E402
from sylph_tr.rag.card_hierarchy_evaluation import compare_development_hierarchy  # noqa: E402
if __package__:
    from .card_hierarchy_arguments import add_hierarchy_arguments, load_hierarchy_arguments
else:
    from card_hierarchy_arguments import add_hierarchy_arguments, load_hierarchy_arguments


from sylph_tr.rag.e5_encoder import (  # noqa: E402
    MODEL_ID, MODEL_REVISION, WEIGHT_SHA256, TOKENIZER_SHA256, MAX_TOKENS,
    DIMENSIONS, verify_model_artifacts, make_e5_batch, masked_mean_l2,
)


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def rank_card_vectors(query_vector: np.ndarray, vectors: np.ndarray,
                      rows: Sequence[Mapping[str, Any]], *,
                      allowed_document_ids: set[str], limit: int,
                      min_score: float) -> list[dict[str, Any]]:
    """Exact cosine search in the allowed set, taking each card's best view."""
    query_vector = np.asarray(query_vector, dtype=np.float32)
    vectors = np.asarray(vectors, dtype=np.float32)
    if (vectors.ndim != 2 or query_vector.shape != (vectors.shape[1],)
            or len(rows) != len(vectors) or not np.isfinite(vectors).all()
            or not np.isfinite(query_vector).all()
            or type(limit) is not int or limit < 1 or not isinstance(allowed_document_ids, set)
            or not math.isfinite(min_score) or not -1 <= min_score <= 1):
        raise ValueError("E5 exact search has invalid vectors or policy")
    best: dict[str, dict[str, Any]] = {}
    scores = vectors @ query_vector
    for vector_id, (row, raw_score) in enumerate(zip(rows, scores)):
        document_id = row["document_id"]
        if document_id not in allowed_document_ids:
            continue
        score = float(np.clip(raw_score, -1.0, 1.0))
        if score < min_score:
            continue
        if document_id not in best or score > best[document_id]["score"]:
            best[document_id] = {"document_id": document_id, "view_id": row["view_id"],
                                 "vector_id": vector_id, "score": score}
    return sorted(best.values(), key=lambda hit: (-hit["score"], hit["document_id"]))[:limit]


def load_reusable_e5_vectors(index_dir: Path, *, expected_manifest_sha256: str,
        views, view_token_counts, spec, fingerprint):
    """Reuse only document-identical, pinned development artifacts; faults reject."""
    folder = Path(index_dir)
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    if (not expected_manifest_sha256 or canonical_sha256(manifest) != expected_manifest_sha256
            or manifest.get("schema_version") != "sylph-tr.e5-development-experiment-index/1.0"
            or manifest.get("namespace") != "development_experiment_pending_independent_review"
            or manifest.get("formal_runtime_admission") is not False
            or manifest.get("encoder_fingerprint") != fingerprint
            or manifest.get("encoder_fingerprint_sha256") != canonical_sha256(fingerprint)
            or any(manifest.get(key) != spec.get(target) for key,target in (
                ("catalog_sha256","catalog_sha256"), ("source_ledger_sha256","source_ledger_sha256"),
                ("minilm_index_manifest_sha256","index_manifest_sha256")))
            or manifest.get("card_count") != len(spec["allowed_document_ids"])
            or manifest.get("view_count") != len(views)
            or len(view_token_counts) != len(views)
            or manifest.get("document_token_count_max") != max(view_token_counts)
            or set(manifest.get("index_files_sha256",{})) != {"vectors.npy","views.jsonl"}):
        raise ValueError("E5 reuse manifest, encoder or source/corpus binding differs")
    for name,digest in manifest["index_files_sha256"].items():
        if not (folder / name).is_file() or _file_sha256(folder / name) != digest:
            raise ValueError("E5 reuse artifact is missing or corrupt")
    expected_rows = []
    for vector_id,(row,count) in enumerate(zip(views,view_token_counts,strict=True)):
        text_sha = hashlib.sha256(row["text"].encode("utf-8")).hexdigest()
        if text_sha != row["text_sha256"]:
            raise ValueError("E5 reuse current encoding text differs from its identity")
        expected_rows.append({"vector_id":vector_id,"document_id":row["document_id"],
            "view_id":row["view_id"],"text_sha256":text_sha,
            "e5_encoding_text_sha256":hashlib.sha256(("passage: " + row["text"]).encode("utf-8")).hexdigest(),
            "minilm_token_count":row["minilm_token_count"],"e5_token_count":count,
            "card_sha256":row["card_sha256"]})
    stored = [json.loads(line) for line in (folder / "views.jsonl").read_text(encoding="utf-8").splitlines()]
    if (stored != expected_rows or len({(r["document_id"],r["view_id"]) for r in stored}) != len(stored)
            or {r["document_id"] for r in stored} != set(spec["allowed_document_ids"])):
        raise ValueError("E5 reuse encoding text, token counts or vector ID mapping differs")
    vectors = np.load(folder / "vectors.npy",allow_pickle=False)
    if (vectors.shape != (len(views),DIMENSIONS) or vectors.dtype != np.float32
            or not np.isfinite(vectors).all()
            or not np.allclose(np.linalg.norm(vectors,axis=1),1.,atol=1e-5,rtol=0)):
        raise ValueError("E5 reuse vectors have invalid dimension, dtype or norms")
    return vectors, {"source_dir":str(folder.resolve()),"manifest_sha256":expected_manifest_sha256,
        "index_files_sha256":manifest["index_files_sha256"],"embedded_vectors":0,
        "reused_vectors":len(views),"formal_runtime_admission":False,
        "scope":"Document-only reuse; new queries and phase controls are validated independently."}


def validate_comparison_controls(*, spec, baseline, hierarchy, routing):
    preview = spec.get("hierarchy_preview")
    if preview is None:
        if hierarchy is not None or routing is not None or "flat" in baseline:
            raise ValueError("E5 comparison controls mix flat and hierarchical runs")
        return
    if (hierarchy is None or routing is None
            or preview.get("hierarchy_sha256") != hierarchy.hierarchy_sha256
            or preview.get("routing_sha256") != canonical_sha256(routing)
            or preview.get("routing") != routing
            or preview.get("requirement_environment") is not None
            or preview.get("dependency_completion") is not False
            or any(baseline.get(key) != preview.get(key) for key in (
                "hierarchy_sha256", "routing_sha256", "phase", "query_module_ids",
                "max_preview_cards", "delivery_byte_budget"))
            or baseline.get("requirement_environment_sha256") != canonical_sha256(None)
            or baseline.get("formal_admission") is not False
            or baseline.get("actual_model_delivery_executed") is not False
            or any(not isinstance(baseline.get(arm), dict) for arm in ("flat", "hierarchical"))):
        raise ValueError("E5 comparison controls differ from the pinned MiniLM baseline")


def run_comparison(*, queries, views, documents, dense_search, allowed_document_ids,
                   spec, baseline, hierarchy=None, routing=None):
    """Change only the encoder within the existing development evaluator."""
    validate_comparison_controls(spec=spec, baseline=baseline, hierarchy=hierarchy, routing=routing)
    preview = spec.get("hierarchy_preview")
    if preview is None:
        report = compare_development_retrieval(queries=queries, views=views,
            dense_search=dense_search, allowed_document_ids=allowed_document_ids,
            top_k=spec["top_k"], min_dense_score=spec["min_dense_score"])
        pairs = [(report, baseline)]
    else:
        report = compare_development_hierarchy(queries=queries, views=views, documents=documents,
            knowledge_hierarchy=hierarchy, hierarchy_routing=routing, dense_search=dense_search,
            phase=preview["phase"], top_k=spec["top_k"], min_dense_score=spec["min_dense_score"],
            max_preview_cards=preview["max_preview_cards"],
            delivery_byte_budget=preview["delivery_byte_budget"],
            query_module_ids=preview["query_module_ids"], requirement_environment=None)
        if report["compatibility"] != baseline["compatibility"]:
            raise ValueError("E5 and MiniLM runs do not share identical lexical inputs and eligibility")
        pairs = [(report[arm], baseline[arm]) for arm in ("flat", "hierarchical")]
    for current, reference in pairs:
        if len(current["queries"]) != len(reference["queries"]):
            raise ValueError("E5 and MiniLM runs do not share identical lexical inputs")
        for left, right in zip(current["queries"], reference["queries"], strict=True):
            keys = ("query_id", "query_sha256", "lexical_view_ranking_sha256",
                "allowed_document_ids", "allowed_view_count", "proposed_expected_evidence_document_ids",
                "proposed_answer_in_corpus", "hierarchy_route")
            if (any(left.get(key) != right.get(key) for key in keys)
                    or left["rankings"]["bm25"] != right["rankings"]["bm25"]
                    or preview is not None and left["delivery_preview"]["bm25"] !=
                        right["delivery_preview"]["bm25"]):
                raise ValueError("E5 and MiniLM runs do not share identical lexical inputs")
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("catalog", "source-ledger", "queries", "model-dir", "index-dir",
                 "spec", "minilm-report", "output-dir", "report"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--model-cache", type=Path,
                        default=ROOT / "knowledge_base/vector_store/model_cache")
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--reuse-e5-index", type=Path)
    parser.add_argument("--expected-reuse-e5-manifest-sha256")
    add_hierarchy_arguments(parser)
    for name in ("source-ledger", "index-manifest", "encoder-fingerprint"):
        parser.add_argument(f"--expected-{name}-sha256")
    parser.add_argument("--phase", choices=("initial", "retry", "repair"))
    parser.add_argument("--max-preview-cards", type=int, default=8)
    parser.add_argument("--delivery-byte-budget", type=int, default=16000)
    parser.set_defaults(namespace="development")
    args = parser.parse_args(argv)
    if args.output_dir.exists() or args.report.exists():
        raise ValueError("E5 experiment output already exists; use new isolated paths")
    if args.batch_size < 1 or args.batch_size > 8:
        raise ValueError("E5 CPU experiment batch size must be 1..8")
    if (args.reuse_e5_index is None) != (args.expected_reuse_e5_manifest_sha256 is None):
        raise ValueError("E5 reuse requires an explicit artifact directory and independent manifest pin")
    hierarchy_values = (args.knowledge_hierarchy, args.expected_knowledge_hierarchy_sha256,
                       args.hierarchy_routing, args.expected_hierarchy_routing_sha256)
    if any(value is not None for value in hierarchy_values):
        if (not all(value is not None for value in hierarchy_values)
                or not args.expected_source_ledger_sha256 or not args.expected_index_manifest_sha256
                or not args.expected_encoder_fingerprint_sha256 or args.phase is None):
            raise ValueError("E5 hierarchy requires classification, routing, source, index, encoder pins and phase")
    elif args.phase is not None or args.revoked_hierarchy_sha256 or args.forbidden_source_id:
        raise ValueError("E5 hierarchy controls require an independently pinned classification")
    os.environ["HF_HUB_OFFLINE"] = "1"
    model_digests = verify_model_artifacts(args.model_dir)
    snapshot = load_card_snapshot(namespace="development", source_ledger=args.source_ledger,
        repository_root=ROOT, catalog_path=args.catalog,
        expected_source_ledger_sha256=args.expected_source_ledger_sha256)
    hierarchy, routing = load_hierarchy_arguments(args, snapshot=snapshot, repository_root=ROOT)
    spec = json.loads(args.spec.read_text(encoding="utf-8"))
    query_file = json.loads(args.queries.read_text(encoding="utf-8"))
    baseline = json.loads(args.minilm_report.read_text(encoding="utf-8"))
    validate_comparison_controls(spec=spec, baseline=baseline, hierarchy=hierarchy, routing=routing)
    preview = spec.get("hierarchy_preview")
    if preview is not None and (
            preview["phase"] != args.phase or preview["max_preview_cards"] != args.max_preview_cards
            or preview["delivery_byte_budget"] != args.delivery_byte_budget
            or preview["forbidden_source_ids"] != sorted(args.forbidden_source_id)
            or preview["revoked_hierarchy_sha256"] != sorted(args.revoked_hierarchy_sha256)
            or preview["query_module_ids"] != {q["query_id"]: [q.get("module")] for q in query_file["queries"]}):
        raise ValueError("E5 hierarchy comparison controls differ from the explicit CLI arguments")
    with open_card_index(snapshot=snapshot, namespace="development", index_dir=args.index_dir,
            model_cache=args.model_cache, knowledge_hierarchy=hierarchy, hierarchy_routing=routing,
            expected_index_manifest_sha256=args.expected_index_manifest_sha256,
            expected_encoder_fingerprint_sha256=args.expected_encoder_fingerprint_sha256) as index:
        allowed = {card["document_id"] for card in snapshot.documents}
        if (spec.get("catalog_sha256") != canonical_sha256(snapshot.catalog)
                or spec.get("source_ledger_sha256") != snapshot.source_ledger_sha256
                or spec.get("query_file_sha256") != canonical_sha256(query_file)
                or spec.get("index_manifest_sha256") != canonical_sha256(index.manifest)
                or spec.get("encoder_fingerprint_sha256") != canonical_sha256(
                    index.manifest["binding"]["encoder_fingerprint"])
                or spec.get("allowed_document_ids") != sorted(allowed)
                or spec.get("view_count") != index.manifest["vector_count"]
                or spec.get("query_count") != len(query_file["queries"])
                or spec.get("top_k") != 5 or spec.get("min_dense_score") != 0.0
                or spec.get("fusion") != {"algorithm": "equal_weight_rrf", "rrf_k": 60}
                or baseline.get("run_spec_sha256") != canonical_sha256(spec)
                or baseline.get("index_manifest_sha256") != spec["index_manifest_sha256"]):
            raise ValueError("E5 experiment differs from the fixed MiniLM comparison inputs")
        model_file = _verify_cached_model_file(args.model_cache, required=True)
        assert model_file is not None
        mini_tokenizer, _special = load_tokenizer(model_file.parent)
        mini_tokenizer.no_truncation()
        mini_tokenizer.no_padding()
        count_minilm = lambda value: len(mini_tokenizer.encode(value).ids)
        views = []
        for card in snapshot.documents:
            for view in project_card_encoding_views(card, token_count=count_minilm,
                max_tokens=index.manifest["binding"]["encoder_fingerprint"]["max_input_tokens"]):
                views.append({"document_id": card["document_id"], "view_id": view["view_id"],
                              "text": view["text"], "text_sha256": view["text_sha256"],
                              "minilm_token_count": view["token_count"],
                              "card_sha256": canonical_sha256(card)})
        row_identity = [(row["document_id"], row["view_id"], row["text_sha256"],
                         row["minilm_token_count"], row["card_sha256"]) for row in views]
        pinned_identity = [(row["document_id"], row["view_id"], row["text_sha256"],
                            row["token_count"], row["card_sha256"]) for row in index.rows]
        if row_identity != pinned_identity:
            raise ValueError("E5 experiment changed a pinned MiniLM encoding view")

    tokenizer = Tokenizer.from_file(str(args.model_dir / "tokenizer.json"))
    pad_token_id = tokenizer.token_to_id("<pad>")
    if pad_token_id is None:
        raise ValueError("E5 tokenizer has no padding token")
    view_token_counts = [make_e5_batch([row["text"]], prefix="passage: ",
        tokenizer=tokenizer, max_tokens=MAX_TOKENS, pad_token_id=pad_token_id)[1][0]
        for row in views]
    query_token_counts = [make_e5_batch([row["text"]], prefix="query: ",
        tokenizer=tokenizer, max_tokens=MAX_TOKENS, pad_token_id=pad_token_id)[1][0]
        for row in query_file["queries"]]

    fingerprint = {
        "model_id": MODEL_ID, "revision": MODEL_REVISION, "model_files_sha256": model_digests,
        "runtime": {"onnxruntime": ort.__version__, "tokenizers": tokenizers.__version__,
                    "numpy": np.__version__},
        "document_prefix": "passage: ", "query_prefix": "query: ",
        "max_input_tokens": MAX_TOKENS, "pooling": "masked_mean", "normalization": "L2",
        "dimensions": DIMENSIONS, "dtype": "float32", "quantization": "none",
        "view_version": VIEW_VERSION,
    }
    reuse_receipt = None
    reuse_seconds = None
    if args.reuse_e5_index is not None:
        reuse_started = time.perf_counter()
        vectors, reuse_receipt = load_reusable_e5_vectors(args.reuse_e5_index,
            expected_manifest_sha256=args.expected_reuse_e5_manifest_sha256, views=views,
            view_token_counts=view_token_counts, spec=spec, fingerprint=fingerprint)
        reuse_seconds = time.perf_counter() - reuse_started

    options = ort.SessionOptions()
    options.intra_op_num_threads = 1
    options.inter_op_num_threads = 1
    options.enable_cpu_mem_arena = False
    options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_BASIC
    load_started = time.perf_counter()
    session = ort.InferenceSession(str(args.model_dir / "onnx/model.onnx"),
                                   sess_options=options, providers=["CPUExecutionProvider"])
    load_seconds = time.perf_counter() - load_started
    if ({value.name for value in session.get_inputs()}
            != {"input_ids", "attention_mask", "token_type_ids"}
            or len(session.get_outputs()) != 1):
        raise ValueError("E5 ONNX input/output contract differs")

    build_seconds = 0.0
    if reuse_receipt is None:
        started = time.perf_counter()
        encoded_vectors = []
        for offset in range(0, len(views), args.batch_size):
            texts = [row["text"] for row in views[offset:offset + args.batch_size]]
            batch, counts = make_e5_batch(texts, prefix="passage: ", tokenizer=tokenizer,
                                          max_tokens=MAX_TOKENS, pad_token_id=pad_token_id)
            if counts != view_token_counts[offset:offset + args.batch_size]:
                raise ValueError("E5 document token counts changed during encoding")
            hidden = session.run(None, batch)[0]
            encoded_vectors.append(masked_mean_l2(hidden, batch["attention_mask"]))
        vectors = np.concatenate(encoded_vectors, axis=0)
        build_seconds = time.perf_counter() - started
    if (vectors.shape != (len(views), DIMENSIONS) or not np.isfinite(vectors).all()
            or not np.allclose(np.linalg.norm(vectors, axis=1), 1.0, atol=1e-5)):
        raise ValueError("E5 document vectors failed dimension or norm verification")

    def search(query: str, *, allowed_document_ids: set[str], limit: int,
               min_score: float) -> list[dict[str, Any]]:
        batch, _ = make_e5_batch([query], prefix="query: ", tokenizer=tokenizer,
                                 max_tokens=MAX_TOKENS, pad_token_id=pad_token_id)
        hidden = session.run(None, batch)[0]
        vector = masked_mean_l2(hidden, batch["attention_mask"])[0]
        return rank_card_vectors(vector, vectors, views,
            allowed_document_ids=allowed_document_ids, limit=limit, min_score=min_score)

    report = run_comparison(queries=query_file["queries"], views=views,
        documents=snapshot.documents, dense_search=search, allowed_document_ids=allowed,
        spec=spec, baseline=baseline, hierarchy=hierarchy, routing=routing)

    args.output_dir.parent.mkdir(parents=True, exist_ok=True)
    args.output_dir.mkdir()
    vector_file = args.output_dir / "vectors.npy"
    np.save(vector_file, vectors, allow_pickle=False)
    rows_file = args.output_dir / "views.jsonl"
    with rows_file.open("w", encoding="utf-8", newline="\n") as stream:
        for vector_id, (row, count) in enumerate(zip(views, view_token_counts)):
            stream.write(json.dumps({
                "vector_id": vector_id, "document_id": row["document_id"],
                "view_id": row["view_id"], "text_sha256": row["text_sha256"],
                "e5_encoding_text_sha256": hashlib.sha256(
                    ("passage: " + row["text"]).encode("utf-8")).hexdigest(),
                "minilm_token_count": row["minilm_token_count"],
                "e5_token_count": count, "card_sha256": row["card_sha256"],
            }, ensure_ascii=False, sort_keys=True) + "\n")
    build_stats = {"embedded_vectors":len(views) if reuse_receipt is None else 0,
        "reused_vectors":0 if reuse_receipt is None else len(views),
        "document_encoding_executed":reuse_receipt is None}
    manifest = {
        "schema_version": "sylph-tr.e5-development-experiment-index/1.0",
        "namespace": "development_experiment_pending_independent_review",
        "formal_runtime_admission": False,
        "catalog_sha256": spec["catalog_sha256"],
        "source_ledger_sha256": spec["source_ledger_sha256"],
        "query_file_sha256": spec["query_file_sha256"],
        "minilm_index_manifest_sha256": spec["index_manifest_sha256"],
        "comparison_spec_sha256": canonical_sha256(spec),
        "encoder_fingerprint": fingerprint,
        "encoder_fingerprint_sha256": canonical_sha256(fingerprint),
        "card_count": len(allowed), "view_count": len(views),
        "build_stats": build_stats,
        "document_vector_reuse": reuse_receipt,
        "document_token_count_max": max(view_token_counts),
        "query_token_count_max": max(query_token_counts),
        "index_files_sha256": {"vectors.npy": _file_sha256(vector_file),
                               "views.jsonl": _file_sha256(rows_file)},
    }
    if preview is not None:
        manifest["hierarchy_preview"] = preview
    manifest_file = args.output_dir / "manifest.json"
    manifest_file.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                             encoding="utf-8")
    report["comparison_spec_sha256"] = canonical_sha256(spec)
    report["baseline_minilm_report_sha256"] = _file_sha256(args.minilm_report)
    report["e5_index_manifest_sha256"] = canonical_sha256(manifest)
    report["model_load_seconds"] = load_seconds
    report["document_build_seconds"] = build_seconds
    report["document_reuse_validation_seconds"] = reuse_seconds
    report["document_vector_reuse"] = reuse_receipt
    report["build_stats"] = build_stats
    report["minilm_provisional_aggregates"] = (baseline["provisional_aggregates"] if preview is None
        else {arm: {"pre_budget": baseline[arm]["provisional_aggregates"],
                    "post_budget": baseline[arm]["post_budget_provisional_aggregates"]}
              for arm in ("flat", "hierarchical")})
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    print(json.dumps({"e5_index": str(args.output_dir), "report": str(args.report),
                      "cards": len(allowed), "views": len(views),
                      "query_count": report["query_count"],
                      "document_build_seconds": build_seconds,
                      "build_stats": build_stats,
                      "e5_provisional_aggregates": (report["provisional_aggregates"] if preview is None
                          else {arm: report[arm]["post_budget_provisional_aggregates"]
                                for arm in ("flat", "hierarchical")})},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"E5 development experiment rejected: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
