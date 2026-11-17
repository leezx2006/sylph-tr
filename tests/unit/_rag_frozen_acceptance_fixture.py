"""Synthetic retrieval evidence for exercising the release gate, never a release."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.formal_retrieval_eval import evaluate_frozen_retrieval


CHANNELS = ("no_rag", "bm25", "dense", "bm25_dense_rrf")
SPLITS = ("development", "confirmation", "ood")
MODULES = ("participants", "cryptography", "initial_trust", "interaction",
           "state_and_threat", "goals")


def write_frozen_retrieval_evidence(directory: Path, config: dict) -> Path:
    """Write a structurally valid but explicitly synthetic 120-query bundle."""
    directory.mkdir(parents=True, exist_ok=True)
    queries = []
    judgments = []
    result_rows = []
    for ordinal in range(120):
        split = SPLITS[ordinal // 40]
        query_id = f"synthetic-q{ordinal:03d}"
        query_text = f"Synthetic {split} question {ordinal}"
        query_sha = canonical_sha256(query_text)
        answerable = ordinal % 2 == 0
        queries.append({"query_id": query_id, "query_text": query_text,
                        "query_sha256": query_sha,
                        "module": MODULES[ordinal % len(MODULES)],
                        "task_id": "ordinary", "input_kind": "public_text",
                        "layer1_output_sha256": None, "layer1_query_strategy": None,
                        "additional_excluded_family_ids": [],
                        "policy_sha256": "9" * 64,
                        "split": split, "source_family": f"synthetic-{split}",
                        "allowed_document_ids": ["synthetic-card-a"]})
        judgments.append({"query_id": query_id, "query_sha256": query_sha,
                          "answer_in_corpus": answerable,
                          "relevant_document_ids": ["synthetic-card-a"] if answerable else [],
                          "applicable_document_ids": ["synthetic-card-a"] if answerable else [],
                          "conflict_document_ids": [], "unknown_document_ids": [],
                          "warning_required_document_ids": [],
                          "review_notes": "Synthetic gate fixture, not human gold."})
        empty = {"status": "no_match", "ranked_document_ids": [],
                 "delivered_document_ids": [], "ready_document_ids": [],
                 "warning_present_document_ids": [], "latency_ms": 1.0}
        hit = {"status": "ready_evidence", "ranked_document_ids": ["synthetic-card-a"],
               "delivered_document_ids": ["synthetic-card-a"],
               "ready_document_ids": ["synthetic-card-a"],
               "warning_present_document_ids": [], "latency_ms": 1.0}
        result_rows.append({"query_id": query_id, "query_sha256": query_sha,
                            "channels": {name: (dict(hit) if answerable and name != "no_rag"
                                                else dict(empty)) for name in CHANNELS}})
    gold = {"schema_version": "sylph-tr.rag-independent-query-gold/1.0",
            "status": "independently_adjudicated",
            "author_id": "synthetic-query-author",
            "reviewer_id": "synthetic-query-reviewer",
            "judgments": judgments}
    selected = config["backend"]
    host_hashes = {"bm25": "d" * 64, "dense": "e" * 64,
                   "bm25_dense_rrf": "f" * 64}
    host_hashes[selected] = canonical_sha256(config)
    index_sha = config.get("expected_index_manifest_sha256") or "b" * 64
    spec = {"schema_version": "sylph-tr.rag-formal-retrieval-run-spec/1.2",
            "status": "frozen_before_retrieval",
            "reviewed_release_sha256": config["expected_release_sha256"],
            "index_manifest_sha256": index_sha,
            "host_config_sha256": host_hashes,
            "gold_sha256": canonical_sha256(gold),
            "queries": queries, "channels": list(CHANNELS),
            "top_k": 20, "delivery_k": 5,
            "thresholds": {"recall_at_20_min": 0.9,
                           "applicable_recall_at_5_min": 0.8,
                           "no_answer_recommendation_rate_max": 0.05}}
    results = {"schema_version": "sylph-tr.rag-frozen-retrieval-results/1.0",
               "run_spec_sha256": canonical_sha256(spec),
               "reviewed_release_sha256": spec["reviewed_release_sha256"],
               "index_manifest_sha256": index_sha,
               "queries": result_rows}
    report = evaluate_frozen_retrieval(spec, gold, results)
    files = {}
    for name, value in (("run_spec", spec), ("gold", gold),
                        ("results", results)):
        path = directory / f"{name}.json"
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
        files[name] = {"path": str(path.resolve()),
                       "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    report["input_files_sha256"] = {name: files[name]["sha256"]
                                    for name in ("run_spec", "gold", "results")}
    report["evaluation_scope"] = "offline_scoring_only_not_release_admission"
    report_path = directory / "report.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    files["report"] = {"path": str(report_path.resolve()),
                       "sha256": hashlib.sha256(report_path.read_bytes()).hexdigest()}
    bundle_path = directory / "frozen-retrieval-acceptance-evidence.json"
    bundle_path.write_text(json.dumps({
        "schema_version": "sylph-tr.rag-frozen-retrieval-acceptance-evidence/1.0",
        "selected_backend": selected, "files": files}, indent=2) + "\n",
        encoding="utf-8")
    return bundle_path
