"""Frozen retrieval scoring must keep failures, abstention, and policy errors visible."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.formal_retrieval_eval import evaluate_frozen_retrieval


CHANNELS = ("no_rag", "bm25", "dense", "bm25_dense_rrf")


def _channel(status="no_match", ranked=(), delivered=(), ready=(), warnings=(), ms=1.0):
    return {"status": status, "ranked_document_ids": list(ranked),
            "delivered_document_ids": list(delivered),
            "ready_document_ids": list(ready),
            "warning_present_document_ids": list(warnings),
            "latency_ms": ms}


def _fixtures():
    queries = [
        {"query_id": "q1", "text": "key origin", "module": "cryptography",
         "task_id": "ordinary", "additional_excluded_family_ids": [],
         "policy_sha256": "c" * 64,
         "split": "development",
         "source_family": "jws", "allowed_document_ids": ["A", "B", "C", "D"]},
        {"query_id": "q2", "text": "unknown extension", "module": "interaction",
         "task_id": "ordinary", "additional_excluded_family_ids": [],
         "policy_sha256": "c" * 64,
         "split": "confirmation",
         "source_family": "hotp", "allowed_document_ids": ["A", "B", "C", "D"]},
        {"query_id": "q3", "text": "freshness", "module": "goals",
         "task_id": "ordinary", "additional_excluded_family_ids": [],
         "policy_sha256": "c" * 64,
         "split": "ood",
         "source_family": "dpop", "allowed_document_ids": ["A", "B", "C", "D"]},
    ]
    for row in queries:
        row["query_text"] = row.pop("text")
        row["query_sha256"] = canonical_sha256(row["query_text"])
        row.update(input_kind="public_text", layer1_output_sha256=None,
                   layer1_query_strategy=None)
    gold = {"schema_version": "sylph-tr.rag-independent-query-gold/1.0",
            "status": "independently_adjudicated",
            "author_id": "query-author", "reviewer_id": "different-reviewer",
            "judgments": [
                {"query_id": "q1", "query_sha256": queries[0]["query_sha256"],
                 "answer_in_corpus": True, "relevant_document_ids": ["A", "B"],
                 "applicable_document_ids": ["A"],
                 "conflict_document_ids": ["C"], "unknown_document_ids": ["D"],
                 "warning_required_document_ids": ["A"], "review_notes": "Source checked."},
                {"query_id": "q2", "query_sha256": queries[1]["query_sha256"],
                 "answer_in_corpus": False, "relevant_document_ids": [],
                 "applicable_document_ids": [], "conflict_document_ids": [],
                 "unknown_document_ids": [], "warning_required_document_ids": [],
                 "review_notes": "No supported card."},
                {"query_id": "q3", "query_sha256": queries[2]["query_sha256"],
                 "answer_in_corpus": True, "relevant_document_ids": ["C"],
                 "applicable_document_ids": ["C"], "conflict_document_ids": [],
                 "unknown_document_ids": [], "warning_required_document_ids": [],
                 "review_notes": "Source checked."},
            ]}
    spec = {"schema_version": "sylph-tr.rag-formal-retrieval-run-spec/1.2",
            "status": "frozen_before_retrieval",
            "reviewed_release_sha256": "a" * 64,
            "index_manifest_sha256": "b" * 64,
            "host_config_sha256": {"bm25": "d" * 64, "dense": "e" * 64,
                                   "bm25_dense_rrf": "f" * 64},
            "gold_sha256": canonical_sha256(gold),
            "queries": queries, "channels": list(CHANNELS),
            "top_k": 20, "delivery_k": 5,
            "thresholds": {"recall_at_20_min": 0.9,
                           "applicable_recall_at_5_min": 0.8,
                           "no_answer_recommendation_rate_max": 0.05}}
    no_rag = _channel()
    results = {"schema_version": "sylph-tr.rag-frozen-retrieval-results/1.0",
               "run_spec_sha256": canonical_sha256(spec),
               "reviewed_release_sha256": "a" * 64,
               "index_manifest_sha256": "b" * 64,
               "queries": [
                   {"query_id": "q1", "query_sha256": queries[0]["query_sha256"],
                    "channels": {"no_rag": deepcopy(no_rag),
                                 "bm25": _channel("ready_evidence", ["B", "A", "C"],
                                                  ["B", "A", "C"], ["B", "A", "C"]),
                                 "dense": _channel("ready_evidence", ["A", "B"],
                                                  ["A"], ["A"], ["A"]),
                                 "bm25_dense_rrf": _channel("ready_evidence", ["A", "B"],
                                                            ["A"], ["A"], ["A"])}},
                   {"query_id": "q2", "query_sha256": queries[1]["query_sha256"],
                    "channels": {"no_rag": deepcopy(no_rag),
                                 "bm25": _channel("ready_evidence", ["B"], ["B"], ["B"]),
                                 "dense": _channel(), "bm25_dense_rrf": _channel()}},
                   {"query_id": "q3", "query_sha256": queries[2]["query_sha256"],
                    "channels": {"no_rag": deepcopy(no_rag),
                                 "bm25": _channel("retrieval_error", ms=12),
                                 "dense": _channel("ready_evidence", ["C"], ["C"], ["C"]),
                                 "bm25_dense_rrf": _channel("ready_evidence", ["C"],
                                                            ["C"], ["C"])}}
               ]}
    return spec, gold, results


def test_ranked_but_undelivered_card_keeps_rank_recall_and_zero_delivery():
    spec, gold, results = _fixtures()
    results["queries"][0]["channels"]["bm25"] = _channel(
        "ranked_not_delivered", ranked=["A"])
    report = evaluate_frozen_retrieval(spec, gold, results)
    bm25 = report["aggregates"]["all"]["bm25"]
    assert bm25["recall_at_20"] == 0.25
    assert bm25["applicable_recall_at_5"] == 0.0
    results["queries"][0]["channels"]["bm25"]["delivered_document_ids"] = ["A"]
    with pytest.raises(ValueError, match="ranked-not-delivered"):
        evaluate_frozen_retrieval(spec, gold, results)


def test_metrics_count_errors_and_bad_recommendations_without_formal_admission():
    spec, gold, results = _fixtures()
    report = evaluate_frozen_retrieval(spec, gold, results)
    bm25 = report["aggregates"]["all"]["bm25"]
    dense = report["aggregates"]["all"]["dense"]
    assert bm25["answerable_denominator"] == 2
    assert bm25["recall_at_20"] == 0.5
    assert bm25["applicable_recall_at_5"] == 0.5
    assert bm25["no_answer_recommendation_rate"] == 1.0
    assert bm25["retrieval_error_count"] == 1
    assert bm25["conflict_promoted_to_ready_count"] == 1
    assert bm25["warning_omission_count"] == 1
    assert dense["recall_at_20"] == 1.0
    assert dense["applicable_recall_at_5"] == 1.0
    assert dense["no_answer_recommendation_rate"] == 0.0
    assert report["query_count"] == 3
    assert report["formal_scale_met"] is False
    assert report["reviewer_identity_verification"] == "external_required"
    assert report["formal_release_decision"] == "not_established_by_retrieval_scoring"


def test_pooled_threshold_cannot_hide_ood_failure_or_missing_split_denominator():
    spec, gold, results = _fixtures()
    spec["thresholds"]["recall_at_20_min"] = 0.5
    spec["thresholds"]["applicable_recall_at_5_min"] = 0.5
    results["queries"][2]["channels"]["dense"] = _channel()
    results["run_spec_sha256"] = canonical_sha256(spec)

    report = evaluate_frozen_retrieval(spec, gold, results)
    assert report["threshold_checks_all_queries"]["dense"] is True
    assessment = report["threshold_assessment_by_group"]
    assert assessment["all"]["dense"]["all_evaluable_and_passed"] is True
    assert assessment["ood"]["dense"]["recall_at_20"]["status"] == "fail"
    assert assessment["ood"]["dense"]["recall_at_20"]["denominator"] == 1
    assert assessment["ood"]["dense"]["no_answer_recommendation_rate"]["status"] == "not_evaluable"
    assert assessment["ood"]["dense"]["all_evaluable_and_passed"] is False
    assert assessment["confirmation"]["dense"]["recall_at_20"]["status"] == "not_evaluable"
    assert report["formal_release_decision"] == "not_established_by_retrieval_scoring"


@pytest.mark.parametrize("mutation,match", [
    ("missing_query", "result query set"),
    ("unauthorized_hit", "allowed document"),
    ("stale_spec", "run spec"),
    ("retrospective_spec", "formal run spec"),
    ("unassessed_gold", "gold.*decision"),
    ("self_review", "independent reviewer"),
])
def test_evaluation_rejects_unbound_or_unsafe_inputs(mutation, match):
    spec, gold, results = _fixtures()
    if mutation == "missing_query":
        results["queries"].pop()
    elif mutation == "unauthorized_hit":
        results["queries"][0]["channels"]["dense"]["ranked_document_ids"][0] = "E"
    elif mutation == "stale_spec":
        results["run_spec_sha256"] = "0" * 64
    elif mutation == "retrospective_spec":
        spec["schema_version"] = "sylph-tr.rag-frozen-family-query-splits/1.0"
    elif mutation == "unassessed_gold":
        gold["judgments"][0]["answer_in_corpus"] = None
        spec["gold_sha256"] = canonical_sha256(gold)
        results["run_spec_sha256"] = canonical_sha256(spec)
    else:
        gold["reviewer_id"] = gold["author_id"]
        spec["gold_sha256"] = canonical_sha256(gold)
        results["run_spec_sha256"] = canonical_sha256(spec)
    with pytest.raises(ValueError, match=match):
        evaluate_frozen_retrieval(spec, gold, results)


@pytest.mark.parametrize("mutation,match", [
    ("family_leak", "source family"),
    ("conflicting_gold", "positive and negative"),
    ("unsupported_delivery", "no-match/error"),
    ("missing_channel", "result channels"),
    ("unranked_delivery", "result delivery"),
    ("warning_outside_delivery", "result delivery"),
    ("stale_release", "reviewed_release_sha256"),
    ("query_text_changed", "query text digest"),
    ("unknown_module", "module"),
    ("nonstr_module", "module"),
    ("nonstr_status", "status"),
    ("missing_task_id", "task ID"),
    ("missing_policy_pin", "policy_sha256"),
    ("missing_exclusions", "additional excluded"),
    ("duplicate_exclusions", "additional excluded"),
    ("missing_host_config_pin", "host config"),
    ("missing_input_kind", "input kind"),
    ("unbound_layer1", "Layer1"),
])
def test_evaluation_rejects_cross_split_leaks_and_incoherent_receipts(mutation, match):
    spec, gold, results = _fixtures()
    if mutation == "family_leak":
        spec["queries"][1]["source_family"] = "jws"
    elif mutation == "conflicting_gold":
        gold["judgments"][0]["conflict_document_ids"].append("A")
    elif mutation == "unsupported_delivery":
        results["queries"][1]["channels"]["dense"]["ranked_document_ids"] = ["A"]
        results["queries"][1]["channels"]["dense"]["delivered_document_ids"] = ["A"]
    elif mutation == "missing_channel":
        del results["queries"][0]["channels"]["dense"]
    elif mutation == "unranked_delivery":
        results["queries"][0]["channels"]["dense"]["delivered_document_ids"] = ["C"]
    elif mutation == "warning_outside_delivery":
        results["queries"][0]["channels"]["dense"]["warning_present_document_ids"] = ["B"]
    elif mutation == "query_text_changed":
        spec["queries"][0]["query_text"] = "tampered query"
    elif mutation == "unknown_module":
        spec["queries"][0]["module"] = "invented_module"
    elif mutation == "nonstr_module":
        spec["queries"][0]["module"] = ["cryptography"]
    elif mutation == "nonstr_status":
        results["queries"][0]["channels"]["dense"]["status"] = ["ready_evidence"]
    elif mutation == "missing_task_id":
        del spec["queries"][0]["task_id"]
    elif mutation == "missing_policy_pin":
        del spec["queries"][0]["policy_sha256"]
    elif mutation == "missing_exclusions":
        del spec["queries"][0]["additional_excluded_family_ids"]
    elif mutation == "duplicate_exclusions":
        spec["queries"][0]["additional_excluded_family_ids"] = ["jws", "jws"]
    elif mutation == "missing_host_config_pin":
        del spec["host_config_sha256"]["dense"]
    elif mutation == "missing_input_kind":
        del spec["queries"][0]["input_kind"]
    elif mutation == "unbound_layer1":
        spec["queries"][0]["input_kind"] = "layer1_handoff"
    else:
        results["reviewed_release_sha256"] = "f" * 64
    if mutation in {"family_leak", "conflicting_gold", "query_text_changed",
                    "unknown_module", "nonstr_module", "missing_task_id",
                    "missing_policy_pin", "missing_exclusions", "duplicate_exclusions"}:
        spec["gold_sha256"] = canonical_sha256(gold)
        results["run_spec_sha256"] = canonical_sha256(spec)
    if mutation in {"missing_host_config_pin", "missing_input_kind", "unbound_layer1"}:
        spec["gold_sha256"] = canonical_sha256(gold)
        results["run_spec_sha256"] = canonical_sha256(spec)
    with pytest.raises(ValueError, match=match):
        evaluate_frozen_retrieval(spec, gold, results)


def test_cli_scores_only_externally_pinned_synthetic_files(tmp_path):
    spec, gold, results = _fixtures()
    payloads = {"run-spec": spec, "gold": gold, "results": results}
    paths = {}
    digests = {}
    for name, payload in payloads.items():
        path = tmp_path / f"synthetic-{name}.json"
        path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        paths[name] = path
        digests[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    cli = Path(__file__).resolve().parents[2] / "tools" / "rag" / "evaluate_frozen_retrieval.py"
    args = [sys.executable, str(cli),
            "--run-spec", str(paths["run-spec"]),
            "--expected-run-spec-sha256", digests["run-spec"],
            "--gold", str(paths["gold"]),
            "--expected-gold-sha256", digests["gold"],
            "--results", str(paths["results"]),
            "--expected-results-sha256", digests["results"]]
    report_path = tmp_path / "synthetic-offline-report.json"
    completed = subprocess.run(args + ["--report", str(report_path)],
                               capture_output=True, text=True, check=False)
    assert completed.returncode == 0, completed.stderr
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["evaluation_scope"] == "offline_scoring_only_not_release_admission"
    assert report["reviewer_identity_verification"] == "external_required"
    assert report["formal_release_decision"] == "not_established_by_retrieval_scoring"

    paths["results"].write_text(paths["results"].read_text(encoding="utf-8") + " ",
                                encoding="utf-8")
    rejected_path = tmp_path / "must-not-exist.json"
    rejected = subprocess.run(args + ["--report", str(rejected_path)],
                              capture_output=True, text=True, check=False)
    assert rejected.returncode == 2
    assert "results file differs" in rejected.stderr
    assert not rejected_path.exists()
