from __future__ import annotations

import json
from pathlib import Path

from sylph_tr.benchmark.security_benchmark import (
    PUBLIC_TASK_VERSION,
    audit_benchmark,
    audit_public_task,
    load_public_tasks,
    score_causal_localization,
)


ROOT = Path(__file__).resolve().parents[2]
BENCHMARK = ROOT / "benchmarks" / "paper-b" / "security-benchmark-v1"


def test_seed_release_is_hash_bound_and_public_private_separated() -> None:
    report = audit_benchmark(BENCHMARK)
    assert report["passed"], report["violations"]
    assert len(load_public_tasks(BENCHMARK, "generation")) == 6
    assert len(load_public_tasks(BENCHMARK, "repair")) == 6


def test_private_oracle_key_is_rejected_from_any_public_depth() -> None:
    task = {
        "schema_version": PUBLIC_TASK_VERSION,
        "task_id": "leaky",
        "subset": "generation",
        "family": "test",
        "requirements": [],
        "roles": [],
        "message_flow": [],
        "cryptographic_operations": [],
        "compromise_conditions": [],
        "visible_event_interface": [],
        "nested": {"property_ast": {"properties": []}},
    }
    report = audit_public_task(task)
    assert not report["passed"]
    assert report["violations"][0]["code"] == "public.private_key"


def test_causal_localization_reports_precision_recall_topk_and_safe_rollback() -> None:
    truth = {
        "fault_rule_names": ["Responder", "Finish"],
        "earliest_fault_generation_sequence": 8,
    }
    analysis = {
        "ranked_rule_names": ["Responder", "Setup", "Finish"],
        "rollback_decision": {"target": {"sequence": 7}},
    }
    score = score_causal_localization(truth, analysis)
    assert score["precision"] == 0.666667
    assert score["recall"] == 1.0
    assert score["top_k_any_fault_hit"] == {"1": True, "3": True, "5": True}
    assert score["rollback_safe_before_or_at_fault"] is True
    assert len(score["score_sha256"]) == 64


def test_calibration_report_has_real_counterexample_evidence() -> None:
    report_path = ROOT / "artifacts" / "paper-b-full" / "v8-security-benchmark-calibration" / "REPORT.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["all_expected_verdicts_matched"] is True
    assert report["generation_expected_match_count"] == 6
    assert report["repair_expected_match_count"] == 6
    assert report["repair_attack_trace_count"] >= 6

    repair_records = list((report_path.parent / "repair").glob("*.json"))
    assert len(repair_records) == 6
    for path in repair_records:
        record = json.loads(path.read_text(encoding="utf-8"))
        assert record["all_expected_verdicts_matched"] is True
        assert record["attack_traces"], path.name
