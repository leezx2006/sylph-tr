from __future__ import annotations

import json
from pathlib import Path

from sylph_tr.benchmark.repair_assurance import (
    build_conservative_relevance_range,
    build_counterfactual_repair_evidence,
    build_semantic_preservation_certificate,
)


ROOT = Path(__file__).resolve().parents[2]
BENCHMARK = ROOT / "benchmarks" / "paper-b" / "security-benchmark-v1"


def _task(task_id: str) -> dict:
    return next(
        json.loads(line)
        for line in (BENCHMARK / "repair" / "public" / "tasks.jsonl").read_text(encoding="utf-8").splitlines()
        if json.loads(line)["task_id"] == task_id
    )


def _verified_proofs() -> list[dict]:
    return [
        {"lemma": "Reach", "category": "executability", "status": "verified"},
        {"lemma": "Security", "category": "secrecy", "status": "verified"},
    ]








def test_counterfactual_evidence_rejects_an_unmodified_goal_regression() -> None:
    preservation = {"passed": True, "certificate_sha256": "4" * 64}
    relevance = {
        "implicated_rule_names": ["RepairRule"],
        "relevance_sha256": "5" * 64,
    }
    evidence = build_counterfactual_repair_evidence(
        mutation_ground_truth={"fault_rule_names": ["RepairRule"]},
        relevance_ranges=[relevance],
        before_proof_results=[
            {"lemma": "Attacked", "status": "falsified"},
            {"lemma": "Unaffected", "status": "verified"},
        ],
        after_proof_results=[
            {"lemma": "Attacked", "status": "verified"},
            {"lemma": "Unaffected", "status": "falsified"},
        ],
        actual_changed_rule_names=["RepairRule"],
        preservation_certificate=preservation,
    )

    assert evidence["passed"] is False
    assert evidence["checks"]["all_observed_attacks_eliminated_after_intervention"] is True
    assert evidence["checks"]["all_previously_verified_goals_remain_verified"] is False
