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


def test_bounded_semantic_preservation_rechecks_contract_interface_and_proofs() -> None:
    task_id = "repair-shared-key-message-plaintext-side-channel"
    task = _task(task_id)
    private = BENCHMARK / "repair" / "private" / task_id
    before = (BENCHMARK / task["defective_model_path"]).read_text(encoding="utf-8")
    after = (private / "reference-fix.spthy").read_text(encoding="utf-8")
    certificate = build_semantic_preservation_certificate(
        before,
        after,
        semantic_contract_source=(private / "semantic_contract.yaml").read_text(encoding="utf-8"),
        required_actions=task["visible_event_interface"],
        requirement_packet_sha256="1" * 64,
        property_oracle_sha256="2" * 64,
        threat_model_sha256="3" * 64,
        after_proof_results=_verified_proofs(),
    )
    assert certificate["passed"] is True
    assert certificate["after_contract"]["passed"] is True
    assert certificate["checks"]["hidden_security_goals_reproved"] is True
    assert "unrestricted natural-language equivalence" in certificate["interpretation_boundary"]


def test_preservation_fails_closed_when_repair_drops_security_proof() -> None:
    task_id = "repair-shared-key-message-plaintext-side-channel"
    task = _task(task_id)
    private = BENCHMARK / "repair" / "private" / task_id
    source = (private / "reference-fix.spthy").read_text(encoding="utf-8")
    proofs = _verified_proofs()
    proofs[-1]["status"] = "falsified"
    certificate = build_semantic_preservation_certificate(
        source,
        source,
        semantic_contract_source=(private / "semantic_contract.yaml").read_text(encoding="utf-8"),
        required_actions=task["visible_event_interface"],
        requirement_packet_sha256="1" * 64,
        property_oracle_sha256="2" * 64,
        threat_model_sha256="3" * 64,
        after_proof_results=proofs,
    )
    assert certificate["passed"] is False
    assert certificate["checks"]["hidden_security_goals_reproved"] is False


def test_counterfactual_evidence_uses_conservative_range_without_root_cause_claim() -> None:
    task_id = "repair-shared-key-message-plaintext-side-channel"
    task = _task(task_id)
    private = BENCHMARK / "repair" / "private" / task_id
    before = (BENCHMARK / task["defective_model_path"]).read_text(encoding="utf-8")
    after = (private / "reference-fix.spthy").read_text(encoding="utf-8")
    trace = {
        "schema_version": "sylph-tr.tamarin-attack-evidence/1.0",
        "lemma": "SylphTR_MessageSecrecy",
        "verdict": "falsified",
        "counterexample_formula": "Ex m #i. MessageSecret(m) @ #i & Ex #j. K(m) @ #j",
        "rule_sequence": ["Register", "Send_case_2"],
        "rule_case_sequence": ["Register", "Send_case_2"],
    }
    relevance = build_conservative_relevance_range(before, trace)
    assert "Send" in relevance["implicated_rule_names"]
    assert relevance["unique_root_cause_claimed"] is False

    preservation = build_semantic_preservation_certificate(
        before,
        after,
        semantic_contract_source=(private / "semantic_contract.yaml").read_text(encoding="utf-8"),
        required_actions=task["visible_event_interface"],
        requirement_packet_sha256="1" * 64,
        property_oracle_sha256="2" * 64,
        threat_model_sha256="3" * 64,
        after_proof_results=_verified_proofs(),
    )
    evidence = build_counterfactual_repair_evidence(
        mutation_ground_truth={"fault_rule_names": ["Send"]},
        relevance_ranges=[relevance],
        before_proof_results=[{"lemma": "SylphTR_MessageSecrecy", "status": "falsified"}],
        after_proof_results=[{"lemma": "SylphTR_MessageSecrecy", "status": "verified"}],
        actual_changed_rule_names=["Send"],
        preservation_certificate=preservation,
    )
    assert evidence["passed"] is True
    assert evidence["necessity_established"] is False
    assert evidence["unique_root_cause_established"] is False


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
