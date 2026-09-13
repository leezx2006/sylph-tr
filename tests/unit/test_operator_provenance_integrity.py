"""Origin declarations must match host contracts, not merely contain strings."""

from copy import deepcopy

import pytest

from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.generation.signature_operator_search import signature_atomic_operator_catalog, synthesize_signature_operator_graph
from sylph_tr.hashing import canonical_sha256
from unit.test_signature_goal_search import signature_goal


@pytest.mark.parametrize("corruption, code", [
    ("source_hash", "operator.contract_mismatch"),
    ("wrong_operator", "operator.contract_mismatch"),
    ("operator_version", "operator.contract_mismatch"),
    ("proof_authority", "operator.contract_mismatch"),
    ("composition_hash", "operator.composition_hash_mismatch"),
    ("composition_version", "operator.composition_version"),
    ("pretend_legacy", "operator.contract_mismatch"),
])
def test_signature_provenance_tampering_is_rejected_before_tamarin(tmp_path, corruption, code):
    composition = synthesize_signature_operator_graph(signature_goal())
    origin = next(row["origin"] for row in composition["action_origins"] if row["operation_kind"] == "sign_registered")
    if corruption == "source_hash":
        origin["source_hash"] = "0" * 64
    elif corruption == "wrong_operator":
        # Even a genuine contract hash cannot label a signature as a send.
        send = next(row for row in signature_atomic_operator_catalog()["operators"] if row["operator_id"] == "send")
        origin.update(operator_id="send", source_hash=send["source_hash"])
    elif corruption == "operator_version":
        origin["operator_version"] = "unknown/99"
    elif corruption == "proof_authority":
        origin["proof_authority"] = "security_proved"
    elif corruption == "composition_version":
        composition["schema_version"] = "unknown/99"
    elif corruption == "pretend_legacy":
        composition["schema_version"] = "sylph-tr.executable-operator-composition/1.0"
    composition["composition_sha256"] = canonical_sha256({k: v for k, v in composition.items() if k != "composition_sha256"})
    if corruption == "composition_hash":
        composition["composition_sha256"] = "0" * 64
    result = run_semantic_action_pipeline(
        run_id="tampered", requirement_environment=composition["augmented_requirement_environment"],
        semantic_action_plan=composition["semantic_action_plan"], operator_composition=composition,
        config=SemanticActionPipelineConfig(tamarin=str(tmp_path / "missing-tamarin"), artifact_dir=tmp_path / "artifacts"),
    )
    assert result["status"] == "semantic_action_rejected"
    assert result["diagnostic"]["code"] == code


def test_signature_origin_envelope_cannot_be_grafted_onto_a_different_plan(tmp_path):
    composition = synthesize_signature_operator_graph(signature_goal())
    actual_plan = deepcopy(composition["semantic_action_plan"])
    old_id = actual_plan["steps"][0]["step_id"]
    actual_plan["steps"][0]["step_id"] = "RenamedStep"
    for row in composition["action_origins"]:
        if row["step_id"] == old_id:
            row["step_id"] = "RenamedStep"
    composition["composition_sha256"] = canonical_sha256({k: v for k, v in composition.items() if k != "composition_sha256"})
    result = run_semantic_action_pipeline(
        run_id="grafted", requirement_environment=composition["augmented_requirement_environment"],
        semantic_action_plan=actual_plan, operator_composition=composition,
        config=SemanticActionPipelineConfig(tamarin=str(tmp_path / "missing-tamarin"), artifact_dir=tmp_path / "artifacts"),
    )
    assert result["status"] == "semantic_action_rejected"
    assert result["diagnostic"]["code"] == "operator.composition_plan_mismatch"


def test_signature_origin_envelope_cannot_be_reused_for_changed_requirements(tmp_path):
    composition = synthesize_signature_operator_graph(signature_goal())
    actual_environment = deepcopy(composition["augmented_requirement_environment"])
    actual_environment["provenance"]["modeling_abstractions"].append("An additional caller-side modeling assumption.")
    result = run_semantic_action_pipeline(
        run_id="changed-requirement", requirement_environment=actual_environment,
        semantic_action_plan=composition["semantic_action_plan"], operator_composition=composition,
        config=SemanticActionPipelineConfig(tamarin=str(tmp_path / "missing-tamarin"), artifact_dir=tmp_path / "artifacts"),
    )
    assert result["status"] == "semantic_action_rejected"
    assert result["diagnostic"]["code"] == "operator.composition_requirement_mismatch"


def test_unsupported_composition_cannot_silently_become_a_direct_plan(tmp_path):
    composition = synthesize_signature_operator_graph(signature_goal())
    composition["supported"] = False
    composition["composition_sha256"] = canonical_sha256({k: v for k, v in composition.items() if k != "composition_sha256"})
    result = run_semantic_action_pipeline(
        run_id="unsupported", requirement_environment=composition["augmented_requirement_environment"],
        semantic_action_plan=composition["semantic_action_plan"], operator_composition=composition,
        config=SemanticActionPipelineConfig(tamarin=str(tmp_path / "missing-tamarin"), artifact_dir=tmp_path / "artifacts"),
    )
    assert result["status"] == "semantic_action_rejected"
    assert result["diagnostic"]["code"] == "operator.unsupported_composition"
