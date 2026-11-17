"""Current source review constrains verification and independent fidelity binding."""
from copy import deepcopy
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.workflow.semantic_action_pipeline import (
    SemanticActionPipelineConfig, run_semantic_action_pipeline, semantic_action_fidelity_binding_for_candidate,
    make_semantic_action_fidelity_evidence, validate_semantic_action_fidelity_evidence, REQUIRED_SEMANTIC_FIDELITY_CHECKS,
)
from unit.test_layer1_alignment import inputs, reseal


def test_explicit_source_drift_stops_before_any_prover_is_needed(tmp_path):
    bundle, env, plan = inputs()
    env["messages"][1]["fields"].append("challenge")
    result = run_semantic_action_pipeline(run_id="source-drift", layer1_output=bundle, requirement_environment=env,
        semantic_action_plan=plan, config=SemanticActionPipelineConfig(tamarin="missing-test-only-prover", artifact_dir=tmp_path))
    assert result["status"] == "layer1_output_rejected", result
    assert result["layer1_output_alignment"]["has_definite_conflicts"]
    assert result["accepted"] is False
    persisted = json.loads((tmp_path / "source-drift/result.json").read_text(encoding="utf-8"))
    assert persisted["layer1_output_alignment"] == result["layer1_output_alignment"]
    assert not (tmp_path / "source-drift/model.spthy").exists()


def test_replacing_a_reviewed_key_id_stops_before_prover_even_if_plan_is_self_consistent(tmp_path):
    bundle, env, plan = inputs()
    env["keys"][0]["id"] = "other_signing_key"
    env["keys"][1]["paired_with"] = "other_signing_key"
    next(row for row in env["values"] if row["id"] == "alice_signature")["type"]["key_ref"] = "other_signing_key"
    next(op for step in plan["steps"] for op in step["operations"]
         if op["kind"] == "sign_registered")["key_ref"] = "other_signing_key"
    result = run_semantic_action_pipeline(run_id="missing-source-key-id", layer1_output=bundle,
        requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(tamarin="missing-test-only-prover", artifact_dir=tmp_path))
    assert result["status"] == "layer1_output_rejected", result
    assert any(d["code"] == "layer1.output_object_unmapped" and d["expected"] == "alice_sk"
               for d in result["layer1_output_alignment"]["diagnostics"])
    assert not (tmp_path / "missing-source-key-id/model.spthy").exists()


def test_independent_fidelity_signature_must_bind_current_layer1_review_even_for_same_plan():
    bundle, env, plan = inputs()
    binding = semantic_action_fidelity_binding_for_candidate(requirement_environment=env, semantic_action_plan=plan, layer1_output=bundle)
    assert binding["layer1_output_sha256"] == bundle["content_sha256"]
    key = Ed25519PrivateKey.generate()
    evidence = make_semantic_action_fidelity_evidence(binding, checks={k: True for k in REQUIRED_SEMANTIC_FIDELITY_CHECKS},
        evaluator="test-only", signing_private_key=key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
        evaluation_report_sha256="a" * 64)
    trust = {"test-only": key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)}
    assert validate_semantic_action_fidelity_evidence(evidence, binding=binding, trusted_evaluators=trust)["passed"]
    revised = deepcopy(bundle); revised["sections"]["participants"]["text"] += " Additional review note."
    reseal(revised)
    new_binding = semantic_action_fidelity_binding_for_candidate(requirement_environment=env, semantic_action_plan=plan, layer1_output=revised)
    report = validate_semantic_action_fidelity_evidence(evidence, binding=new_binding, trusted_evaluators=trust)
    assert not report["passed"]
    assert any(v["code"] == "fidelity.binding" and v["field"] == "layer1_output_sha256" for v in report["violations"])


def test_unknown_fields_keep_coverage_pending_without_becoming_an_automatic_conflict(tmp_path):
    bundle, env, plan = inputs()
    result = run_semantic_action_pipeline(run_id="pending-review", layer1_output=bundle, requirement_environment=env,
        semantic_action_plan=plan, config=SemanticActionPipelineConfig(tamarin="missing-test-only-prover", artifact_dir=tmp_path))
    assert result["status"] == "tool_unavailable", result
    assert result["layer1_output_alignment"]["status"] == "needs_review"
    assert result["layer1_output_alignment"]["semantic_fidelity_passed"] is False
    lineage = result["layer1_compiler_lineage"]
    assert lineage["binding"]["layer1_output_sha256"] == bundle["content_sha256"]
    assert lineage["binding"]["surface_check_sha256"] == canonical_sha256(result["tamarin_surface_check"])
    assert lineage["compiled_locations"]["rules"]["Step_AliceResponse"]["start_line"] > 0
    assert any(row["id"] == "sign_auth" and "Step_AliceResponse" in row["compiled_rule_ids"]
               for row in lineage["facts"])
    assert lineage["semantic_fidelity_passed"] is False
    persisted = json.loads((tmp_path / "pending-review/result.json").read_text(encoding="utf-8"))
    assert persisted["layer1_compiler_lineage"] == lineage


def test_frozen_candidate_fidelity_binds_document_and_structured_review_together():
    from unit.test_layer1_outline import frozen_review_input, proposal, response
    from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
    from sylph_tr.hashing import canonical_sha256
    request = frozen_review_input()
    draft = build_outline(request, proposal())
    bundle = resolve_outline(draft, response(draft))["generation_input"]["layer1_output"]
    binding = semantic_action_fidelity_binding_for_candidate(requirement_environment=request["requirement_environment"],
        semantic_action_plan=request["fixed_semantic_action_plan"], document_contract=request["document_contract"],
        source_text=request["natural_language"], layer1_output=bundle)
    assert binding["document_contract_sha256"] == canonical_sha256(request["document_contract"])
    assert binding["source_sha256"] == request["document_contract"]["source"]["sha256"]
    assert binding["layer1_output_sha256"] == bundle["content_sha256"]
    assert binding["layer1_source_sha256"] == binding["source_sha256"]
