"""An existing protocol is analyzed as supplied, never redesigned to pass."""
from copy import deepcopy
import threading
from unittest.mock import patch

import pytest

from sylph_tr.generation.protocol_document_contract import DOCUMENT_CONTRACT_VERSION
from sylph_tr.generation.semantic_action_plan import validate_requirement_environment
from sylph_tr.hashing import text_sha256
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_semantic_action_pipeline import adapter
from unit.test_semantic_asymmetric_encryption import encrypted_secret_fixture
from sylph_tr.verification.proofs import ProofResult


SOURCE = "Alice freshly generates a secret, encrypts it for Bob, and Bob decrypts the delivery."


def frozen_payload(leak=False):
    raw, plan = encrypted_secret_fixture(leak)
    env = dict(validate_requirement_environment(raw).normalized)
    source = SOURCE + (" Alice also sends the secret in plaintext." if leak else "")
    contract = {
        "schema_version": DOCUMENT_CONTRACT_VERSION, "protocol_id": env["protocol_id"],
        "task_mode": "model_existing",
        "source": {"id": "development-fixture", "revision": "1", "sha256": text_sha256(source)},
        "obligations": [
            {"id": name, "category": "cryptographic_structure",
             "source_spans": [{"start": 0, "end": len(source), "quote": source}],
             "target": {"artifact": name, "pointer": ""}, "expected": deepcopy(value)}
            for name, value in (("requirement_environment", env), ("semantic_action_plan", plan))
        ],
        "holes": [], "ambiguities": [], "unsupported_requirements": [],
        "assumptions": [{"id": "no_compromise", "origin": "modeling", "source_spans": [],
                         "description": "Uncompromised private key; symbolic perfect encryption; requires independent review."}],
    }
    return {"natural_language": source, "requirement_environment": env,
            "fixed_semantic_action_plan": plan, "document_contract": contract,
            "task_mode": "model_existing"}


def start(runtime, payload):
    with patch.object(runtime, "_require_capability"), patch.object(runtime._task_executor, "submit"):
        return runtime.start_semantic_action_workflow(payload)


def execute(runtime, job):
    # A deterministic model must work even when generation and retrieval are unavailable.
    with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("fixed model invoked LLM")), patch(
        "sylph_tr.benchmark.server.build_semantic_action_retrieval", side_effect=AssertionError("fixed model invoked RAG")
    ):
        runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    return runtime.get_generation_workflow(job.workflow_id)


def test_existing_model_runs_without_generation_provider_and_never_claims_fidelity(tmp_path):
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(adapter(tmp_path))
    try:
        with patch.object(runtime, "_codex_app_readiness", return_value={"ready": False}):
            job = start(runtime, frozen_payload())
        done = execute(runtime, job)
        assert done.state == "awaiting_fidelity"
        assert done.result["executability_proved"] is True
        assert done.result["semantic_fidelity_passed"] is False
        assert done.result["accepted"] is False
        assert done.result["model_call_records"] == []
        assert done.result["semantic_action_repairs"] == []
        assert done.result["semantic_action_plan"] == frozen_payload()["fixed_semantic_action_plan"]
        assert done.public_dict()["input"]["fixed_semantic_action_plan"] == frozen_payload()["fixed_semantic_action_plan"]
        assert done.result["source_admission"]["allowed_to_search"] is False
        assert done.result["source_admission"]["allowed_to_model"] is True
    finally:
        runtime.close()


@pytest.mark.parametrize("change", ["no_contract", "partial_contract", "changed_plan", "changed_environment", "ambiguous", "design_mode"])
def test_existing_model_requires_exact_frozen_source_bound_inputs(tmp_path, change):
    payload = frozen_payload()
    if change == "no_contract":
        payload.pop("document_contract")
    elif change == "partial_contract":
        payload["document_contract"]["obligations"].pop()
    elif change == "changed_plan":
        payload["fixed_semantic_action_plan"]["steps"][0]["operations"].pop(1)
    elif change == "changed_environment":
        payload["requirement_environment"]["messages"][0]["fields"].append("secret")
    elif change == "ambiguous":
        payload["document_contract"]["ambiguities"] = [{"id": "ambiguous", "description": "Unresolved encryption meaning.", "source_spans": [{"start": 0, "end": 5, "quote": "Alice"}]}]
    else:
        payload["task_mode"] = payload["document_contract"]["task_mode"] = "synthesize_new"
    runtime = _runtime(tmp_path)
    try:
        with pytest.raises(ValueError, match="frozen_model"):
            start(runtime, payload)
    finally:
        runtime.close()


def test_frozen_inputs_survive_restart_and_retry_and_do_not_alias_caller(tmp_path):
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(adapter(tmp_path))
    payload = frozen_payload()
    expected = deepcopy(payload["fixed_semantic_action_plan"])
    try:
        job = start(runtime, payload)
        payload["fixed_semantic_action_plan"]["steps"].clear()
        assert job.fixed_semantic_action_plan == expected
        assert execute(runtime, job).state == "awaiting_fidelity"
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    restored.tamarin = str(tmp_path / "fake-tamarin.cmd")
    try:
        prior = restored.get_generation_workflow(job.workflow_id)
        assert prior.fixed_semantic_action_plan == expected
        with patch.object(restored, "_require_capability"), patch.object(restored._task_executor, "submit"):
            retried = restored.retry_generation_workflow(job.workflow_id)
        assert retried.fixed_semantic_action_plan == expected
        assert execute(restored, retried).state == "awaiting_fidelity"
    finally:
        restored.close()


@pytest.mark.parametrize("outcome", ["falsified", "timeout", "unknown", "tool_error"])
def test_failed_existing_protocol_is_not_automatically_repaired(tmp_path, outcome):
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(adapter(tmp_path))
    payload = frozen_payload(leak=True)

    def proof(_path, lemma, quantifier, _config):
        status = "verified" if quantifier == "exists-trace" else outcome
        return ProofResult(lemma=lemma, trace_quantifier=quantifier, status=status,
            return_code=0 if status in {"verified", "falsified", "unknown"} else None,
            duration_seconds=0.01, steps=1, command=["test-proof-boundary"],
            diagnostic=status, stdout="", stderr="", output_truncated=False)

    try:
        job = start(runtime, payload)
        with patch("sylph_tr.benchmark.semantic_action_pipeline.run_proof", side_effect=proof):
            done = execute(runtime, job)
        assert done.result["security_goal_proved"] is False
        assert done.result["accepted"] is False
        assert done.result["semantic_action_plan"] == payload["fixed_semantic_action_plan"]
        assert done.result["semantic_action_repairs"] == []
        assert done.result["model_call_records"] == []
        assert done.result["analysis_complete"] is (outcome == "falsified")
        assert done.result["attack_found"] is (outcome == "falsified")
        assert done.public_dict()["attack_found"] is (outcome == "falsified")
        assert done.result["proof_outcome_counts"][outcome] == 1
    finally:
        runtime.close()


def test_fidelity_review_can_confirm_an_unsafe_model_without_certifying_it(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sylph_tr.benchmark.semantic_action_pipeline import (
        REQUIRED_SEMANTIC_FIDELITY_CHECKS, make_semantic_action_fidelity_evidence,
        semantic_action_fidelity_binding_for_candidate,
    )
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(adapter(tmp_path))
    payload = frozen_payload(leak=True)
    private = Ed25519PrivateKey.generate()
    runtime._semantic_fidelity_trust = {"independent-test-reviewer": private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)}

    def proof(_path, lemma, quantifier, _config):
        return ProofResult(lemma=lemma, trace_quantifier=quantifier,
            status="verified" if quantifier == "exists-trace" else "falsified", return_code=0,
            duration_seconds=0.01, steps=1, command=["test-proof-boundary"],
            diagnostic="test boundary", stdout="", stderr="", output_truncated=False)

    try:
        job = start(runtime, payload)
        binding = semantic_action_fidelity_binding_for_candidate(
            requirement_environment=payload["requirement_environment"],
            semantic_action_plan=payload["fixed_semantic_action_plan"],
            document_contract=payload["document_contract"], source_text=payload["natural_language"])
        evidence = make_semantic_action_fidelity_evidence(binding,
            checks={name: True for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS}, evaluator="independent-test-reviewer",
            signing_private_key=private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
            evaluation_report_sha256="a" * 64)
        with patch("sylph_tr.benchmark.semantic_action_pipeline.run_proof", side_effect=proof):
            done = execute(runtime, job)
            assert done.public_dict()["fidelity_review_available"] is True
            reviewed = runtime.submit_semantic_action_fidelity(job.workflow_id, evidence)
        assert reviewed.result["semantic_fidelity_passed"] is True
        assert reviewed.result["attack_found"] is True
        assert reviewed.result["analysis_complete"] is True
        assert reviewed.result["security_goal_proved"] is False
        assert reviewed.result["accepted"] is False
        assert reviewed.result["model_call_records"] == []
        assert reviewed.result["semantic_action_plan"] == payload["fixed_semantic_action_plan"]
    finally:
        runtime.close()
