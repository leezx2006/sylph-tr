from __future__ import annotations

from copy import deepcopy
import hashlib
from pathlib import Path

import pytest

from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from unit.test_semantic_action_plan import base_environment, base_plan
from integration.test_semantic_action_pipeline import adapter


@pytest.fixture(autouse=True)
def tool_identity(monkeypatch):
    # Only the external tool identity is synthetic; subprocesses, queues,
    # signatures, snapshots and persistence exercise the actual implementation.
    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint",
                        lambda _: {"verified_identity": True, "runtime": {
                            "tamarin_version": "1.12.0", "maude_version": "3.2.1"}})


def frozen_properties():
    # Freeze a separate task reference before handing any candidate to runtime.
    return deepcopy(compile_semantic_action_plan(base_plan(), base_environment())["compiled_protocol"]["property_ast"]["properties"])


def run_case(tmp_path, name="job", **kwargs):
    return run_semantic_action_pipeline(run_id=name, requirement_environment=base_environment(),
        semantic_action_plan=base_plan(), config=SemanticActionPipelineConfig(
            tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path / "artifacts",
            proof_store_dir=tmp_path / "proof-store"), **kwargs)


def test_canonical_proofs_use_authenticated_queue_and_resume_without_new_attempts(tmp_path):
    props = frozen_properties()
    first = run_case(tmp_path, frozen_properties=props)
    assert first["executability_proved"] is True
    assert first["security_goal_proved"] is True
    assert first["proof_endpoint"]["evidence_validated"] is True
    assert first["proof_execution_counts"]["new_proof_calls"] == 2
    assert first["proof_queue"]["properties"] == props
    second = run_case(tmp_path, frozen_properties=props)
    assert second["proof_execution_counts"]["new_proof_calls"] == 0
    assert second["proof_execution_counts"]["retained_proofs"] == 2
    assert hashlib.sha256(Path(second["model_path"]).read_bytes()).hexdigest() == second["model_sha256"]


def test_frozen_property_changed_or_deleted_is_rejected_before_proving(tmp_path):
    props = frozen_properties()[:1]
    result = run_case(tmp_path, frozen_properties=props)
    assert result["status"] == "frozen_contract_rejected"
    assert not result["accepted"]
    assert "proof_queue" not in result


def test_candidate_only_properties_cannot_grant_strict_acceptance(tmp_path):
    result = run_case(tmp_path)
    assert result["accepted"] is False
    assert result["frozen_contract_status"] == "needs_review"


def test_model_changed_after_proofs_cannot_publish_old_success(tmp_path):
    def mutate_before_publish(_env, _projection):
        with (tmp_path / "artifacts" / "job" / "model.spthy").open("ab") as stream:
            stream.write(b"\n// modified after proofs\n")
        return None
    result = run_case(tmp_path, frozen_properties=frozen_properties(), fidelity_evaluator=mutate_before_publish)
    assert result["status"] == "evidence_binding_rejected"
    assert result["executability_proved"] is False
    assert result["security_goal_proved"] is False


def test_prior_published_model_not_silently_overwritten_on_resume(tmp_path):
    result = run_case(tmp_path, frozen_properties=frozen_properties())
    path = Path(result["model_path"])
    path.write_bytes(b"user modified bytes")
    rejected = run_case(tmp_path, frozen_properties=frozen_properties())
    assert rejected["status"] == "evidence_binding_rejected"
    assert path.read_bytes() == b"user modified bytes"


def test_new_run_uses_valid_cache_but_reports_it_separately(tmp_path):
    props = frozen_properties()
    run_case(tmp_path, frozen_properties=props)
    cached = run_case(tmp_path, name="cached", frozen_properties=props)
    assert cached["proof_execution_counts"]["new_proof_calls"] == 0
    assert cached["proof_execution_counts"]["cache_reuses"] == 2


def test_cancelled_before_start_does_not_claim_proofs(tmp_path):
    result = run_case(tmp_path, frozen_properties=frozen_properties(), cancelled=lambda: True)
    assert result["status"] == "cancelled"
    assert not result["executability_proved"]
