"""Offline pipeline: new reveal semantics retain explicit certification duties."""
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sylph_tr.runtime.workflow.semantic_action_pipeline import (
    REQUIRED_SEMANTIC_FIDELITY_CHECKS, SemanticActionPipelineConfig,
    make_semantic_action_fidelity_evidence, semantic_action_fidelity_binding,
    run_semantic_action_pipeline,
)
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from unit.test_semantic_action_plan import base_environment, base_plan
from integration.test_semantic_action_pipeline import adapter


@pytest.mark.parametrize('timing', ['any_time', 'after_commit'])
def test_reveal_analysis_cannot_inherit_strict_refinement_qualification(tmp_path, monkeypatch, timing):
    # This is an explicitly identified fake prover, never real proof evidence.
    monkeypatch.setattr('sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint',
        lambda _: {'verified_identity': True, 'runtime': {'tamarin_version': '1.12.0', 'maude_version': '3.2.1'}})
    environment, plan = base_environment(), base_plan()
    environment['threat_model'] = {'network': 'active_dolev_yao', 'compromises': [{
        'id': 'RevealAlice', 'key_id': 'alice_sk', 'timing': timing,
        **({'after_event': 'BobCommit'} if timing == 'after_commit' else {})}]}
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public_pem = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def evaluator(_environment, projection):
        return make_semantic_action_fidelity_evidence(semantic_action_fidelity_binding(projection),
            checks={name: True for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS},
            evaluator='offline-test', signing_private_key=private_pem, evaluation_report_sha256='a' * 64)

    result = run_semantic_action_pipeline(run_id='threat-' + timing, requirement_environment=environment,
        semantic_action_plan=plan, config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)),
            artifact_dir=tmp_path / 'runs', trusted_fidelity_evaluators={'offline-test': public_pem}),
        fidelity_evaluator=evaluator,
        frozen_properties=compile_semantic_action_plan(plan, environment)['compiled_protocol']['property_ast']['properties'])
    assert result['executability_proved'] is True
    assert result['security_goal_proved'] is True
    assert result['proof_diagnostics']['semantic_fidelity_passed'] is True
    assert result['accepted'] is False
    assert result['status'] == 'experimental_refinement_required'
    assert 'executable_threat_model.concrete_refinement_unproved' in result['certification_blockers']
    if timing == 'after_commit':
        assert 'compromise_timing.concrete_refinement_unproved' in result['certification_blockers']
