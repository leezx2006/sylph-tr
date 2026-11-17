"""The existing pipeline must freeze and expose the new existential obligation."""
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.runtime.workflow.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from unit.test_native_session_witness import inputs, with_goal


def test_native_pipeline_carries_concurrent_goal_to_its_actual_proof_obligations(tmp_path):
    env,plan=inputs()
    result=run_semantic_action_pipeline(run_id='native-overlap',requirement_environment=with_goal(env),
        semantic_action_plan=plan,config=SemanticActionPipelineConfig(
            tamarin='missing-test-only-prover',artifact_dir=tmp_path))
    assert result['status']=='tool_unavailable'
    assert result['accepted'] is False and result['semantic_fidelity_passed'] is False
    assert {(r['lemma'],r['trace_quantifier']) for r in result['proof_obligations']}=={
        ('HostDerivedExecutability','exists-trace'),('ReceiptInjectiveAgreement','all-traces'),
        ('ConcurrentCompletion','exists-trace')}
    assert result['tamarin_surface_check']['crosschecked'] is True


def test_adding_concurrency_cannot_reuse_an_old_frozen_two_property_contract(tmp_path):
    env,plan=inputs()
    old=compile_semantic_action_plan(plan,env)['compiled_protocol']['property_ast']['properties']
    result=run_semantic_action_pipeline(run_id='stale-witness-contract',requirement_environment=with_goal(env),
        semantic_action_plan=plan,frozen_properties=old,
        config=SemanticActionPipelineConfig(tamarin='missing-test-only-prover',artifact_dir=tmp_path))
    assert result['status']=='frozen_contract_rejected'
    assert result['accepted'] is False
    assert result['diagnostic']['code']=='contract.property_mismatch'
