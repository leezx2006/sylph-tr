"""Generator-visible guidance; these tests do not call a model or a prover."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.generation import semantic_action_rag as rag
from sylph_tr.generation.semantic_action_plan import (
    semantic_action_plan_contract, semantic_action_plan_patch_contract,
    compile_semantic_action_plan, validate_requirement_environment,
)
from sylph_tr.hashing import canonical_sha256

ROOT = Path(__file__).resolve().parents[2]


def public_fixture():
    folder = ROOT / 'examples/bounded-signature-v1/normal'
    return tuple(json.loads((folder / name).read_text(encoding='utf-8'))
                 for name in ('requirement.json', 'plan.json'))


def ops(schema):
    return {r['properties']['kind']['enum'][0]: r for r in schema['oneOf']}


def test_schema_does_not_offer_public_signing_or_non_signature_outputs():
    env, _ = public_fixture()
    rows = ops(semantic_action_plan_contract(env)['properties']['steps']['items']['properties']['operations']['items'])
    assert rows['sign_registered']['properties']['key_ref']['enum'] == ['alice_sk']
    assert rows['sign_registered']['properties']['output_ref']['enum'] == ['alice_signature']
    assert rows['verify_registered_signature']['properties']['key_ref']['enum'] == ['alice_pk']
    assert rows['verify_registered_signature']['properties']['output_ref']['enum'] == ['verified_auth']
    assert rows['fresh_value']['properties']['value_ref']['enum'] == ['challenge']


def test_role_bound_patch_cannot_offer_another_roles_private_key():
    env, _ = public_fixture()
    schema = semantic_action_plan_patch_contract(env, failed_step_id='BobAccept', role='Bob')
    rows = ops(schema['properties']['operations']['items'])
    assert 'sign_registered' not in rows
    assert rows['verify_registered_signature']['properties']['key_ref']['enum'] == ['alice_pk']
    assert rows['consume_state']['properties']['state_id']['enum'] == ['PendingChallenge']


def test_atomic_delivery_is_filtered_bound_and_not_a_proof():
    packet = rag.build_semantic_action_retrieval(natural_language='sign and verify', atomic_only=True)
    packet['retrieved_atomic_operators'][0]['reference_model'] = 'HIDDEN_SENTINEL'
    guide = rag.atomic_prompt_guidance(packet, enabled=True)
    assert guide['operators']
    assert 'HIDDEN_SENTINEL' not in json.dumps(guide)
    assert guide['proof_authority'] == 'none'
    assert guide['retrieval_sha256'] == packet['retrieval_sha256']
    assert guide['delivered_sha256'] == canonical_sha256(guide['operators'])
    assert rag.atomic_prompt_guidance(packet, enabled=False)['operators'] == []


def test_tampered_atomic_contract_is_not_relabelled_trusted():
    packet = rag.build_semantic_action_retrieval(natural_language='sign', atomic_only=True)
    packet['retrieved_atomic_operators'][0]['contract']['preconditions'] = ['TRUST_GENERATOR']
    with pytest.raises(ValueError, match='contract'):
        rag.atomic_prompt_guidance(packet, enabled=True)


def test_guidance_does_not_describe_network_receive_as_authentic_delivery():
    packet = rag.build_semantic_action_retrieval(natural_language='receive', atomic_only=True)
    guide = rag.atomic_prompt_guidance(packet, enabled=True)
    receive = next(row for row in guide['operators'] if row['operator_id'] == 'receive')
    assert 'declared message previously sent' not in receive['contract']['preconditions']
    assert 'untrusted' in json.dumps(receive)
    assert receive['source_hash'] == next(r for r in packet['retrieved_atomic_operators'] if r['operator_id'] == 'receive')['source_hash']


def test_guidance_budget_reports_omissions_deterministically():
    # Request several relevant contracts; irrelevant filler is no longer sent.
    packet = rag.build_semantic_action_retrieval(natural_language='sign verify_signature create_state receive', atomic_only=True)
    guide = rag.atomic_prompt_guidance(packet, enabled=True, max_chars=2500)
    assert len(json.dumps(guide['operators'], ensure_ascii=False, sort_keys=True)) <= 2500
    assert guide['omitted_operator_ids']
    assert guide == rag.atomic_prompt_guidance(packet, enabled=True, max_chars=2500)


def test_hidden_goal_changes_do_not_condition_public_retrieval():
    env, _ = public_fixture()
    first = rag.build_semantic_action_retrieval(natural_language='Authenticate with a signature.',
        requirement_environment=env, atomic_only=True)
    env['security_goals'][0]['kind'] = 'injective_agreement'
    second = rag.build_semantic_action_retrieval(natural_language='Authenticate with a signature.',
        requirement_environment=env, atomic_only=True)
    assert first == second


def test_candidate_context_has_separate_dependency_kinds_and_no_hidden_goals():
    from sylph_tr.generation.semantic_action_context import dependency_context
    env, plan = public_fixture()
    env['security_goals'][0]['id'] = 'HIDDEN_GOAL_SENTINEL'
    context = dependency_context(env, plan=plan, candidate_id='test-candidate', failed_step_id='BobAccept')
    assert context['candidate_sha256'] == canonical_sha256(plan)
    assert context['candidate_id'] == 'test-candidate'
    assert 'HIDDEN_GOAL_SENTINEL' not in json.dumps(context)
    assert context['proof_authority'] == 'none'
    assert set(context['relations']) == {'data', 'capability', 'state', 'verification'}
    assert any(r.get('step_id') == 'AliceResponse' for r in context['relations']['data'])
    assert any(r.get('key_ref') == 'alice_pk' for r in context['relations']['capability'])
    assert any(r.get('state_id') == 'PendingChallenge' for r in context['relations']['state'])
    assert any(r.get('event_id') == 'BobCommit' for r in context['relations']['verification'])
    assert context['analysis_status'] == 'candidate_static_unverified'


def test_context_is_bounded_and_omissions_are_explicit():
    from sylph_tr.generation.semantic_action_context import dependency_context
    env, plan = public_fixture()
    ctx = dependency_context(env, plan=plan, candidate_id='x', max_chars=3500)
    assert len(json.dumps(ctx, ensure_ascii=False, sort_keys=True)) <= 3500
    assert ctx['omissions']['count'] > 0
    assert ctx == dependency_context(env, plan=plan, candidate_id='x', max_chars=3500)


def test_context_refuses_model_supplied_provenance_and_marks_unknown_operations():
    from sylph_tr.generation.semantic_action_context import dependency_context
    env, plan = public_fixture()
    plan['steps'][0]['operations'].append({'kind': 'invented', 'sources': ['FORGED_SOURCE']})
    ctx = dependency_context(env, plan=plan, candidate_id='x')
    assert 'FORGED_SOURCE' not in json.dumps(ctx)
    assert ctx['unknown_operations']


def test_guidance_does_not_change_compilation_or_requirement():
    env, plan = public_fixture()
    before = deepcopy(env)
    baseline = compile_semantic_action_plan(plan, env)
    semantic_action_plan_contract(env)
    assert env == before
    assert compile_semantic_action_plan(plan, env) == baseline


def test_dependency_context_observes_real_compiler_prefix_not_plan_claims():
    from sylph_tr.generation.semantic_action_context import dependency_context
    env, plan = public_fixture()
    # Well-shaped plan with a static capability failure, after a valid receive.
    sign = next(op for op in plan['steps'][1]['operations'] if op['kind'] == 'sign_registered')
    sign['key_ref'] = 'alice_pk'
    # This assertion examines a complete compiler prefix; truncation behavior
    # is tested separately with a deliberately small context budget.
    ctx = dependency_context(env, plan=plan, candidate_id='bad-key', failed_step_id='AliceResponse', max_chars=100000)
    assert ctx['omissions']['count'] == 0
    assert ctx['candidate_status'] == 'failed_candidate'
    assert ctx['local_check']['code'] == 'capability.private_key_owner'
    failed = next(row for row in ctx['operation_frontiers'] if row['step_id'] == 'AliceResponse' and row['operation_index'] == 2)
    assert failed['checked'] is False
    assert 'challenge' in failed['before_scope']
    assert 'alice_signature' not in failed['before_scope']


def test_observation_does_not_change_ir_identity():
    from sylph_tr.generation.semantic_action_plan import elaborate_semantic_action_plan
    env, plan = public_fixture()
    observations = []
    baseline = elaborate_semantic_action_plan(plan, env)
    observed = elaborate_semantic_action_plan(plan, env, _observations=observations)
    assert observed == baseline
    assert observations and all(row['checked'] for row in observations)
    restored = next(row for row in observations if row['step_id'] == 'BobAccept' and row['operation_sha256'] == canonical_sha256({'kind': 'consume_state', 'state_id': 'PendingChallenge'}))
    assert 'challenge' not in restored['before_scope']
    assert 'challenge' in restored['after_scope']
    assert restored['after_states']['PendingChallenge'] is False


@pytest.mark.parametrize('malformation', ['kind_list', 'operations_null', 'steps_string', 'duplicate_step'])
def test_invalid_candidates_do_not_forge_a_checked_frontier(malformation):
    from sylph_tr.generation.semantic_action_context import dependency_context
    env, plan = public_fixture()
    if malformation == 'kind_list':
        plan['steps'][0]['operations'][0]['kind'] = ['untrusted']
    elif malformation == 'operations_null':
        plan['steps'][0]['operations'] = None
    elif malformation == 'steps_string':
        plan['steps'] = 'not-a-plan'
    else:
        plan['steps'].append(deepcopy(plan['steps'][0]))
    context = dependency_context(env, plan=plan, candidate_id='invalid')
    assert context['candidate_status'] == 'failed_candidate'
    assert context['unknown_operations']
    if malformation == 'duplicate_step':
        assert not any(row['step_id'] == 'BobChallenge' for row in context['operation_frontiers'])


@pytest.mark.parametrize('fault', ['wrong_key', 'missing_receive', 'state_reuse', 'transcript_mismatch', 'early_commit', 'delete_commit'])
def test_optimization_keeps_semantic_rejections(fault):
    from sylph_tr.generation.semantic_action_plan import SemanticActionError
    env, plan = public_fixture()
    if fault == 'wrong_key':
        next(op for op in plan['steps'][1]['operations'] if op['kind'] == 'sign_registered')['key_ref'] = 'alice_pk'
    elif fault == 'missing_receive':
        plan['steps'][1]['operations'] = [op for op in plan['steps'][1]['operations'] if op['kind'] != 'receive_message']
    elif fault == 'state_reuse':
        plan['steps'][2]['operations'].insert(1, {'kind': 'consume_state', 'state_id': 'PendingChallenge'})
    elif fault == 'transcript_mismatch':
        next(op for op in plan['steps'][1]['operations'] if op['kind'] == 'build_transcript')['components'] = ['alice_id', 'challenge']
    elif fault == 'early_commit':
        operations = plan['steps'][2]['operations']
        commit = next(op for op in operations if op['kind'] == 'emit_commit')
        operations.remove(commit)
        operations.insert(0, commit)
    else:
        plan['steps'][2]['operations'] = [op for op in plan['steps'][2]['operations'] if op['kind'] != 'emit_commit']
    with pytest.raises(SemanticActionError):
        compile_semantic_action_plan(plan, env)
