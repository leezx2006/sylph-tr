"""Joint local premises: paired examples reach evidence/resource assertions.

No token is a protocol execution/session identity. These are admission checks,
not protocol-security or cross-session proofs.
"""
from copy import deepcopy
import json

import pytest

from sylph_tr.compiler.semantic_evidence import EvidenceScope
from sylph_tr.generation.semantic_action_plan import (
    SemanticActionError, compile_semantic_action_plan, elaborate_semantic_action_plan,
)
from unit.test_semantic_action_plan import base_environment, base_plan, dh_secret_fixture

KEY = {'owner': 'Bob', 'trust_source': 'registered'}


def local_scope():
    return EvidenceScope('Accept', 'Alice', ('context',),
                         ('share', 'other_share', 'wire', 'expected', 'proof'))


@pytest.mark.parametrize('comparison', ['before', 'after', 'absent'])
def test_comparison_order_obeys_current_local_equations(comparison):
    scope = local_scope()
    scope.construct('expected', ['context', 'share'])
    if comparison == 'before':
        scope.equal('wire', 'expected')
    scope.verify('proof', 'wire', 'bob_pk', KEY, 'verify_registered_signature', 1)
    if comparison == 'after':
        scope.equal('wire', 'expected')
    assert scope.authenticates('proof', scope.token('share'), 'Bob') == (comparison != 'absent')


@pytest.mark.parametrize('replacement', ['message', 'proof', 'share'])
def test_rebinding_never_revives_old_records_by_name(replacement):
    scope = local_scope()
    scope.construct('wire', ['share'])
    scope.verify('proof', 'wire', 'bob_pk', KEY, 'verify_registered_signature', 1)
    assert scope.authenticates('proof', scope.token('share'), 'Bob')
    ref = {'message': 'wire', 'proof': 'proof', 'share': 'share'}[replacement]
    old = scope.token(ref)
    scope.bind(ref)
    assert scope.token(ref) != old
    assert not scope.authenticates('proof', scope.token('share'), 'Bob')


@pytest.mark.parametrize('fields,expected', [
    (['proof', 'wire', 'share'], True),
    (['proof', 'wire'], False),
    (['proof', 'share'], False),
    (['wire', 'share'], False),
])
def test_state_transfer_requires_jointly_carried_binding(fields, expected):
    source = local_scope()
    source.construct('wire', ['share'])
    source.verify('proof', 'wire', 'bob_pk', KEY, 'verify_registered_signature', 1)
    target = EvidenceScope('Later', 'Alice', ('context',), ())
    target.restore(source.save(fields))
    assert target.authenticates('proof', target.token('share'), 'Bob') == expected
    if expected:
        assert target.token('share') != source.token('share')


def test_separate_frames_do_not_join_an_uncarried_message_or_share():
    source = local_scope()
    source.construct('wire', ['share'])
    source.verify('proof', 'wire', 'bob_pk', KEY, 'verify_registered_signature', 1)
    target = EvidenceScope('Later', 'Alice', ('context',), ())
    target.restore(source.save(['proof']))
    target.restore(source.save(['wire', 'share']))
    assert target.verification('proof') is not None
    assert not target.authenticates('proof', target.token('share'), 'Bob')


def test_nested_constructor_coverage_is_not_local_availability():
    scope = local_scope()
    for ref in ('inner', 'outer'):
        scope.bind(ref)
    scope.construct('inner', ['share', 'context'])
    scope.construct('outer', ['inner', 'other_share'])
    scope.equal('wire', 'outer')
    scope.verify('proof', 'wire', 'bob_pk', KEY, 'verify_registered_signature', 1)
    assert scope.authenticates('proof', scope.token('share'), 'Bob')
    target = EvidenceScope('Later', 'Alice', ('context',), ())
    target.restore(scope.save(['proof', 'wire']))
    assert 'share' not in target.bindings
    assert not target.authenticates('proof', target.token('share'), 'Bob')


def test_partial_restore_and_later_same_name_cannot_recreate_removed_relation():
    source = local_scope()
    source.construct('wire', ['share'])
    source.verify('proof', 'wire', 'bob_pk', KEY, 'verify_registered_signature', 1)
    middle = EvidenceScope('Middle', 'Alice', ('context',), ())
    middle.restore(source.save(['proof', 'wire']))
    middle.bind('share')
    last = EvidenceScope('Last', 'Alice', ('context',), ())
    last.restore(middle.save(['proof', 'wire', 'share']))
    assert not last.authenticates('proof', last.token('share'), 'Bob')


def compared_dh_fixture(comparison='before'):
    env, plan = dh_secret_fixture(authenticate_peer_share=True)
    env['values'].append(dict(id='expected', type={'kind': 'Transcript'}, creator=None, public=False))
    env['messages'][0]['fields'].append('bob_share_transcript')
    ops = plan['steps'][1]['operations']
    ops[1]['output_ref'] = 'expected'
    compare = dict(kind='compare_bound_field', left_ref='expected', right_ref='bob_share_transcript')
    if comparison != 'absent':
        ops.insert(2 if comparison == 'before' else 3, compare)
    return env, plan


@pytest.mark.parametrize('comparison', ['before', 'after', 'absent'])
def test_real_compiler_uses_comparison_at_secret_check(comparison):
    env, plan = compared_dh_fixture(comparison)
    observations = []
    if comparison == 'absent':
        with pytest.raises(SemanticActionError) as error:
            elaborate_semantic_action_plan(plan, env, _observations=observations)
        assert error.value.code == 'event.secret_without_authenticated_peer_share'
        assert observations[-1]['operation_sha256']
        assert observations[-1]['checked'] is False
        return
    result = compile_semantic_action_plan(plan, env)
    assert result['compiled_protocol']['local_derivability']['passed']
    code = result['compiled_protocol']['model_spthy']
    assert 'Eq(' in code and 'verify(' in code and 'Event_SessionSecret(' in code


@pytest.mark.parametrize('operation,code', [
    ('read_persistent_state', 'lifecycle.linear_read'),
    ('consume_state', 'lifecycle.persistent_consume'),
])
def test_state_knowledge_cannot_replace_resource_mode(operation, code):
    env, plan = base_environment(), base_plan()
    env['states'][0]['persistent'] = operation == 'consume_state'
    plan['steps'][2]['operations'][0]['kind'] = operation
    with pytest.raises(SemanticActionError) as error:
        elaborate_semantic_action_plan(plan, env)
    assert error.value.code == code


def test_consumed_state_rejects_second_accept_before_event():
    env, plan = base_environment(), base_plan()
    second = deepcopy(plan['steps'][2])
    second['step_id'] = 'SecondAccept'
    plan['steps'].append(second)
    observations = []
    with pytest.raises(SemanticActionError) as error:
        elaborate_semantic_action_plan(plan, env, _observations=observations)
    assert error.value.code == 'lifecycle.state_unavailable'
    assert observations[-1]['step_id'] == 'SecondAccept' and not observations[-1]['checked']


@pytest.mark.parametrize('carry_message', [False, True])
def test_real_dh_check_rejects_evidence_without_its_carried_message(carry_message):
    env, plan = dh_secret_fixture(authenticate_peer_share=True)
    fields = ['session_key', 'bob_share', 'verified_bob_share']
    if carry_message:
        fields.append('bob_share_transcript')
    env['states'].append(dict(id='DhContinuation', owner='Alice', access_roles=['Alice'],
                             persistent=False, initial=False, fields=fields))
    ops = plan['steps'][1]['operations']
    cut = next(i for i, op in enumerate(ops) if op['kind'] == 'confirm_session_key')
    plan['steps'][1]['operations'] = ops[:cut] + [dict(kind='create_state', state_id='DhContinuation')]
    plan['steps'].append(dict(step_id='Finish', role='Alice', operations=[
        dict(kind='consume_state', state_id='DhContinuation')] + ops[cut:]))
    if carry_message:
        assert compile_semantic_action_plan(plan, env)['compiled_protocol']['local_derivability']['passed']
    else:
        with pytest.raises(SemanticActionError) as error:
            elaborate_semantic_action_plan(plan, env)
        assert error.value.code == 'event.secret_without_authenticated_peer_share'


@pytest.mark.parametrize('carry_message', [False, True])
def test_commit_uses_joint_frame_not_verified_type_alone(carry_message):
    env, plan = base_environment(), base_plan()
    fields = ['challenge', 'verified_auth'] + (['auth_transcript'] if carry_message else [])
    env['states'].append(dict(id='AfterVerify', owner='Bob', access_roles=['Bob'], persistent=False, initial=False, fields=fields))
    ops = plan['steps'][2]['operations']
    tail = ops[4:]
    plan['steps'][2]['operations'] = ops[:4] + [dict(kind='create_state', state_id='AfterVerify')]
    restore = [dict(kind='consume_state', state_id='AfterVerify')]
    if not carry_message:
        restore.append(dict(kind='build_transcript', output_ref='auth_transcript', components=['alice_id', 'bob_id', 'challenge']))
    plan['steps'].append(dict(step_id='Finish', role='Bob', operations=restore + tail))
    if carry_message:
        assert compile_semantic_action_plan(plan, env)['compiled_protocol']['local_derivability']['passed']
    else:
        with pytest.raises(SemanticActionError) as error:
            elaborate_semantic_action_plan(plan, env)
        assert error.value.code == 'event.verification_binding_lost'


def test_long_local_equality_chain_does_not_depend_on_python_recursion_limit():
    scope = EvidenceScope('Large', 'Alice', (), [f'x{i}' for i in range(1200)])
    first = scope.token('x0')
    for i in range(1, 1200):
        scope.equal(f'x{i}', f'x{i-1}')
    assert scope.root(first) == scope.representative('x1199')


def test_authentication_formula_conjoins_identity_and_value_comparisons():
    from unit.test_authentication_evidence import abstract_evidence
    from unit.test_property_formula_hygiene import holds
    from sylph_tr.compiler.authentication_evidence import compile_evidence
    value = abstract_evidence()
    args = value['trigger']['arguments']
    value['alternatives'][0]['constraints'] = [dict(left=args[0], operator='!=', right=args[1])]
    formula = compile_evidence(value)
    assert holds(formula, [('Running', ('s', 'd'), 0), ('Middle', ('s', 'd'), 1), ('Commit', ('s', 'd'), 2)])
    assert not holds(formula, [('Running', ('s', 'd'), 0), ('Middle', ('other', 'd'), 1), ('Commit', ('s', 'd'), 2)])
    assert not holds(formula, [('Running', ('s', 's'), 0), ('Middle', ('s', 's'), 1), ('Commit', ('s', 's'), 2)])


def test_analysis_receive_outputs_are_actual_receiver_fields():
    from unit.test_unified_semantic_analysis import analysis, operation
    env, plan = base_environment(), base_plan()
    signature = deepcopy(next(v for v in env['values'] if v['id'] == 'alice_signature'))
    signature['id'] = 'wire_signature'
    env['values'].append(signature)
    env['messages'][1]['receive_fields'] = ['wire_signature']
    plan['steps'][2]['operations'][3]['signature_ref'] = 'wire_signature'
    assert compile_semantic_action_plan(plan, env)['compiled_protocol']['local_derivability']['passed']
    result = analysis(env, plan)
    row = operation(result, 'BobAccept', 'receive_message')
    assert [v['ref'] for v in row['outputs']] == ['wire_signature']
    assert all(v['local_token'] is not None for v in row['outputs'])
    verify = operation(result, 'BobAccept', 'verify_registered_signature')
    assert any(e['source'] == row['occurrence_id'] and e['target'] == verify['occurrence_id']
               and e['kind'] == 'local_value' and e['ref'] == 'wire_signature' for e in result['edges'])


def test_wrong_key_diagnostic_does_not_report_local_availability_failure():
    from unit.test_semantic_signature_key_identity import two_key_fixture
    from unit.test_unified_semantic_analysis import analysis, operation
    env, plan = two_key_fixture()
    plan['steps'][2]['operations'][3]['key_ref'] = 'alice_other_pk'
    row = operation(analysis(env, plan), 'BobAccept', 'verify_registered_signature')
    assert row['constraint_id'] == 'type.signature_key_identity'
    assert row['facts']['capability']['result'] == 'unsatisfied'
    assert row['facts']['data']['result'] == 'unknown'


def test_missing_comparison_diagnostic_is_controlled_host_information():
    env, plan = compared_dh_fixture('absent')
    with pytest.raises(SemanticActionError) as error:
        elaborate_semantic_action_plan(plan, env)
    data = json.loads(error.value.message)
    failures = data['missing_peer_evidence'][0]['local_evidence_failures']
    assert failures == [dict(evidence_ref='verified_bob_share', reason='missing_local_comparison_or_covered_share')]
    assert 'not_a_security_proof' in data['claim']
    assert not any(word in json.dumps(data) for word in ('message_token', 'local_token', 'covered_tokens'))


@pytest.mark.parametrize('swap_fields', [False, True])
def test_ordered_state_fields_reach_actual_model_and_do_not_swap_provenance(swap_fields):
    # Changing the declaration changes BOTH sides of the fact, not field
    # identity. Do not use positional proximity to manufacture a comparison.
    env, plan = base_environment(), base_plan()
    env['states'][0]['fields'] = ['challenge', 'alice_id'] if swap_fields else ['alice_id', 'challenge']
    result = compile_semantic_action_plan(plan, env)
    source = result['compiled_protocol']['model_spthy']
    expected = "'Bob', challenge, 'alice_id'" if swap_fields else "'Bob', 'alice_id', challenge"
    assert 'State_PendingChallenge(' + expected + ')' in source


def test_nested_pair_coverage_does_not_import_sender_field_identity():
    from unit.test_semantic_pair_fields import encrypted_pair_fixture
    env, plan = encrypted_pair_fixture()
    valid = compile_semantic_action_plan(plan, env)
    assert valid['compiled_protocol']['local_derivability']['passed']
    # Same available, typed pair; only the requested field is wrong.
    plan['steps'][1]['operations'][2]['index'] = 1
    with pytest.raises(SemanticActionError) as error:
        elaborate_semantic_action_plan(plan, env)
    assert error.value.code == 'type.mismatch'


def test_unavailable_but_declared_and_typed_value_never_becomes_evidence():
    env, plan = base_environment(), base_plan()
    plan['steps'][2]['operations'].pop(1)  # remove actual signature receive
    with pytest.raises(SemanticActionError) as error:
        elaborate_semantic_action_plan(plan, env)
    assert error.value.code in {'scope.unbound_value', 'requirement.message_field_missing'}


def test_dependency_worklist_matches_original_fixed_point_on_cycles_and_rebindings():
    # Independent old fixed-point algorithm as an oracle for the optimization.
    # This does not compare two wrappers of the new implementation.
    import random
    for seed in range(20):
        randomizer = random.Random(seed)
        scope = EvidenceScope('Graph', 'Alice', ('public',), [f'v{i}' for i in range(12)])
        for _ in range(35):
            left, right = randomizer.sample(list(scope.bindings), 2)
            choice = randomizer.randrange(3)
            if choice == 0:
                scope.equal(left, right)
            elif choice == 1:
                scope.inputs[scope.token(left)] = {scope.token(right)}
            else:
                scope.bind(left)
        for ref in scope.bindings:
            expected = {scope.token(ref)}
            while True:
                roots = {scope.root(t) for t in expected}
                following = set(expected)
                for token in set(scope.bindings.values()) | set(scope.inputs):
                    if scope.root(token) in roots:
                        following.add(token)
                        following.update(scope.inputs.get(token, ()))
                if following == expected:
                    break
                expected = following
            assert scope.dependencies(ref) == expected


@pytest.mark.parametrize('carry_share', [False, True])
def test_late_comparison_projects_only_jointly_carried_coverage(carry_share):
    source = local_scope()
    source.construct('expected', ['share'])
    source.verify('proof', 'wire', 'bob_pk', KEY, 'verify_registered_signature', 1)
    source.equal('wire', 'expected')
    # The construction helper itself need not survive; only the checked
    # message/evidence/share relation may survive this SINGLE state fact.
    target = EvidenceScope('Later', 'Alice', ('context',), ())
    target.restore(source.save(['wire', 'proof'] + (['share'] if carry_share else [])))
    assert target.authenticates('proof', target.token('share'), 'Bob') == carry_share


def test_real_compiler_late_comparison_then_complete_state_is_legal():
    env, plan = compared_dh_fixture('after')
    env['states'].append(dict(id='ComparedDh', owner='Alice', access_roles=['Alice'], initial=False,
        persistent=False, fields=['session_key', 'bob_share', 'bob_share_transcript', 'verified_bob_share']))
    ops = plan['steps'][1]['operations']
    cut = next(i for i, op in enumerate(ops) if op['kind'] == 'confirm_session_key')
    plan['steps'][1]['operations'] = ops[:cut] + [dict(kind='create_state', state_id='ComparedDh')]
    plan['steps'].append(dict(step_id='Finish', role='Alice', operations=[dict(kind='consume_state', state_id='ComparedDh')] + ops[cut:]))
    assert compile_semantic_action_plan(plan, env)['compiled_protocol']['local_derivability']['passed']


@pytest.mark.parametrize('persistent', [False, True])
def test_actual_state_modes_keep_distinct_resource_lifecycles(persistent):
    env, plan = base_environment(), base_plan()
    env['states'][0]['persistent'] = persistent
    plan['steps'][2]['operations'][0]['kind'] = 'read_persistent_state' if persistent else 'consume_state'
    result = compile_semantic_action_plan(plan, env)
    lifecycle = result['typed_action_ir']['state_lifecycle']['PendingChallenge']
    assert lifecycle['available_at_end'] == persistent
    assert lifecycle['consume_count'] == (0 if persistent else 1)
    assert ('!State_PendingChallenge(' in result['compiled_protocol']['model_spthy']) == persistent


def test_workflow_blocks_partial_dh_frame_before_any_external_tool(tmp_path, monkeypatch):
    from sylph_tr.runtime.workflow import semantic_action_pipeline as pipeline
    env, plan = dh_secret_fixture(authenticate_peer_share=True)
    env['states'].append(dict(id='Incomplete', owner='Alice', access_roles=['Alice'], initial=False,
        persistent=False, fields=['session_key', 'bob_share', 'verified_bob_share']))
    ops = plan['steps'][1]['operations']
    cut = next(i for i, op in enumerate(ops) if op['kind'] == 'confirm_session_key')
    plan['steps'][1]['operations'] = ops[:cut] + [dict(kind='create_state', state_id='Incomplete')]
    plan['steps'].append(dict(step_id='Finish', role='Alice', operations=[dict(kind='consume_state', state_id='Incomplete')] + ops[cut:]))
    def forbidden(*args, **kwargs):
        pytest.fail('invalid local evidence reached an external tool boundary')
    monkeypatch.setattr(pipeline, 'resolve_tamarin_binary', forbidden)
    monkeypatch.setattr(pipeline, 'check_file', forbidden)
    result = pipeline.run_semantic_action_pipeline(run_id='partial-dh', requirement_environment=env,
        semantic_action_plan=plan, config=pipeline.SemanticActionPipelineConfig(
            tamarin='must-not-execute', artifact_dir=tmp_path))
    assert result['status'] == 'semantic_action_rejected'
    assert result['diagnostic']['code'] == 'event.secret_without_authenticated_peer_share'
    assert not result['accepted'] and not result['executability_proved'] and not result['security_goal_proved']
    assert (tmp_path / 'partial-dh' / 'result.json').exists()


def test_evidence_implementations_are_bound_into_checker_identity():
    from sylph_tr.verification.canonical_kernel_bridge import checker_identity
    from pathlib import Path
    import hashlib
    root = Path(__file__).resolve().parents[2]
    manifest = checker_identity()['files']
    for name in ('semantic_evidence', 'authentication_evidence', 'semantic_action_elaboration', 'semantic_analysis'):
        path = f'src/sylph_tr/compiler/{name}.py'
        assert manifest[path] == hashlib.sha256((root / path).read_bytes()).hexdigest()


@pytest.mark.parametrize('wrong_outer_position', [False, True])
def test_actual_nested_pair_destructors_preserve_positions(wrong_outer_position):
    from unit.test_semantic_pair_fields import encrypted_pair_fixture
    env, plan = encrypted_pair_fixture()
    inner_type = deepcopy(next(v for v in env['values'] if v['id'] == 'plaintext')['type'])
    outer_type = dict(kind='Pair', items=[{'kind': 'Payload'}, inner_type])
    env['values'].extend([
        dict(id='outer_plain', type=outer_type, creator=None, public=False),
        dict(id='outer_recovered', type=deepcopy(outer_type), creator=None, public=False)])
    next(v for v in env['values'] if v['id'] == 'encrypted')['type']['message_type'] = deepcopy(outer_type)
    sender, receiver = (s['operations'] for s in plan['steps'])
    encrypt = next(op for op in sender if op['kind'] == 'encrypt_registered')
    sender.insert(sender.index(encrypt), dict(kind='build_pair', left_ref='context', right_ref='plaintext', output_ref='outer_plain'))
    encrypt['message_ref'] = 'outer_plain'
    decrypt = next(op for op in receiver if op['kind'] == 'decrypt_owned')
    decrypt['output_ref'] = 'outer_recovered'
    receiver.insert(receiver.index(decrypt) + 1, dict(kind='project_pair', pair_ref='outer_recovered',
        index=0 if wrong_outer_position else 1, output_ref='recovered_pair'))
    if wrong_outer_position:
        with pytest.raises(SemanticActionError) as error:
            elaborate_semantic_action_plan(plan, env)
        assert error.value.code == 'type.mismatch'
    else:
        model = compile_semantic_action_plan(plan, env)['compiled_protocol']['model_spthy']
        assert 'snd(outer_recovered)' in model and 'snd(recovered_pair)' in model
