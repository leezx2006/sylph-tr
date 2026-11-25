"""Counterexamples for key identity, fixed goals and source control flow.

These fixtures are explicit new declarations, not upgrades of historical data.
No model or external prover is called, and no test asserts NL entailment.
"""
from copy import deepcopy

import pytest

from sylph_tr.generation.planning.semantic_action_plan import (
    project_semantic_action_plan_to_protocol_dsl, compile_semantic_action_plan,
    elaborate_semantic_action_plan, SemanticActionError,
)
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment
from sylph_tr.requirements.structured_requirement_review import build_review, resolve_review
from sylph_tr.requirements.source_semantics import check_source_behavior
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan
from unit.test_semantic_action_plan import base_plan
from unit.test_structured_requirement_review import semantic_proposal, review_request


def mac_requirements(*, reuse=True, mismatch=False):
    plan = signed_challenge_requirement_plan()
    plan['shared_keys'] = [{'key_id': 'K1', 'kind': 'initial', 'owners': ['Alice', 'Bob'],
                            'initialization': 'at_most_once', 'instance_scope': 'global'}]
    if not reuse or mismatch:
        plan['shared_keys'].append({'key_id': 'K2', 'kind': 'initial', 'owners': ['Alice', 'Bob'],
                                   'initialization': 'at_most_once', 'instance_scope': 'global'})
    auth = plan['authentications'][0]
    auth.update(kind='mac', verification_trust_source='initial', shared_key_id='K1',
                verification_key_id='K2' if mismatch else 'K1')
    auth.pop('key_initialization'); auth.pop('key_pair_id', None)
    second = {**auth, 'authentication_id': 'SecondMac', 'evidence_ref': 'second_mac',
              'verified_ref': 'second_verified', 'shared_key_id': 'K1' if reuse else 'K2',
              'verification_key_id': 'K1' if reuse else 'K2'}
    plan['authentications'].append(second)
    plan['threat_assumptions'] = ['Active Dolev-Yao network.']
    plan['modeling_abstractions'] = ['Symbolic MACs and explicitly pre-shared keys.']
    plan['threat_model'] = {'network': 'active_dolev_yao', 'compromises': []}
    from current_requirements import source_atomic_groups
    plan['atomic_groups'] = source_atomic_groups(mac_actions(plan))
    return plan


def mac_actions(plan):
    actions = base_plan()
    actions['steps'][1]['operations'][3]['event_id'] = 'InjectiveAgreementRunning'
    actions['steps'][2]['operations'][-2]['event_id'] = 'InjectiveAgreementCommit'
    for step in actions['steps']:
        for op in step['operations']:
            if op['kind'] == 'sign_registered':
                op.update(kind='compute_mac', key_ref=plan['authentications'][0]['shared_key_id'])
            elif op['kind'] == 'verify_registered_signature':
                op.update(kind='verify_mac', key_ref=plan['authentications'][0]['verification_key_id'],
                          mac_ref=op.pop('signature_ref'))
    return actions


@pytest.mark.parametrize('reuse', [True, False])
def test_mac_reuse_and_separation_are_source_choices(reuse):
    env = elaborate_requirement_semantic_plan(mac_requirements(reuse=reuse), source_text='Explicit key identities.')['requirement_environment']
    assert [k['id'] for k in env['keys']] == (['K1'] if reuse else ['K1', 'K2'])
    types = {v['id']: v['type'] for v in env['values']}
    assert types['alice_signature']['key_ref'] == 'K1'
    assert types['second_mac']['key_ref'] == ('K1' if reuse else 'K2')


@pytest.mark.parametrize('operation', ['compute_mac', 'verify_mac'])
def test_same_owners_never_authorize_substitution_of_another_key(operation):
    requirement = mac_requirements(reuse=False)
    env = elaborate_requirement_semantic_plan(requirement, source_text='K1 and K2 are distinct.')['requirement_environment']
    actions = mac_actions(requirement)
    next(op for s in actions['steps'] for op in s['operations'] if op['kind'] == operation)['key_ref'] = 'K2'
    with pytest.raises(SemanticActionError, match='type.mac_key_identity'):
        elaborate_semantic_action_plan(actions, env)


def test_explicit_wrong_key_behavior_is_compiled_without_repair():
    requirement = mac_requirements(mismatch=True)
    env = elaborate_requirement_semantic_plan(requirement, source_text='The existing protocol computes under K1 and verifies under K2.')['requirement_environment']
    projection = project_semantic_action_plan_to_protocol_dsl(mac_actions(requirement), env)
    ops = [op for s in projection['typed_action_ir']['transitions'] for op in s['operations']]
    assert next(o for o in ops if o['kind'] == 'compute_mac')['key_ref'] == 'K1'
    assert next(o for o in ops if o['kind'] == 'verify_mac')['key_ref'] == 'K2'
    # The generated verification equation really uses K2. A failed equation is
    # left to model analysis; no fixture claims this rule is reachable or safe.
    transition = projection['protocol_dsl']['transitions'][-1]
    calculated = next(b for b in transition['let_bindings'] if b['name'] == 'calculated_verified_auth')
    assert calculated['term']['key']['key_id'] == 'K2'
    compiled = compile_semantic_action_plan(mac_actions(requirement), env)['compiled_protocol']
    sender = next(r for r in compiled['codegen_units'] if r.get('name') == 'Step_AliceResponse')
    receiver = next(r for r in compiled['codegen_units'] if r.get('name') == 'Step_BobAccept')
    assert next(b['term'] for b in sender['let_bindings'] if b['name'] == 'alice_signature') == 'mac(auth_transcript, key_K1)'
    assert next(b['term'] for b in receiver['let_bindings'] if b['name'] == 'calculated_verified_auth') == 'mac(auth_transcript, key_K2)'


def test_legacy_owner_only_mac_is_ambiguous_when_two_keys_exist():
    from unit.test_mac_comparison_compilation import mac_fixture
    env, actions = mac_fixture()
    env['keys'].append(dict(id='another_key', kind='shared', owner=None,
                            owners=['Alice', 'Bob'], trust_source='initial'))
    with pytest.raises(SemanticActionError, match='requirement.mac_key_ambiguous'):
        elaborate_semantic_action_plan(actions, env)


@pytest.mark.parametrize('declared', [False, True])
def test_existing_protocol_never_gains_an_unlisted_comparison(declared):
    requirement = mac_requirements()
    if declared:
        requirement['behavior_constraints'].append(dict(constraint_id='SourceComparison', kind='compare', role='Bob',
            left_ref='alice_id', right_ref='bob_id', acceptance_id='BobAcceptance', input_message_id=None))
    env = elaborate_requirement_semantic_plan(requirement, source_text='Explicit existing-protocol checks.')['requirement_environment']
    env['source_semantics']['task_mode'] = 'model_existing'
    actions = mac_actions(requirement)
    actions['steps'][-1]['operations'].insert(-2, dict(kind='compare_bound_field', left_ref='alice_id', right_ref='bob_id'))
    if not declared:
        with pytest.raises(SemanticActionError, match='requirement_plan.semantics_unsupported'):
            compile_semantic_action_plan(actions, env)
    else:
        env['source_semantics']['atomic_groups'][-1]['operations'].append(dict(kind='compare_bound_field',ref='SourceComparison'))
        out = compile_semantic_action_plan(actions, env)
        bob = next(r for r in out['compiled_protocol']['codegen_units'] if r.get('name') == 'Step_BobAccept')
        assert any(a['name'] == 'Eq' and set(a['arguments']) == {"'alice_id'", "'bob_id'"} for a in bob['actions'])


@pytest.mark.parametrize('declared', [False, True])
def test_acceptance_verification_conjunction_cannot_be_strengthened(declared):
    requirement = mac_requirements()
    requirement['messages'][1]['fields'].append('second_mac')
    next(r for r in requirement['behavior_constraints'] if r.get('message_id') == 'AuthenticationMessage'
         and r.get('direction') == 'receive_message')['receive_fields'].append('second_mac')
    if declared: requirement['behavior_constraints'][0]['verified_refs'].append('second_verified')
    env = elaborate_requirement_semantic_plan(requirement, source_text='Explicit source acceptance condition.')['requirement_environment']
    actions = mac_actions(requirement)
    actions['steps'][1]['operations'].insert(3, dict(kind='compute_mac', key_ref='K1', message_ref='auth_transcript', output_ref='second_mac'))
    actions['steps'][-1]['operations'].insert(4, dict(kind='verify_mac', key_ref='K1', message_ref='auth_transcript', mac_ref='second_mac', output_ref='second_verified'))
    if not declared:
        with pytest.raises(SemanticActionError, match='requirement_plan.behavior_conflict'):
            elaborate_semantic_action_plan(actions, env)
    else:
        requirement_groups = env['source_semantics']['atomic_groups']
        requirement_groups[1]['operations'].append(dict(kind='compute_mac',ref='second_mac'))
        requirement_groups[2]['operations'].append(dict(kind='verify_mac',ref='second_verified'))
        assert elaborate_semantic_action_plan(actions, env)['source_behavior']['mode'] == 'explicit_source_constraints'


def test_persistent_state_in_an_existing_replay_model_is_not_repaired_to_linear():
    requirement = mac_requirements()
    requirement['states'][0]['lifecycle'] = 'persistent'
    requirement['behavior_constraints'][0]['state_access'] = 'read_persistent_state'
    next(o for g in requirement['atomic_groups'] for o in g['operations'] if o['kind']=='consume_state')['kind']='read_persistent_state'
    env = elaborate_requirement_semantic_plan(requirement, source_text='The existing stored challenge may be read repeatedly.')['requirement_environment']
    actions = mac_actions(requirement)
    next(o for o in actions['steps'][-1]['operations'] if o['kind'] == 'consume_state')['kind'] = 'read_persistent_state'
    result = compile_semantic_action_plan(actions, env)
    assert env['states'][0]['persistent'] is True
    assert any(o['kind'] == 'read_persistent_state' for o in result['typed_action_ir']['transitions'][-1]['operations'])
    rule = next(r for r in result['compiled_protocol']['codegen_units'] if r.get('name') == 'Step_BobAccept')
    assert any('PendingChallenge' in p['name'] and p['persistent'] for p in rule['premises'])


def test_reveal_resolves_to_the_reused_key_object_not_the_relation_name():
    plan = mac_requirements()
    plan['threat_model']['compromises'] = [dict(authentication_id='SecondMac', timing='any_time', goal_id=None)]
    env = elaborate_requirement_semantic_plan(plan, source_text='Reveal shared K1.')['requirement_environment']
    assert env['threat_model']['compromises'][0]['key_id'] == 'K1'
    assert len(env['keys']) == 1


def test_verification_key_can_be_revealed_by_its_own_declared_identity():
    plan = mac_requirements(mismatch=True)
    plan['threat_model']['compromises'] = [dict(key_id='K2', timing='any_time', goal_id=None)]
    env = elaborate_requirement_semantic_plan(plan, source_text='Reveal only K2.')['requirement_environment']
    assert env['threat_model']['compromises'][0]['key_id'] == 'K2'


@pytest.mark.parametrize('old,new', [('K1', 'RenamedSharedKey'), ('challenge', 'session_nonce'), ('Alice', 'AClient')])
def test_internal_symbol_renaming_preserves_key_goal_and_behavior_structure(old, new):
    plan = mac_requirements()
    def rename(value, before, after):
        if isinstance(value, str): return after if value == before else value
        if isinstance(value, list): return [rename(v, before, after) for v in value]
        if isinstance(value, dict): return {k: (v if k in {'kind', 'source', 'condition', 'first_kind', 'then_kind', 'schema_version'} else rename(v, before, after)) for k, v in value.items()}
        return value
    first = elaborate_requirement_semantic_plan(plan, source_text='Explicit fixture.')['requirement_environment']
    second = elaborate_requirement_semantic_plan(rename(plan, old, new), source_text='Explicit fixture.')['requirement_environment']
    first.pop('provenance'); second.pop('provenance')
    assert first == rename(second, new, old)


def test_two_reveal_policies_for_the_same_reused_key_are_rejected():
    plan = mac_requirements()
    plan['threat_model']['compromises'] = [dict(authentication_id=a['authentication_id'], timing='any_time', goal_id=None) for a in plan['authentications']]
    with pytest.raises(SemanticActionError, match='one explicit reveal policy per key'):
        elaborate_requirement_semantic_plan(plan, source_text='One actual shared key.')


def test_missing_mac_key_choice_stays_unknown_in_review():
    proposal = semantic_proposal()
    plan = mac_requirements()
    plan['authentications'] = plan['authentications'][:1]
    plan['authentications'][0].pop('shared_key_id')
    proposal['semantic_plan'] = plan
    source = review_request()
    source['natural_language'] += ' Alice and Bob MAC the data with an initial shared key.'
    for row in proposal['provenance']: row['quotes'] = [source['natural_language']]
    proposal['provenance'].append({'target': 'shared_keys/K1', 'quotes': [source['natural_language']]})
    draft = build_review(source, proposal)
    assert draft['semantic_plan']['authentications'][0]['shared_key_id'] is None
    assert any(i['kind'] == 'needs_clarification' and i['target'].endswith('/shared_key_id') for i in draft['issues'])
    result = resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
    assert result['generation_input'] is None


def test_unknown_key_name_is_not_bound_to_an_unknown_mac_reference():
    from sylph_tr.requirements.review_partial_checks import partial_semantic_errors
    plan = mac_requirements()
    plan['shared_keys'] = [dict(key_id=None, kind='initial', owners=['Alice', 'Charlie'])]
    for row in plan['authentications']:
        row['shared_key_id'] = row['verification_key_id'] = None
    assert not any(e.code == 'requirement_plan.shared_key_identity' for e in partial_semantic_errors(plan))


def test_selected_verification_cannot_redefine_the_goal_subject():
    proposal = semantic_proposal(); plan = proposal['semantic_plan']
    plan['roles'].append({'role_id': 'Charlie'})
    plan['authentications'].append({**plan['authentications'][0], 'authentication_id': 'CharlieAuth',
        'producer_role': 'Charlie', 'key_pair_id': 'CharlieKey', 'evidence_ref': 'charlie_signature', 'verified_ref': 'charlie_verified'})
    plan['security_intents'][0]['verified_ref'] = 'charlie_verified'
    request = review_request(); request['natural_language'] += ' Charlie also signs; the requested goal remains Alice and Bob. Private keys are never compromised.'
    plan['threat_assumptions'] = ['Private keys are never compromised.']
    plan['threat_model'] = dict(network='active_dolev_yao', compromises=[])
    for row in proposal['provenance']: row['quotes'] = [request['natural_language']]
    for target in ('roles/Charlie', 'authentications/CharlieAuth'):
        proposal['provenance'].append(dict(target=target, quotes=[request['natural_language']]))
    draft = build_review(request, proposal)
    assert any(i['code'] == 'requirement_plan.goal_guard_role' for i in draft['issues'])
    assert draft['semantic_plan']['security_intents'][0]['claimant_role'] == 'Alice'
    with pytest.raises(ValueError, match='extraction_invalid'):
        resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))


@pytest.mark.parametrize('strength', ['injective_agreement', 'noninjective_agreement'])
def test_switching_compatible_witness_preserves_the_complete_goal(strength):
    plan = mac_requirements(reuse=False)
    plan['security_intents'][0]['kind'] = strength
    plan['behavior_constraints'][0]['verified_refs'] = ['verified_auth', 'second_verified']
    first = elaborate_requirement_semantic_plan(plan, source_text='Both checks are explicit; the goal stays Alice/Bob in this challenge session.')['requirement_environment']
    plan['security_intents'][0]['verified_ref'] = 'second_verified'
    second = elaborate_requirement_semantic_plan(plan, source_text='Both checks are explicit; the goal stays Alice/Bob in this challenge session.')['requirement_environment']
    assert first['security_goals'] == second['security_goals']
    assert first['events'] == second['events']
    assert first['source_semantics'] == second['source_semantics']


def test_witness_choice_supports_explicit_persistent_session_policy():
    from sylph_tr.requirements.review_choice_policy import verification_candidates
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['states'][0]['lifecycle'] = 'persistent'
    plan['behavior_constraints'][0]['state_access'] = 'read_persistent_state'
    provenance = {r['target']: {'review_status': 'user_confirmed'} for r in proposal['provenance']}
    context = dict(producer_role='Alice', verifier_role='Bob', kind='signature',
                   message_ref='auth_transcript', state_id='PendingChallenge')
    before = deepcopy(plan)
    candidates = verification_candidates(plan, 'security_intents/InjectiveAgreement/verified_ref', provenance, context)
    assert candidates[0]['status'] == 'compatible', candidates
    assert candidates[0]['state_ids'] == ['PendingChallenge']
    assert plan == before


def test_changed_send_direction_conflicts_with_declared_source_order():
    plan = mac_requirements()
    plan['behavior_constraints'].append(dict(constraint_id='BobChallengeBeforeAccept', kind='state_order', role='Bob',
        first_kind='send_message', first_ref='ChallengeMessage', then_kind='accept', then_ref='InjectiveAgreement', state_id='PendingChallenge'))
    elaborate_requirement_semantic_plan(plan, source_text='Bob sends the challenge before accepting.')
    plan['messages'][0].update(sender='Alice', receiver='Bob')
    with pytest.raises(SemanticActionError, match='requirement_plan.behavior_conflict'):
        elaborate_requirement_semantic_plan(plan, source_text='Alice sends the challenge instead.')


@pytest.mark.parametrize('field', ['claimant_role', 'verifier_role', 'session_ref', 'acceptance_id'])
def test_missing_goal_context_never_inherits_a_witness_context(field):
    proposal = semantic_proposal(); proposal['semantic_plan']['security_intents'][0].pop(field)
    draft = build_review(review_request(), proposal)
    assert draft['semantic_plan']['security_intents'][0][field] is None
    assert any(i['kind'] == 'needs_clarification' and i['target'].endswith('/' + field) for i in draft['issues'])


def test_changed_acceptance_condition_does_not_inherit_old_goal_evidence():
    plan = signed_challenge_requirement_plan()
    plan['behavior_constraints'][0]['verified_refs'] = ['unrelated_verified']
    with pytest.raises(SemanticActionError, match='requirement_plan.behavior_conflict'):
        elaborate_requirement_semantic_plan(plan, source_text='Independent acceptance condition.')


@pytest.mark.parametrize('kind', ['local_order', 'state_order'])
def test_source_order_is_checked_against_actions_and_real_state_edges(kind):
    requirement = mac_requirements()
    row = dict(constraint_id='SourceOrder', kind=kind, role='Bob',
        first_kind='receive_message' if kind == 'local_order' else 'send_message',
        first_ref='AuthenticationMessage' if kind == 'local_order' else 'ChallengeMessage',
        then_kind='accept', then_ref='InjectiveAgreement')
    if kind == 'state_order': row['state_id'] = 'PendingChallenge'
    requirement['behavior_constraints'].append(row)
    env = elaborate_requirement_semantic_plan(requirement, source_text='Explicit local/session order.')['requirement_environment']
    actions = mac_actions(requirement)
    valid = elaborate_semantic_action_plan(actions, env)
    assert 'SourceOrder' in valid['source_behavior']['checked']
    from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
    parsed = validate_requirement_environment(env)
    broken = deepcopy(valid['transitions'])
    if kind == 'local_order':
        ops = broken[-1]['operations']; receive = next(o for o in ops if o['kind'] == 'receive_message')
        ops.remove(receive); ops.append(receive)
    else:
        broken[0]['operations'] = [o for o in broken[0]['operations'] if o['kind'] != 'create_state']
    with pytest.raises(SemanticActionError, match='requirement_plan.behavior_conflict'):
        check_source_behavior(broken, parsed)


def test_acceptance_continuation_needs_an_actual_source_session_carrying_path():
    from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
    requirement = mac_requirements()
    requirement['states'].append(dict(state_id='BobContinuation', owner='Bob', access_roles=['Bob'],
        lifecycle='linear', initial=False, fields=['challenge', 'auth_transcript', 'alice_signature']))
    env = elaborate_requirement_semantic_plan(requirement, source_text='Explicit session continuation.')['requirement_environment']
    actions = mac_actions(requirement)
    bob = actions['steps'].pop()
    actions['steps'].extend([
        dict(step_id='BobPrepare', role='Bob', operations=bob['operations'][:3] + [dict(kind='create_state', state_id='BobContinuation')]),
        dict(step_id='BobFinish', role='Bob', operations=[dict(kind='consume_state', state_id='BobContinuation')] + bob['operations'][3:]),
    ])
    from current_requirements import source_atomic_groups
    env['source_semantics']['atomic_groups'] = source_atomic_groups(actions)
    valid = elaborate_semantic_action_plan(actions, env)
    assert 'BobAcceptance' in valid['source_behavior']['checked']
    # Keeping the very same candidate order while losing the carried source
    # challenge is not a causal implementation of the acceptance condition.
    next(s for s in env['states'] if s['id'] == 'BobContinuation')['fields'].remove('challenge')
    with pytest.raises(SemanticActionError, match='requirement_plan.behavior_conflict'):
        check_source_behavior(valid['transitions'], validate_requirement_environment(env))


@pytest.mark.parametrize('kind', ['reject_on_failure', 'accept_before_verify', 'derived_key'])
def test_unrepresentable_existing_behavior_is_retained_and_blocked(kind):
    plan = mac_requirements()
    if kind == 'reject_on_failure':
        plan['behavior_constraints'].append(dict(constraint_id='Reject', kind=kind, role='Bob', authentication_id='AliceAuthentication'))
    elif kind == 'accept_before_verify':
        plan['behavior_constraints'].append(dict(constraint_id='EarlyAccept', kind='local_order', role='Bob',
            first_kind='accept', first_ref='InjectiveAgreement', then_kind='verify_authentication', then_ref='verified_auth'))
    else:
        plan['shared_keys'][0].update(kind='derived', derivation_ref='session_key')
        plan['shared_keys'][0].pop('initialization'); plan['shared_keys'][0].pop('instance_scope')
    original = deepcopy(plan)
    with pytest.raises(SemanticActionError, match='requirement_plan.semantics_unsupported'):
        elaborate_requirement_semantic_plan(plan, source_text='Existing behavior must be preserved.')
    assert plan == original


def test_old_structural_environment_does_not_acquire_current_admission():
    plan = signed_challenge_requirement_plan()
    plan['schema_version'] = 'sylph-tr.requirement-semantic-plan/1.0'
    plan.pop('shared_keys'); plan.pop('behavior_constraints'); plan.pop('atomic_groups')
    for field in ('claimant_role', 'verifier_role', 'session_ref', 'acceptance_id'):
        plan['security_intents'][0].pop(field)
    env = elaborate_requirement_semantic_plan(plan, source_text='Historical source.')['requirement_environment']
    assert 'source_semantics' not in env
    with pytest.raises(SemanticActionError, match='source_semantics'):
        validate_canonical_requirement_environment(env, source_text='Historical source.')


def test_equivalent_source_wording_keeps_executable_semantics_and_source_binding_distinct():
    plan = signed_challenge_requirement_plan()
    one = elaborate_requirement_semantic_plan(plan, source_text='Alice authenticates to Bob.')['requirement_environment']
    two = elaborate_requirement_semantic_plan(plan, source_text='Bob authenticates Alice.')['requirement_environment']
    assert one['provenance']['natural_language_sha256'] != two['provenance']['natural_language_sha256']
    one.pop('provenance'); two.pop('provenance')
    assert one == two  # Host semantics are determined by the same explicit plan.
