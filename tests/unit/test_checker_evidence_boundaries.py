"""Public adversarial fixtures: local comparisons and authenticated subjects."""
from copy import deepcopy

import pytest

from unit.test_semantic_action_plan import base_environment, base_plan, dh_secret_fixture
from unit.test_structured_requirement_review import semantic_proposal, review_request, confirm, SOURCE
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, elaborate_semantic_action_plan, SemanticActionError
from sylph_tr.requirements.structured_requirement_review import build_review
from sylph_tr.hashing import canonical_sha256


def alias_fixture(*, receiver_compare=False, carry=False):
    env, plan = base_environment(), base_plan()
    env['values'].append({'id': 'alias', 'type': {'kind': 'Transcript'}, 'creator': None, 'public': False})
    env['messages'][1]['fields'] = ['auth_transcript', 'alias', 'alice_signature']
    env['semantic_relations'] = {
        'transcripts': {ref: ['alice_id', 'bob_id', 'challenge'] for ref in ('auth_transcript', 'alias')},
        'hash_bindings': {}, 'dh_exchanges': {},
        'authentications': {'verified_auth': {'kind': 'signature', 'producer_role': 'Alice',
            'verifier_role': 'Bob', 'message_ref': 'auth_transcript', 'evidence_ref': 'alice_signature'}}}
    a = plan['steps'][1]['operations']
    a.insert(2, {'kind': 'build_transcript', 'output_ref': 'alias', 'components': ['alice_id', 'bob_id', 'challenge']})
    a.insert(3, {'kind': 'compare_bound_field', 'left_ref': 'alias', 'right_ref': 'auth_transcript'})
    b = plan['steps'][2]['operations']
    del b[2]
    b[2]['message_ref'] = 'alias'
    if receiver_compare:
        b.insert(2, {'kind': 'compare_bound_field', 'left_ref': 'alias', 'right_ref': 'auth_transcript'})
    if carry:
        cut = 3 if receiver_compare else 2
        env['states'].append({'id': 'Compared', 'owner': 'Bob', 'access_roles': ['Bob'],
            'initial': False, 'persistent': False,
            'fields': ['challenge', 'auth_transcript', 'alias', 'alice_signature']})
        rest = b[cut:]
        plan['steps'][2]['operations'] = b[:cut] + [{'kind': 'create_state', 'state_id': 'Compared'}]
        plan['steps'].append({'step_id': 'BobFinish', 'role': 'Bob',
            'operations': [{'kind': 'consume_state', 'state_id': 'Compared'}] + rest})
    return env, plan


@pytest.mark.parametrize('carry', [False, True])
def test_sender_comparison_cannot_authorize_receiver_values(carry):
    env, plan = alias_fixture(carry=carry)
    with pytest.raises(SemanticActionError) as error:
        compile_semantic_action_plan(plan, env)
    assert error.value.code == 'requirement.authentication_relation_mismatch'


@pytest.mark.parametrize('carry', [False, True])
def test_receiver_local_comparison_and_complete_frame_remain_legal(carry):
    env, plan = alias_fixture(receiver_compare=True, carry=carry)
    result = compile_semantic_action_plan(plan, env)
    assert result['compiled_protocol']['local_derivability']['passed']


def wrong_peer_fixture(signer='Alice'):
    env, plan = dh_secret_fixture(authenticate_peer_share=False)
    env['messages'][0]['fields'] = ['bob_share']
    if signer not in ('Alice', 'Bob'):
        env['roles'].append({'id': signer, 'initial_values': []})
    env['keys'] = [
        {'id': 'other_sk', 'kind': 'signing_private', 'owner': signer, 'owners': [], 'trust_source': 'initial'},
        {'id': 'other_pk', 'kind': 'verification_public', 'owner': signer, 'owners': [], 'trust_source': 'registered'}]
    for value in env['values']:
        if value['id'] == 'bob_share_signature':
            value['type']['signer'] = signer
    plan['steps'][0]['operations'] = [o for o in plan['steps'][0]['operations']
                                    if o['kind'] not in ('build_transcript', 'sign_registered')]
    sign = {'kind': 'sign_registered', 'key_ref': 'other_sk', 'message_ref': 'bob_share_transcript', 'output_ref': 'bob_share_signature'}
    verify = {'kind': 'verify_registered_signature', 'key_ref': 'other_pk', 'message_ref': 'bob_share_transcript',
              'signature_ref': 'bob_share_signature', 'output_ref': 'verified_bob_share'}
    if signer == 'Alice':
        plan['steps'][1]['operations'][2:2] = [sign, verify]
    else:
        env['messages'].append({'id': 'Endorsement', 'sender': signer, 'receiver': 'Alice', 'fields': ['bob_share_signature']})
        env['messages'].append({'id': 'Relay', 'sender': 'Bob', 'receiver': signer, 'fields': ['bob_share']})
        plan['steps'][0]['operations'].append({'kind': 'send_message', 'message_id': 'Relay'})
        plan['steps'].insert(1, {'step_id': 'ThirdParty', 'role': signer, 'operations': [
            {'kind': 'receive_message', 'message_id': 'Relay'},
            {'kind': 'build_transcript', 'output_ref': 'bob_share_transcript', 'components': ['alice_id', 'bob_id', 'bob_share']},
            sign, {'kind': 'send_message', 'message_id': 'Endorsement'}]})
        plan['steps'][2]['operations'][2:2] = [{'kind': 'receive_message', 'message_id': 'Endorsement'}, verify]
    return env, plan


@pytest.mark.parametrize('signer', ['Alice', 'Carol'])
def test_signature_from_wrong_subject_cannot_authenticate_bob_share(signer):
    env, plan = wrong_peer_fixture(signer)
    with pytest.raises(SemanticActionError) as error:
        elaborate_semantic_action_plan(plan, env)
    assert error.value.code == 'event.secret_without_authenticated_peer_share'


def test_bob_signature_on_current_share_remains_legal():
    env, plan = dh_secret_fixture(authenticate_peer_share=True)
    assert compile_semantic_action_plan(plan, env)['compiled_protocol']['local_derivability']['passed']


@pytest.mark.parametrize('compare', [False, True])
def test_received_signed_transcript_needs_local_binding_to_current_share(compare):
    env, plan = dh_secret_fixture(authenticate_peer_share=True)
    env['values'].append({'id': 'expected', 'type': {'kind': 'Transcript'}, 'creator': None, 'public': False})
    env['messages'][0]['fields'].append('bob_share_transcript')
    ops = plan['steps'][1]['operations']
    ops[1]['output_ref'] = 'expected'
    if compare:
        ops.insert(2, {'kind': 'compare_bound_field', 'left_ref': 'expected', 'right_ref': 'bob_share_transcript'})
        assert compile_semantic_action_plan(plan, env)['compiled_protocol']['local_derivability']['passed']
    else:
        with pytest.raises(SemanticActionError) as error:
            elaborate_semantic_action_plan(plan, env)
        assert error.value.code == 'event.secret_without_authenticated_peer_share'


def test_same_role_new_receive_does_not_reuse_prior_comparison():
    env, plan = alias_fixture(receiver_compare=True)
    reply = deepcopy(env['messages'][1]); reply['id'] = 'SecondReply'
    env['messages'].append(reply)
    plan['steps'][1]['operations'].insert(-1, {'kind': 'send_message', 'message_id': 'SecondReply'})
    env['states'].append({'id': 'OnlyChallenge', 'owner': 'Bob', 'access_roles': ['Bob'],
        'initial': False, 'persistent': False, 'fields': ['challenge']})
    bob = plan['steps'][2]['operations']
    rest = bob[3:]
    plan['steps'][2]['operations'] = bob[:3] + [{'kind': 'create_state', 'state_id': 'OnlyChallenge'}]
    plan['steps'].append({'step_id': 'BobNewReceive', 'role': 'Bob', 'operations': [
        {'kind': 'consume_state', 'state_id': 'OnlyChallenge'},
        {'kind': 'receive_message', 'message_id': 'SecondReply'}] + rest})
    with pytest.raises(SemanticActionError) as error:
        elaborate_semantic_action_plan(plan, env)
    assert error.value.code == 'requirement.authentication_relation_mismatch'


@pytest.mark.parametrize('include_share', [False, True])
def test_dh_evidence_transfer_requires_co_carried_peer_share(include_share):
    env, plan = dh_secret_fixture(authenticate_peer_share=True)
    fields = ['session_key', 'bob_share_transcript', 'verified_bob_share']
    if include_share: fields.append('bob_share')
    env['states'].append({'id':'DhPending','owner':'Alice','access_roles':['Alice'],
        'initial':False,'persistent':False,'fields':fields})
    ops = plan['steps'][1]['operations']
    cut = next(i for i,o in enumerate(ops) if o['kind']=='confirm_session_key')
    plan['steps'][1]['operations'] = ops[:cut] + [{'kind':'create_state','state_id':'DhPending'}]
    plan['steps'].append({'step_id':'AliceFinish','role':'Alice', 'operations':[
        {'kind':'consume_state','state_id':'DhPending'}] + ops[cut:]})
    if include_share:
        assert compile_semantic_action_plan(plan,env)['compiled_protocol']['local_derivability']['passed']
    else:
        with pytest.raises(SemanticActionError) as error:
            elaborate_semantic_action_plan(plan,env)
        assert error.value.code == 'event.secret_without_authenticated_peer_share'


def test_model_unsupported_claim_is_not_a_host_verdict():
    proposal = semantic_proposal()
    proposal['issues'] = [{'target': 'authentications/AliceAuthentication', 'kind': 'unsupported_semantics',
        'question': 'This schema cannot support symbolic signatures.', 'quotes': [SOURCE]}]
    result = confirm(build_review(review_request(), proposal))
    assert result['status'] == 'needs_clarification'
    issue = result['issues'][0]
    assert issue['authority'] == 'model_proposal'
    assert issue['reported_kind'] == 'unsupported_semantics'
    assert result['generation_input'] is None
    assert not result['accepted'] and not result['semantic_fidelity_passed']


def test_real_host_unsupported_mac_remains_blocking_without_model_issue():
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0].update(kind='mac', verification_trust_source='certificate')
    for field in ('key_pair_id', 'key_initialization'):
        proposal['semantic_plan']['authentications'][0].pop(field, None)
    draft = build_review(review_request(), proposal)
    assert draft['status'] == 'unsupported_semantics' and draft['ready_to_resolve'] is False
    assert any(i['authority'] == 'host_diagnostic' for i in draft['issues'])
    with pytest.raises(ValueError, match='unsupported_semantics'):
        confirm(draft)


def test_model_question_does_not_suppress_independent_host_type_check():
    proposal = semantic_proposal()
    proposal['semantic_plan']['base_values'][2]['kind'] = 'payload'
    proposal['issues'] = [{'target': 'base_values/challenge', 'kind': 'needs_clarification',
        'question': 'Please review.', 'quotes': [SOURCE]}]
    draft = build_review(review_request(), proposal)
    assert draft['status'] == 'extraction_invalid'
    assert any(i['authority'] == 'host_diagnostic' and 'invalid_fresh_kind' in i['question'] for i in draft['issues'])


def test_explicit_dismissal_never_overrides_host_unsupported_rule():
    from sylph_tr.requirements.structured_requirement_review import resolve_review
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0].update(kind='mac', verification_trust_source='certificate')
    for field in ('key_pair_id', 'key_initialization'):
        proposal['semantic_plan']['authentications'][0].pop(field, None)
    proposal['issues']=[{'target':'authentications/AliceAuthentication','kind':'unsupported_semantics',
        'question':'MAC certificate trust unsupported?', 'quotes':[SOURCE]}]
    draft=build_review(review_request(),proposal)
    assert draft['status']=='unsupported_semantics' and draft['ready_to_resolve'] is False
    with pytest.raises(ValueError, match='unsupported_semantics'):
        resolve_review(draft,{'draft_sha256':draft['draft_sha256'],'confirmed':True,'patches':[],
            'issue_decisions':[{'issue_id':canonical_sha256(proposal['issues'][0]),
                'decision':'dismiss_as_model_error','reason':'A human opinion is not authority to bypass the compiler.'}]})
    assert any(i['authority'] == 'host_diagnostic' and i['kind'] == 'unsupported_semantics' for i in draft['issues'])


def issue_draft():
    proposal = semantic_proposal()
    proposal['issues'] = [{'target': 'authentications/AliceAuthentication', 'kind': 'unsupported_semantics',
        'question': 'Unsupported?', 'quotes': [SOURCE]}]
    return build_review(review_request(), proposal)


def test_explicit_human_dismissal_is_audited_not_a_fidelity_certificate():
    from sylph_tr.requirements.structured_requirement_review import resolve_review
    draft = issue_draft()
    issue_id = canonical_sha256(draft['proposal']['issues'][0])
    response = {'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': [],
        'issue_decisions': [{'issue_id': issue_id, 'decision': 'dismiss_as_model_error',
            'reason': 'The source explicitly specifies a supported signature operation.'}]}
    resolved = resolve_review(draft, response)
    assert resolved['status'] == 'resolved_requires_fidelity_review'
    assert resolved['issue_decisions'][0]['issue_id'] == issue_id
    assert resolved['proposal']['issues'] == draft['proposal']['issues']
    assert not resolved['accepted'] and not resolved['semantic_fidelity_passed']


@pytest.mark.parametrize('change', ['unknown_issue', 'blank_reason', 'extra_authority'])
def test_issue_dismissal_cannot_guess_identity_or_forge_authority(change):
    from sylph_tr.requirements.structured_requirement_review import resolve_review
    draft = issue_draft()
    decision = {'issue_id': canonical_sha256(draft['proposal']['issues'][0]),
                'decision': 'dismiss_as_model_error', 'reason': 'Explicit supported operation.'}
    if change == 'unknown_issue': decision['issue_id'] = '0' * 64
    if change == 'blank_reason': decision['reason'] = ' '
    if change == 'extra_authority': decision['authority'] = 'trusted_reviewer'
    with pytest.raises(ValueError):
        resolve_review(draft, {'draft_sha256': draft['draft_sha256'], 'confirmed': True,
            'patches': [], 'issue_decisions': [decision]})


def test_legacy_diagnostic_policy_cannot_confirm_with_new_authority():
    from sylph_tr.requirements.structured_requirement_review import resolve_review
    draft = build_review(review_request(), semantic_proposal())
    draft.pop('diagnostic_policy_version', None)
    draft['draft_sha256'] = canonical_sha256({k: v for k, v in draft.items() if k != 'draft_sha256'})
    with pytest.raises(ValueError, match='needs_revalidation'):
        resolve_review(draft, {'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})


def test_transferred_equality_does_not_implicitly_gain_refinement_certification(tmp_path):
    from sylph_tr.benchmark.semantic_action_pipeline import run_semantic_action_pipeline, SemanticActionPipelineConfig
    env, plan = alias_fixture(receiver_compare=True, carry=True)
    result = run_semantic_action_pipeline(run_id='state-equality', requirement_environment=env,
        semantic_action_plan=plan, config=SemanticActionPipelineConfig(tamarin='nonexistent-test-verifier', artifact_dir=tmp_path))
    assert 'state_equality_transfer.concrete_refinement_unproved' in result['certification_blockers']
    assert not result['accepted']


@pytest.mark.parametrize('receiver_compare', [False, True])
def test_scheduling_does_not_import_sender_equality(receiver_compare):
    env, plan = alias_fixture(receiver_compare=receiver_compare, carry=True)
    # Move Alice before her producer while preserving Bob's protocol order.
    plan['steps'] = [plan['steps'][1], plan['steps'][0], *plan['steps'][2:]]
    if receiver_compare:
        assert compile_semantic_action_plan(plan, env)['compiled_protocol']['local_derivability']['passed']
    else:
        with pytest.raises(SemanticActionError, match='authentication_relation_mismatch'):
            elaborate_semantic_action_plan(plan, env)


@pytest.mark.parametrize('forged', ['authority', 'passed', 'reviewer'])
def test_model_issue_cannot_supply_verdict_authority(forged):
    proposal = semantic_proposal()
    proposal['issues'] = [{'target': 'authentications/AliceAuthentication', 'kind': 'unsupported_semantics',
        'question': 'Unsupported?', 'quotes': [SOURCE], forged: True}]
    result = build_review(review_request(), proposal)
    assert result['status'] == 'extraction_invalid'
    assert not result.get('ready_for_generation') and not result.get('accepted')
    assert all(i['authority'] == 'host_diagnostic' for i in result['issues'])


@pytest.mark.parametrize('fault', ['network_key', 'wrong_key_identity', 'signed_other_message'])
def test_dh_signature_requires_trusted_identity_and_current_message(fault):
    env, plan = dh_secret_fixture(authenticate_peer_share=True)
    if fault == 'network_key':
        env['keys'][1]['trust_source'] = 'network'
        expected = 'trust.network_key'
    elif fault == 'wrong_key_identity':
        env['keys'][1]['owner'] = 'Alice'
        expected = None  # Requirement key-pair validation can reject before elaboration.
    else:
        for step in plan['steps']:
            for op in step['operations']:
                if op['kind'] == 'build_transcript':
                    op['components'] = ['alice_id', 'bob_id']
        expected = 'event.secret_without_authenticated_peer_share'
    with pytest.raises(SemanticActionError) as error:
        elaborate_semantic_action_plan(plan, env)
    if expected is not None:
        assert error.value.code == expected


def test_evidence_metadata_cannot_mix_subject_from_one_proof_and_share_from_another():
    from sylph_tr.compiler.semantic_evidence import EvidenceScope
    scope = EvidenceScope('AliceAccept', 'Alice', (), ('share', 'other', 'good_message', 'bad_message', 'p1', 'p2'))
    scope.construct('good_message', ['other'])
    scope.construct('bad_message', ['share'])
    scope.verify('p1', 'good_message', 'bob_pk', {'owner': 'Bob', 'trust_source': 'registered'}, 'verify_registered_signature', 1)
    scope.verify('p2', 'bad_message', 'alice_pk', {'owner': 'Alice', 'trust_source': 'registered'}, 'verify_registered_signature', 2)
    assert not any(scope.authenticates(ref, scope.token('share'), 'Bob') for ref in ('p1', 'p2'))


@pytest.mark.parametrize('kind,trust', [('verify_mac', 'initial'), ('verify_registered_signature', 'unvalidated_delegation')])
def test_unsupported_authentication_semantics_cannot_discharge_dh_obligation(kind, trust):
    from sylph_tr.compiler.semantic_evidence import EvidenceScope
    scope = EvidenceScope('AliceAccept', 'Alice', (), ('share', 'message', 'proof'))
    scope.construct('message', ['share'])
    scope.verify('proof', 'message', 'key', {'owner': 'Bob', 'trust_source': trust}, kind, 0)
    assert not scope.authenticates('proof', scope.token('share'), 'Bob')


def test_transferred_comparison_to_public_constant_is_audited():
    from sylph_tr.compiler.semantic_evidence import EvidenceScope
    source = EvidenceScope('Source', 'Bob', ('public_context',), ('received_context',))
    source.equal('received_context', 'public_context')
    destination = EvidenceScope('Destination', 'Bob', ('public_context',), ())
    destination.restore(source.save(['received_context']))
    assert destination.representative('received_context') == destination.representative('public_context')
    assert destination.audit()['transferred_equalities'] == [('public_context', 'received_context')]


def test_network_rebinding_cannot_erase_previously_derived_dh_key_obligation():
    env, plan = dh_secret_fixture(authenticate_peer_share=True)
    env['messages'].extend([
        {'id': 'KeyExport', 'sender': 'Alice', 'receiver': 'Bob', 'fields': ['session_key']},
        {'id': 'KeyReturn', 'sender': 'Bob', 'receiver': 'Alice', 'fields': ['session_key']}])
    alice = plan['steps'][1]['operations']
    cut = next(i for i, op in enumerate(alice) if op['kind'] == 'confirm_session_key')
    plan['steps'][1]['operations'] = alice[:cut] + [{'kind': 'send_message', 'message_id': 'KeyExport'}]
    plan['steps'].extend([
        {'step_id': 'BobRelay', 'role': 'Bob', 'operations': [
            {'kind': 'receive_message', 'message_id': 'KeyExport'},
            {'kind': 'send_message', 'message_id': 'KeyReturn'}]},
        {'step_id': 'AliceRebind', 'role': 'Alice', 'operations': [
            {'kind': 'receive_message', 'message_id': 'KeyReturn'}] + alice[cut:]}])
    with pytest.raises(SemanticActionError) as error:
        elaborate_semantic_action_plan(plan, env)
    assert error.value.code == 'event.secret_without_authenticated_peer_share'
