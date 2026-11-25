"""Content counterexamples through real review/controller, scripted provider only."""
from copy import deepcopy

import pytest

from sylph_tr.requirements.requirement_review_correction import correction_fields
from sylph_tr.requirements.repair_cases import feedback_context, retrieve_case
from sylph_tr.runtime.api.runtime_clarification import get_requirement_clarification
from unit.test_requirement_case_repair import scripted, start
from unit.test_review_correction_flow import runtime_with_parent, patch_row
from unit.test_structured_requirement_review import semantic_proposal


@pytest.mark.parametrize('old_value', ['alice_id', 'bob_id'])
def test_source_notation_allows_replacing_an_incorrect_declared_payload(old_value):
    from sylph_tr.requirements.structured_requirement_review import build_review
    from unit.test_structured_requirement_review import SOURCE, review_request
    p = semantic_proposal()
    p['semantic_plan']['messages'][0]['fields'] = [old_value]
    source = SOURCE + '\nBob -> Alice: challenge'
    runtime, _ = runtime_with_parent()
    payload = {**review_request(), 'natural_language': source}
    parent = build_review(payload, p); parent['clarification_id'] = 'ce' * 12
    runtime._contract_store.save_clarification(parent['clarification_id'], 'draft', parent)
    target = 'messages/ChallengeMessage/fields'
    scripted(runtime, [{'patches': [patch_row(target, ['challenge'], quotes=['Bob -> Alice: challenge'])]}], [])
    try:
        job = start(runtime, parent, allowed_targets=[target], max_rounds=1)
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert child['semantic_plan']['messages'][0]['fields'] == ['challenge'], job
        assert job['rounds'][0]['checks']['content_checks']['transformation_witnesses']
    finally:
        runtime._task_executor.close()


@pytest.mark.parametrize('field', ['message_ref', 'evidence_ref'])
def test_known_crypto_fact_cannot_be_demoted_to_unknown(field):
    runtime, parent = runtime_with_parent()
    seen = []
    target = 'authentications/AliceAuthentication/' + field
    scripted(runtime, [{'patches': [patch_row(target, None)]}], seen)
    try:
        job = start(runtime, parent, allowed_targets=[target], max_rounds=1)
        assert job['current_clarification_id'] == parent['clarification_id']
        assert job['rounds'][0]['outcome'] == 'preservation_or_progress_rejected'
    finally:
        runtime._task_executor.close()


@pytest.mark.parametrize('identity', ['alice_id', 'bob_id', 'challenge'])
def test_missing_declaration_is_not_permission_to_delete_sent_content(identity):
    p = semantic_proposal()
    target = 'messages/AuthenticationMessage/fields'
    message = p['semantic_plan']['messages'][1]
    message['fields'] = [identity, 'alice_signature']
    p['semantic_plan']['base_values'] = [r for r in p['semantic_plan']['base_values'] if r['value_id'] != identity]
    runtime, parent = runtime_with_parent(p)
    seen = []
    scripted(runtime, [{'patches': [patch_row(target, ['alice_signature'])]}], seen)
    try:
        job = start(runtime, parent, allowed_targets=[target], max_rounds=1)
        assert job['current_clarification_id'] == parent['clarification_id'], job
    finally:
        runtime._task_executor.close()


def test_absent_optional_collection_has_the_same_append_capability_as_empty():
    p = semantic_proposal()
    p['semantic_plan'].pop('encryptions', None)
    runtime, parent = runtime_with_parent(p)
    try:
        assert 'encryptions' in {r['target'] for r in correction_fields(parent)}
        assert 'encryptions' not in parent['semantic_plan']  # read does not mutate history
    finally:
        runtime._task_executor.close()


def test_zero_similarity_or_wrong_schema_case_can_be_declined():
    runtime, parent = runtime_with_parent()
    try:
        for extra in [{}, {'format': 'not_this_ir'}]:
            case = dict(case_id='irrelevant', protocol_family='other', format='requirement_semantic_plan',
                        errors=[], groups=[], primitives=[], roles=0, example={}, **{'quality': 'authored_advisory_example'})
            case.update(extra)
            assert retrieve_case(parent, ['messages/ChallengeMessage/fields'], [case])['selected'] is None
    finally:
        runtime._task_executor.close()


def test_typed_rejection_feedback_contains_current_patch_and_new_error_first():
    attempt = dict(round_index=2, outcome='preservation_or_progress_rejected',
        parent_draft_sha256='a' * 64, audit_offset=1, parent_issue_keys=[],
        reason_code='repair.new_conflict', attempted_candidate={
            'correction_audit': [{'target': 'old'}, {'target': 'encryptions/E/decrypted_ref', 'before_value': None, 'value': 'k'}],
            'issues': [*({'code': 'review.source_evidence_insufficient', 'blocking': False} for _ in range(12)),
                       {'code': 'requirement_plan.duplicate_value', 'target': 'encryptions/E/decrypted_ref', 'blocking': True}]})
    feedback = feedback_context([attempt])
    assert feedback['rejected_patch']['patches'][0]['target'] == 'encryptions/E/decrypted_ref'
    assert feedback['diagnostics'][0]['code'] == 'requirement_plan.duplicate_value'
    assert feedback['parent_draft_sha256'] == 'a' * 64


def test_partial_new_crypto_relation_is_not_a_completed_target():
    p = semantic_proposal()
    runtime, parent = runtime_with_parent(p)
    seen = []
    row = dict(encryption_id='Partial', producer_role='Alice', recipient_role='Bob',
        key_pair_id=None, message_ref='auth_transcript', ciphertext_ref=None, decrypted_ref=None,
        encryption_trust_source=None, key_initialization=None)
    scripted(runtime, [{'patches': [patch_row('encryptions', [row])]}], seen)
    try:
        job = start(runtime, parent, allowed_targets=['encryptions'], max_rounds=1)
        assert 'encryptions' not in job['completed_proposal_targets']
        if job['rounds'][0]['outcome'] == 'proposed':
            assert job['rounds'][0]['checks']['quality'] == 'incomplete_proposal'
            assert not job['rounds'][0]['retention'].get('eligible_for_retrieval', False)
    finally:
        runtime._task_executor.close()


def test_bad_independent_metadata_does_not_rollback_valid_content_transaction():
    from unit.test_requirement_auto_repair import broken, TARGET
    runtime, parent = broken()
    metadata = 'provenance/0/target'
    scripted(runtime, [{'patches': [patch_row(TARGET, ['challenge']), patch_row(metadata, 'not_a_current_address', quotes=[])]}], [])
    try:
        job = start(runtime, parent, allowed_targets=[TARGET, metadata], max_rounds=1)
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert child['semantic_plan']['messages'][0]['fields'] == ['challenge'], job
        assert child['rejected_metadata_transactions'][0]['target'] == metadata
        assert child['proposal']['provenance'][0]['target'] == parent['proposal']['provenance'][0]['target']
    finally:
        runtime._task_executor.close()


def test_mixed_noop_and_quote_repair_keeps_content_target_for_next_round():
    from unit.test_requirement_auto_repair import broken, TARGET
    from unit.test_structured_requirement_review import SOURCE
    from sylph_tr.requirements.structured_requirement_review import build_review
    runtime, old = broken()
    p = deepcopy(old['proposal']); p['provenance'][0]['quotes'] = ['invalid old quotation']
    parent = build_review(old['input'], p); parent['clarification_id'] = 'dc' * 12
    runtime._contract_store.save_clarification(parent['clarification_id'], 'draft', parent)
    metadata = 'provenance/0/quotes'
    scripted(runtime, [{'patches': [patch_row(TARGET, ['not_declared']), patch_row(metadata, [SOURCE], quotes=[])]},
                       {'patches': [patch_row(TARGET, ['challenge'])]}], [])
    try:
        job = start(runtime, parent, allowed_targets=[TARGET, metadata], max_rounds=2)
        assert [r['outcome'] for r in job['rounds']] == ['proposed', 'proposed'], job
        assert job['rounds'][0]['checks']['progress_kind'] == 'metadata_progress'
        assert TARGET not in job['rounds'][0]['checks']['completed_targets']
        assert TARGET in job['rounds'][1]['targets']
    finally:
        runtime._task_executor.close()


def test_incomplete_append_cannot_become_current_or_grant_child_field_authority():
    runtime, parent = runtime_with_parent()
    row = dict(binding_id='NewHash', input_ref=None, output_ref='NewHashOutput')
    target = 'hash_bindings/NewHashOutput/input_ref'
    scripted(runtime, [{'patches': [patch_row('hash_bindings', [row])]},
                       {'patches': [patch_row(target, 'challenge')]}], [])
    try:
        job = start(runtime, parent, allowed_targets=['hash_bindings'], max_rounds=2)
        assert target not in job['rounds'][1]['targets'], job
        assert job['rounds'][0]['outcome'] == 'incomplete_transaction'
        assert job['rounds'][1]['parent_clarification_id'] == parent['clarification_id']
        assert job['rounds'][1]['outcome'] == 'patch_rejected'
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert child['semantic_plan']['hash_bindings'] == []
        assert child['clarification_id'] == parent['clarification_id']
        attempted = job['rounds'][0]['attempted_candidate']
        assert attempted['semantic_plan']['hash_bindings'][0]['input_ref'] is None
        assert runtime._contract_store.load_clarification(attempted['clarification_id'], 'draft') is None
        assert 'hash_bindings' not in job['completed_proposal_targets']
    finally:
        runtime._task_executor.close()


@pytest.mark.parametrize('variant', ['tuple', 'nested', 'single'])
def test_finite_notation_reader_keeps_nested_protection_and_all_hash_inputs(variant):
    from sylph_tr.requirements.repair_obligations import source_commitments, transition_content
    source = {'tuple': 'A -> B: {identity, nonce}pub(B)',
              'nested': 'A -> B: {identity, {nonce}K1}K2', 'single': 'A -> B: {nonce}K2'}[variant]
    assert source_commitments(source)[0]['expression'][0] == 'enc'
    p = {'input': {'natural_language': 'Digest = H(first, second, third)'}, 'semantic_plan': {
        'base_values': [{'value_id': 'first'}, {'value_id': 'second'}, {'value_id': 'third'}]}}
    c = deepcopy(p); c['semantic_plan']['hash_bindings'] = [dict(binding_id='Digest', output_ref='Result', input_ref='first')]
    c['proposal'] = dict(provenance=[dict(target='hash_bindings/Result', quotes=[p['input']['natural_language']])])
    checks = transition_content(p, c, [dict(target='hash_bindings', before_value=[], value=c['semantic_plan']['hash_bindings'])])
    assert checks['violations'][0]['code'] == 'repair.hash_inputs_mismatch'


def test_full_request_budget_never_truncates_source_or_quotes():
    import json
    from sylph_tr.requirements.repair_prompt import budget_repair_messages
    from sylph_tr.verification.model_call_evidence import derive_prompt_context, derive_source_text
    payload = dict(natural_language_requirement='A -> B: n', allowed_targets=['messages/M/fields'],
        editable_fields=[], dependency_context={}, diagnostics=[{'target': 'other', 'question': 'x' * 2000} for _ in range(30)],
        provenance=[], case_guidance={'retrieval': {'selected': None}, 'previous_failure': None})
    messages, delivery = budget_repair_messages([{'role': 'system', 'content': 'typed repair'},
        {'role': 'user', 'content': json.dumps(payload)}], {}, max_bytes=5000)
    assert derive_source_text(messages) == payload['natural_language_requirement']
    assert len(json.dumps(dict(messages=messages, response_schema={})).encode()) <= 5000
    assert delivery['omissions'] or delivery.get('omitted_record_count')
    assert derive_prompt_context(messages)['adapter_version']
    payload['natural_language_requirement'] = 'x' * 10000
    with pytest.raises(ValueError, match='context_budget_exceeded'):
        budget_repair_messages([{'role': 'system', 'content': 'typed repair'}, {'role': 'user', 'content': json.dumps(payload)}], {}, max_bytes=5000)


@pytest.mark.parametrize('rename', [False, True])
def test_internal_renaming_does_not_change_reference_repair_outcome(rename):
    from unit.test_requirement_auto_repair import TARGET
    p = semantic_proposal()
    def replace(value):
        if isinstance(value, dict): return {k:deepcopy(v) if k in ('kind', 'quotes', 'source_quotes') else replace(v) for k,v in value.items()}
        if isinstance(value, list): return [replace(v) for v in value]
        if isinstance(value, str):
            if not rename: return value
            if value == 'challenge': return 'InternalFresh'
            if value == 'auth_transcript': return 'InternalBody'
            if '/' in value and ' ' not in value:
                return value.replace('/auth_transcript', '/InternalBody').replace('/challenge', '/InternalFresh')
            return value
        return value
    p = replace(p)
    # The original text is unchanged. Only internal value/output references and
    # metadata addresses are renamed; semantic kinds remain their original enums.
    for row in p['semantic_plan']['base_values']:
        if row.get('kind') == 'InternalFresh': row['kind'] = 'challenge'
    p['semantic_plan']['messages'][0]['fields'] = ['not_declared']
    runtime, parent = runtime_with_parent(p)
    scripted(runtime, [{'patches': [patch_row(TARGET, ['InternalFresh' if rename else 'challenge'])]}], [])
    try:
        job = start(runtime, parent, allowed_targets=[TARGET], max_rounds=1)
        assert job['rounds'][0]['outcome'] == 'proposed', job
        assert job['rounds'][0]['checks']['progress_kind'] == 'diagnostic_progress'
        assert not job['accepted'] and not job['semantic_fidelity_passed']
    finally:
        runtime._task_executor.close()


def test_provider_json_format_failure_can_use_original_remaining_budget():
    import json
    from sylph_tr.execution.budget import reserve_execution_call
    from unit.test_requirement_auto_repair import broken, TARGET
    runtime, parent = broken(); seen = []
    def call(**kwargs):
        reserve_execution_call('model', kwargs['timeout_seconds']); seen.append(kwargs)
        content = 'not JSON' if len(seen) == 1 else json.dumps({'patches': [patch_row(TARGET, ['challenge'])]})
        return dict(choices=[dict(finish_reason='stop', message=dict(content=content))])
    runtime._call_generation_chat = call
    try:
        job = start(runtime, parent, max_rounds=2, max_model_calls=2)
        assert len(seen) == job['budget']['host_model_calls'] == 2
        assert job['rounds'][0]['reason_code'] == 'provider.output_format_error'
        assert job['rounds'][1]['outcome'] == 'proposed'
    finally:
        runtime._task_executor.close()


def test_verification_alias_correction_includes_acceptance_and_goal_consumers():
    p = semantic_proposal(); plan = p['semantic_plan']
    actual = plan['authentications'][0]['verified_ref']
    expected_targets = []
    for row in plan['security_intents']:
        if row.get('verified_ref') == actual:
            row['verified_ref'] = 'MisspelledVerification'
            expected_targets.append('security_intents/' + row['goal_id'] + '/verified_ref')
    for row in plan['behavior_constraints']:
        if actual in row.get('verified_refs', []):
            row['verified_refs'] = ['MisspelledVerification']
            expected_targets.append('behavior_constraints/' + row['constraint_id'] + '/verified_refs')
    assert len(expected_targets) >= 2
    runtime, parent = runtime_with_parent(p); seen = []
    patches = [patch_row(t, [actual] if t.endswith('/verified_refs') else actual) for t in expected_targets]
    scripted(runtime, [{'patches': patches}], seen)
    try:
        job = start(runtime, parent, allowed_targets=expected_targets, max_rounds=1)
        assert job['rounds'][0]['outcome'] == 'proposed', job
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        for row in child['semantic_plan']['security_intents']:
            if 'verified_ref' in row: assert row['verified_ref'] == actual
        assert not job['work_plan']['required_additional_targets']
        assert any(i['code'] == 'review.relation_confirmation_required' for i in child['issues'])
        assert not child['accepted'] and not child['semantic_fidelity_passed']
    finally:
        runtime._task_executor.close()


def test_missing_consumer_authorization_is_reported_before_dispatch():
    p = semantic_proposal(); plan = p['semantic_plan']
    actual = plan['authentications'][0]['verified_ref']
    targets = []
    for row in plan['security_intents']:
        if row.get('verified_ref') == actual:
            row['verified_ref'] = 'MisspelledVerification'
    for row in plan['behavior_constraints']:
        if actual in row.get('verified_refs', []):
            row['verified_refs'] = ['MisspelledVerification']; targets.append('behavior_constraints/' + row['constraint_id'] + '/verified_refs')
    runtime, parent = runtime_with_parent(p)
    runtime._call_generation_chat = lambda **kw: pytest.fail('scope was silently expanded')
    try:
        job = start(runtime, parent, allowed_targets=targets, max_rounds=1)
        assert job['stop_reason'] == 'scope_incomplete'
        assert any(t.startswith('security_intents/') for t in job['work_plan']['required_additional_targets'])
        assert job['budget']['host_model_calls'] == 0
    finally:
        runtime._task_executor.close()


@pytest.mark.parametrize('correcting', [False, True])
def test_order_changes_follow_source_instead_of_freezing_the_old_order(correcting):
    from unit.test_structured_requirement_review import review_request, SOURCE
    from sylph_tr.requirements.structured_requirement_review import build_review
    source = SOURCE + '\nBob -> Alice: challenge, alice_id'
    p = semantic_proposal()
    right, wrong = ['challenge', 'alice_id'], ['alice_id', 'challenge']
    initial, value = (wrong, right) if correcting else (right, wrong)
    p['semantic_plan']['messages'][0]['fields'] = initial
    next(r for r in p['semantic_plan']['behavior_constraints'] if r.get('message_id') == 'ChallengeMessage'
        and r.get('direction') == 'receive_message')['receive_fields'] = initial
    runtime, _ = runtime_with_parent()
    parent = build_review({**review_request(), 'natural_language': source}, p)
    parent['clarification_id'] = 'c7' * 12
    runtime._contract_store.save_clarification(parent['clarification_id'], 'draft', parent)
    targets = ['messages/ChallengeMessage/fields', 'behavior_constraints/ChallengeMessageReceive/receive_fields']
    scripted(runtime, [{'patches': [patch_row(t, value, quotes=['Bob -> Alice: challenge, alice_id']) for t in targets]}], [])
    try:
        job = start(runtime, parent, allowed_targets=targets, max_rounds=1)
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        if correcting:
            assert child['semantic_plan']['messages'][0]['fields'] == right, job
        else:
            assert child['clarification_id'] == parent['clarification_id'], job
            assert job['rounds'][0]['reason_code'] == 'repair.source_content_regression'
    finally:
        runtime._task_executor.close()


@pytest.mark.parametrize('connected', [False, True])
def test_protection_correction_needs_a_real_source_matching_send_path(connected):
    from sylph_tr.requirements.repair_obligations import transition_content
    plan = dict(base_values=[dict(value_id='n')], hash_bindings=[dict(binding_id='Hn', input_ref='n', output_ref='hn')],
        authentications=[dict(authentication_id='Proof', kind='signature', producer_role='A', verifier_role='B',
                             key_pair_id='K', message_ref='n', evidence_ref='sig', verified_ref='v')],
        messages=[dict(message_id='M', sender='A', receiver='B', fields=['sig'] if connected else ['n'])])
    parent = dict(input=dict(natural_language='A -> B: A{H(n)}'), semantic_plan=plan)
    child = deepcopy(parent); child['semantic_plan']['authentications'][0]['message_ref'] = 'hn'
    checks = transition_content(parent, child, [dict(target='authentications/Proof/message_ref', before_value='n', value='hn')])
    if connected:
        assert not checks['violations'] and checks['transformation_witnesses']
    else:
        assert any(v['code'] == 'repair.content_removed' for v in checks['violations'])


def test_capacity_failure_keeps_questions_and_authentication_without_repeated_graphs(monkeypatch):
    from integration.test_review_provenance_transport import inline_proposal
    from sylph_tr.runtime.api import runtime_review_import
    from sylph_tr.requirements.structured_requirement_review import build_review
    from unit.test_structured_requirement_review import SOURCE, review_request
    p = semantic_proposal(); p['issues'] = [dict(target='messages/ChallengeMessage/fields', kind='needs_clarification',
        question=f'Question {i}', quotes=[SOURCE]) for i in range(3)]
    runtime, _ = runtime_with_parent()
    parent = build_review(review_request(), p); parent['clarification_id'] = '31' * 12
    runtime._contract_store.save_clarification(parent['clarification_id'], 'draft', parent)
    monkeypatch.setattr(runtime_review_import, 'HOST_QUESTION_LIMIT', 3)
    incoming = semantic_proposal(); incoming['issues'] = [dict(target='messages/ChallengeMessage/fields',
        kind='needs_clarification', question='New question', quotes=[SOURCE])]
    loads = []; load = runtime._contract_store.load_clarification
    def observed(identity, stage):
        loads.append((identity, stage)); return load(identity, stage)
    runtime._contract_store.load_clarification = observed
    try:
        from sylph_tr.runtime.api.runtime_clarification import prepare_requirement_clarification
        child = prepare_requirement_clarification(runtime, dict(intent='import_structured_review',
            clarification_id=parent['clarification_id'], draft_sha256=parent['draft_sha256'], source_sha256=parent['source_sha256'],
            wire_proposal=inline_proposal(incoming)))
        assert child['status'] == 'request_error' and child['correction_failed']
        assert loads.count((parent['clarification_id'], 'draft')) == 1
        assert child['proposal'] == parent['proposal'] and child['semantic_plan'] == parent['semantic_plan']
        for name, section in child['sections'].items():
            for row, original in zip(section['rows'], parent['sections'][name]['rows']):
                assert row['value'] == original['value']
                assert row['diagnostics'] == [{k:v for k,v in i.items() if k != 'relation_context'} for i in original['diagnostics']]
        assert load(parent['clarification_id'], 'draft') == parent
        assert not child['accepted'] and not child['semantic_fidelity_passed']
    finally:
        runtime._task_executor.close()


def test_unversioned_manual_context_does_not_mint_repair_adapter_evidence():
    from sylph_tr.verification.model_call_evidence import repair_message_context, derive_prompt_context
    import json
    legacy = dict(natural_language_requirement='A -> B: n', dependency_context={'focus': ['messages/M']})
    assert repair_message_context(legacy) is None
    assert derive_prompt_context([dict(role='user', content=json.dumps(legacy))]) == {}
    current = {**legacy, 'repair_context_sha256': '0' * 64}
    assert repair_message_context(current)['adapter_version'] == 'sylph-tr.repair-call-context/1.0'
