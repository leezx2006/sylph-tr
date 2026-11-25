"""Finite controller regressions. Scripted providers are not model evaluations."""
from copy import deepcopy

import pytest

from sylph_tr.requirements.requirement_review_correction import apply_correction
from sylph_tr.requirements.structured_requirement_review import build_review
from sylph_tr.requirements.review_auto_repair import validate_transition
from sylph_tr.requirements.repair_obligations import repair_work_plan
from unit.test_structured_requirement_review import semantic_proposal, review_request, SOURCE
from unit.test_review_correction_flow import patch_row, runtime_with_parent
from unit.test_requirement_case_repair import scripted, start
from sylph_tr.runtime.api.runtime_clarification import get_requirement_clarification


def quotation_pair(kind='unsupported_semantics'):
    source = SOURCE.replace('Bob creates', 'Bob\r\ncreates')
    p = semantic_proposal()
    p['issues'] = [dict(target='authentications/AliceAuthentication/verification_trust_source',
                        kind=kind, question='Which trust declaration applies here?', quotes=[SOURCE])]
    parent = build_review({**review_request(), 'natural_language': source}, p)
    target = 'issues/0/quotes'
    proposal, audit, pending = apply_correction(parent,
        {'patches': [patch_row(target, [source], quotes=[])]}, [target])
    child = build_review(parent['input'], proposal, supplement_proposals=pending)
    child['correction_audit'] = audit
    return parent, child, target


@pytest.mark.parametrize('kind', ['unsupported_semantics', 'needs_clarification'])
def test_revealed_question_and_its_choice_keep_blocking_without_false_conflict(kind):
    parent, child, target = quotation_pair(kind)
    assert parent['semantic_plan'] == child['semantic_plan']
    result = validate_transition(parent, child, [target], strategy='case_guided')
    assert result['progress_kind'] == 'metadata_progress'
    assert result['retained_existing_questions']
    assert any(i['code'] == 'review.model_question' and i['blocking'] for i in child['issues'])
    assert any(i['code'] == 'review.unresolved_choice' and i['blocking'] for i in child['issues'])
    assert not child['accepted']


def test_same_question_words_do_not_exempt_changed_question_meaning():
    parent, child, target = quotation_pair()
    child['proposal']['issues'][0]['kind'] = 'requirement_conflict'
    with pytest.raises(ValueError, match='new_conflict'):
        validate_transition(parent, child, [target], strategy='case_guided')


def test_work_plan_separates_read_dependencies_from_edit_permission():
    runtime, parent = runtime_with_parent()
    try:
        target = 'authentications/AliceAuthentication/message_ref'
        plan = repair_work_plan(parent, [target])
        item = plan['items'][0]
        assert 'transcripts/auth_transcript' in item['read_set']
        assert 'messages/AuthenticationMessage' in item['impact_set']
        assert item['write_set'] == [target]
        assert not item['missing_authorization']
        assert item['binding']['source_sha256'] == parent['source_sha256']
    finally:
        runtime._task_executor.close()


def hash_fixture():
    """Hand-authored source/plan; a formula repair is independent of authentication."""
    source = SOURCE + '\nReceipt = H(alice_id, bob_id, challenge)\nAlice sends Receipt with the signed response.'
    p = semantic_proposal()
    p['semantic_plan']['hash_bindings'] = [dict(binding_id='Receipt', input_ref='alice_id', output_ref='Receipt')]
    p['semantic_plan']['messages'][1]['fields'].append('Receipt')
    for row in p['semantic_plan']['behavior_constraints']:
        if row.get('message_id') == 'AuthenticationMessage' and row.get('direction') == 'receive_message':
            row['receive_fields'].append('Receipt')
    p['semantic_plan']['atomic_groups'][1]['operations'].insert(2, dict(kind='hash_value', ref='Receipt'))
    p['provenance'].append(dict(target='hash_bindings/Receipt', quotes=[source]))
    p['provenance'].append(dict(target='messages/AuthenticationMessage/fields', quotes=[source]))
    return source, p


def store_fixture(source, proposal):
    runtime, _ = runtime_with_parent()
    parent = build_review({**review_request(), 'natural_language': source}, proposal)
    parent['clarification_id'] = 'b9' * 12
    runtime._contract_store.save_clarification(parent['clarification_id'], 'draft', parent)
    return runtime, parent


def test_unique_quotation_repair_runs_host_operator_without_a_model_response():
    parent, _, target = quotation_pair()
    runtime, parent = store_fixture(parent['input']['natural_language'], parent['proposal'])
    seen = []
    scripted(runtime, [], seen)
    try:
        job = start(runtime, parent, allowed_targets=[target], max_rounds=1)
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert not seen and job['budget']['host_model_calls'] == 0
        assert child['semantic_plan'] == parent['semantic_plan']
        assert child['proposal']['issues'][0]['quotes'] == [parent['input']['natural_language']]
        assert job['rounds'][0]['phase'] == 'host_operator'
        assert child['extraction']['provider'] is None
        assert job['rounds'][0]['checks']['question_lineage']
        assert not child['accepted'] and not child['semantic_fidelity_passed']
    finally:
        runtime._task_executor.close()


def test_complete_hash_recipe_is_constructed_and_full_candidate_checked():
    source, p = hash_fixture()
    # This tuple already exists and is the unique source-specified ordered input.
    runtime, parent = store_fixture(source, p)
    seen = []
    scripted(runtime, [], seen)
    try:
        target = 'hash_bindings/Receipt/input_ref'
        job = start(runtime, parent, allowed_targets=[target], max_rounds=1)
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert child['semantic_plan']['hash_bindings'][0]['input_ref'] == 'auth_transcript', job
        assert not seen
        assert child['correction_audit'][-1]['source_quotes'] == ['Receipt = H(alice_id, bob_id, challenge)']
        assert not any(i.get('blocking', True) for i in child['issues']), child['issues']
        assert not job['rounds'][0]['checks']['content_checks']['incomplete_obligations']
        assert any(r['status'] == 'work_item_satisfied_pending_review' for r in job['completion_records'].values())
    finally:
        runtime._task_executor.close()


def test_missing_tuple_authorization_stops_before_dispatch():
    source, p = hash_fixture()
    original_source = source
    source = source.replace('H(alice_id, bob_id, challenge)', 'H(challenge, alice_id)')
    for entry in p['provenance']:
        entry['quotes'] = [source if q == original_source else q for q in entry['quotes']]
    runtime, parent = store_fixture(source, p)
    seen = []
    scripted(runtime, [], seen)
    try:
        job = start(runtime, parent, allowed_targets=['hash_bindings/Receipt/input_ref'], max_rounds=1)
        assert not seen and not job['rounds'], job
        assert job['stop_reason'] == 'scope_incomplete'
        assert job['work_plan']['required_additional_targets'] == ['transcripts']
        assert job['current_clarification_id'] == parent['clarification_id']
    finally:
        runtime._task_executor.close()


def test_authorized_hash_tuple_transaction_uses_fresh_internal_name_and_order():
    source, p = hash_fixture()
    original_source = source
    source = source.replace('H(alice_id, bob_id, challenge)', 'H(challenge, alice_id)')
    for entry in p['provenance']:
        entry['quotes'] = [source if q == original_source else q for q in entry['quotes']]
    runtime, parent = store_fixture(source, p)
    seen = []
    scripted(runtime, [], seen)
    try:
        job = start(runtime, parent, allowed_targets=['hash_bindings/Receipt/input_ref', 'transcripts'], max_rounds=1)
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        h = child['semantic_plan']['hash_bindings'][0]
        aggregate = next(r for r in child['semantic_plan']['transcripts'] if r['transcript_id'] == h['input_ref'])
        assert aggregate['components'] == ['challenge', 'alice_id'], job
        assert not seen
        assert child['semantic_plan']['authentications'] == parent['semantic_plan']['authentications']
    finally:
        runtime._task_executor.close()


def test_ambiguous_whitespace_location_does_not_invent_a_source_span():
    from sylph_tr.requirements.repair_operators import unique_quote
    assert unique_quote('A  sends n.\nA\nsends n.', 'A sends n.') is None


def test_different_same_identity_declarations_are_never_merged():
    from sylph_tr.requirements.repair_operators import prepare_operator_patch
    runtime, parent = runtime_with_parent()
    try:
        row = deepcopy(parent['semantic_plan']['transcripts'][0])
        different = {**row, 'components': ['challenge']}
        output = {'patches': [patch_row('transcripts', [different])]}
        cleaned, records = prepare_operator_patch(parent, output, ['transcripts'])
        assert cleaned == output and records == []
        with pytest.raises(ValueError):
            apply_correction(parent, cleaned, ['transcripts'])
    finally:
        runtime._task_executor.close()


def test_complete_append_transaction_reaches_existing_wire_and_receive_consumers():
    source, p = hash_fixture()
    p['semantic_plan']['hash_bindings'] = []
    p['provenance'] = [r for r in p['provenance'] if r['target'] != 'hash_bindings/Receipt']
    runtime, parent = store_fixture(source, p)
    patch = patch_row('hash_bindings', [dict(binding_id='Receipt', input_ref='auth_transcript', output_ref='Receipt')],
                      quotes=[source])
    seen = []
    scripted(runtime, [{'patches': [patch]}], seen)
    try:
        job = start(runtime, parent, allowed_targets=['hash_bindings'], max_rounds=1)
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert len(seen) == 1 and job['rounds'][0]['outcome'] == 'proposed', job
        assert child['semantic_plan']['hash_bindings'][0]['input_ref'] == 'auth_transcript'
        assert not any(i.get('blocking', True) for i in child['issues'])
        assert not job['rounds'][0]['checks']['content_checks']['incomplete_obligations']
        assert not child['accepted'] and not child['semantic_fidelity_passed']
    finally:
        runtime._task_executor.close()


def test_wire_binding_preflight_lists_authorization_gap_without_provider_call():
    runtime, parent = runtime_with_parent()
    seen = []
    scripted(runtime, [], seen)
    try:
        job = start(runtime, parent, allowed_targets=['messages/ChallengeMessage/fields'])
        assert job['stop_reason'] == 'scope_incomplete' and not seen and not job['rounds']
        required = job['work_plan']['required_additional_targets']
        assert len(required) == 1 and required[0].endswith('/receive_fields')
        assert job['work_plan']['items'][0]['authorization_reasons'][required[0]] == 'explicit_wire_receive_binding'
    finally:
        runtime._task_executor.close()


def test_all_complete_teaching_cases_use_full_candidate_gate_and_family_isolation():
    import json
    from sylph_tr.requirements.repair_cases import BUILTIN_CASES, retrieve_case
    from sylph_tr.requirements.repair_examples import check_example
    cases = [c for c in BUILTIN_CASES if c['quality'] == 'authored_executable_example']
    assert len(cases) >= 5
    assert len({c['protocol_family'] for c in cases}) >= 3
    for case in cases:
        checked = check_example(json.dumps(case, sort_keys=True))
        assert checked['passed'], (case['case_id'], checked)
        assert not checked['grants_fidelity'] and not checked['source_entailment_proved']
    runtime, parent = runtime_with_parent()
    try:
        result = retrieve_case(parent, ['messages/ChallengeMessage/fields'],
                               [c for c in cases if c['protocol_family'] == 'signedchallenge'])
        assert result['selected'] is None
        assert all(r['reason'] == 'same_family_or_source' for r in result['excluded'])
        bad = deepcopy(cases[0])
        bad['example']['transaction']['patches'][0]['value'] = ['fabricated']
        assert not check_example(json.dumps(bad, sort_keys=True))['passed']
    finally:
        runtime._task_executor.close()


def test_work_item_completion_is_invalidated_by_effect_dependency_but_not_an_id_enum():
    from sylph_tr.requirements.repair_operators import completion_dependency
    runtime, parent = runtime_with_parent()
    try:
        item = repair_work_plan(parent, ['authentications/AliceAuthentication/message_ref'])['items'][0]
        changed = deepcopy(parent)
        changed['semantic_plan']['messages'][1]['fields'] = ['alice_id']
        assert completion_dependency(parent, item) != completion_dependency(changed, item)
        unchanged = deepcopy(parent)
        unchanged['proposal']['unrelated_review_annotation'] = 'linear'
        assert completion_dependency(parent, item) == completion_dependency(unchanged, item)
    finally:
        runtime._task_executor.close()


def test_collection_completion_binds_appended_rows_and_actual_consumers():
    from sylph_tr.requirements.repair_operators import completion_dependency
    source, p = hash_fixture()
    runtime, parent = store_fixture(source, p)
    try:
        item = repair_work_plan(parent, ['hash_bindings'])['items'][0]
        changed = deepcopy(parent)
        changed['semantic_plan']['hash_bindings'][0]['input_ref'] = 'auth_transcript'
        assert completion_dependency(parent, item) != completion_dependency(changed, item)
        consumer_changed = deepcopy(parent)
        consumer_changed['semantic_plan']['messages'][1]['fields'] = ['alice_signature']
        assert completion_dependency(parent, item) != completion_dependency(consumer_changed, item)
        assert 'hash_bindings/Receipt' in item['read_set']
        assert 'messages/AuthenticationMessage' in item['impact_set']
        # A record created before an append must bind newly added rows too.
        appended = deepcopy(parent)
        appended['semantic_plan']['hash_bindings'].append(
            dict(binding_id='Extra', input_ref='alice_id', output_ref='Extra'))
        appended['semantic_plan']['messages'][0]['fields'].append('Extra')
        changed_consumer = deepcopy(appended)
        changed_consumer['semantic_plan']['messages'][0]['receiver'] = 'Bob'
        assert appended['semantic_plan']['messages'][0]['receiver'] != 'Bob'
        assert completion_dependency(appended, item) != completion_dependency(changed_consumer, item)
        # Ambiguous identities are omitted by the graph, never by the binding.
        ambiguous = deepcopy(parent)
        ambiguous['semantic_plan']['hash_bindings'] *= 2
        empty = deepcopy(parent)
        empty['semantic_plan']['hash_bindings'] = []
        assert completion_dependency(ambiguous, item) != completion_dependency(empty, item)
        evidence_changed = deepcopy(parent)
        evidence_changed.setdefault('provenance', {})['hash_bindings/Receipt'] = {
            'source_spans': [], 'evidence_status': 'invalidated'}
        assert completion_dependency(parent, item) != completion_dependency(evidence_changed, item)
        assert item['write_set'] == ['hash_bindings'], 'Read/impact dependencies cannot add edit grants'
    finally:
        runtime._task_executor.close()


def test_noop_crypto_field_does_not_turn_metadata_progress_into_content_completion():
    from sylph_tr.requirements.repair_obligations import transition_content
    p = {'input': {'natural_language': 'A receives a value.'}, 'semantic_plan': {
        'base_values': [], 'hash_bindings': [dict(binding_id='H', input_ref=None, output_ref='digest')]}}
    checks = transition_content(p, deepcopy(p), [
        dict(target='hash_bindings/digest/input_ref', before_value=None, value=None)])
    assert not checks['incomplete_obligations']
    assert checks['connections'][0]['status'] == 'incomplete'
    assert checks['semantic_diff'][0]['kind'] == 'no_op'
    assert not checks['source_entailment_proved']


def test_nested_hash_recipe_keeps_nesting_and_order():
    source, p = hash_fixture()
    original_source = source
    source = source.replace('H(alice_id, bob_id, challenge)', 'H((challenge, alice_id), bob_id)')
    for entry in p['provenance']:
        entry['quotes'] = [source if q == original_source else q for q in entry['quotes']]
    runtime, parent = store_fixture(source, p)
    scripted(runtime, [], [])
    try:
        job = start(runtime, parent, allowed_targets=['hash_bindings/Receipt/input_ref', 'transcripts'], max_rounds=1)
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert job['rounds'][0]['outcome'] == 'proposed', job
        tuples = {r['transcript_id']: r['components'] for r in child['semantic_plan']['transcripts']}
        outer = tuples[child['semantic_plan']['hash_bindings'][0]['input_ref']]
        assert outer[1] == 'bob_id' and tuples[outer[0]] == ['challenge', 'alice_id']
        assert not job['rounds'][0]['checks']['content_checks']['incomplete_obligations']
    finally:
        runtime._task_executor.close()


def test_independent_quote_repair_preserves_and_reports_an_existing_wrong_hash_recipe():
    source, p = hash_fixture()
    p['provenance'][0]['quotes'] = ['wrong old citation']
    runtime, parent = store_fixture(source, p)
    target = 'provenance/0/quotes'
    scripted(runtime, [{'patches': [patch_row(target, [source], quotes=[])]}], [])
    try:
        job = start(runtime, parent, allowed_targets=[target], max_rounds=1)
        assert job['rounds'][0]['outcome'] == 'proposed', job
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert child['semantic_plan'] == parent['semantic_plan']
        obligations = job['rounds'][0]['checks']['content_checks']['source_formula_obligations']
        assert obligations[0]['status'] == 'mapping_or_content_incomplete'
        assert obligations[0]['affected_by_patch'] is False
        assert not child['accepted'] and not child['semantic_fidelity_passed']
    finally:
        runtime._task_executor.close()


def test_source_correct_encryption_input_reaches_wire_decryption_and_authentication():
    from unit.test_semantic_asymmetric_encryption import requirement_encryption_fixture
    from sylph_tr.requirements.review_dependencies import IDS
    plan, _ = requirement_encryption_fixture()
    plan['authentications'][0]['key_pair_id'] = 'AliceAuthentication'
    source = SOURCE.replace('returning that transcript and its signature',
        'encrypting the signature under BobDelivery and sending the ciphertext. Bob decrypts before verification')
    source += "\nBobDelivery is Bob's registered encryption key pair; registration is repeatable. " \
              "Alice trusts BobDelivery. Bob reconstructs the transcript from identities and saved challenge.\n" \
              "Alice -> Bob: {sign((alice_id, bob_id, challenge), Alice)}pub(Bob)"
    plan['encryptions'][0]['message_ref'] = 'alice_id'  # An existing but wrong value.
    p = dict(review_version=semantic_proposal()['review_version'], semantic_plan=plan, issues=[],
        provenance=[dict(target=f'{g}/{r[key]}', quotes=[source])
            for g, key in IDS.items() for r in plan.get(g, [])] +
            [dict(target=g, quotes=[source]) for g in ('threat_assumptions', 'modeling_abstractions')])
    next(r for r in p['provenance'] if r['target'] == 'messages/ChallengeMessage')['quotes'] = [SOURCE.split('.')[0] + '.']
    runtime, parent = store_fixture(source, p)
    target = 'encryptions/Envelope/message_ref'
    scripted(runtime, [{'patches': [patch_row(target, 'alice_signature', quotes=[source])]}], [])
    try:
        job = start(runtime, parent, allowed_targets=[target], max_rounds=1)
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert job['rounds'][0]['outcome'] == 'proposed', job
        assert child['semantic_plan']['encryptions'][0]['message_ref'] == 'alice_signature'
        assert child['semantic_plan']['messages'][1]['fields'] == ['encrypted']
        assert not any(i.get('blocking', True) for i in child['issues']), child['issues']
        assert not job['rounds'][0]['checks']['content_checks']['incomplete_obligations']
        assert not child['semantic_fidelity_passed']
    finally:
        runtime._task_executor.close()
