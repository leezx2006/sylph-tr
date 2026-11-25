"""Recovery regressions through the public review API; provider is a fixture."""
from copy import deepcopy
import json

import pytest

from sylph_tr.requirements.requirement_review_correction import correction_fields
from sylph_tr.requirements.structured_requirement_review import nodes
from sylph_tr.runtime.api.runtime_clarification import (
    prepare_requirement_clarification, resolve_requirement_clarification, get_requirement_clarification,
)
from unit.test_review_correction_flow import runtime_with_parent, correct, patch_row
from unit.test_structured_requirement_review import semantic_proposal, review_request


@pytest.mark.parametrize('broken', ['duplicate', 'missing', 'scalar'])
def test_independent_field_can_be_corrected_without_erasing_ambiguous_fragment(broken):
    proposal = semantic_proposal()
    rows = proposal['semantic_plan']['base_values']
    rows.append(deepcopy(rows[0]) if broken == 'duplicate' else
                {'kind': 'nonce', 'source': 'fresh'} if broken == 'missing' else 'not an object')
    proposal['semantic_plan']['messages'][0]['fields'] = ['wrong_reference']
    runtime, parent = runtime_with_parent(proposal)
    try:
        fields = {r['target'] for r in correction_fields(parent)}
        target = 'messages/ChallengeMessage/fields'
        assert target in fields
        assert 'base_values' not in fields  # Cannot append around ambiguous identities.
        fixed = correct(runtime, parent, [patch_row(target, ['challenge'])])
        assert fixed['semantic_plan']['messages'][0]['fields'] == ['challenge'], fixed['issues']
        assert fixed['semantic_plan']['base_values'] == parent['semantic_plan']['base_values']
        assert fixed['status'] == 'extraction_invalid'
        assert not fixed['ready_to_resolve'] and not fixed['accepted']
        assert fixed['recovery_projection']['blocked_fragments']
        assert runtime._contract_store.load_clarification(parent['clarification_id'], 'draft') == parent
        with pytest.raises(ValueError):
            nodes(fixed['semantic_plan'])  # Recovery is not admission.
        with pytest.raises(ValueError, match='extraction_invalid'):
            resolve_requirement_clarification(runtime, fixed['clarification_id'], {
                'draft_sha256': fixed['draft_sha256'], 'confirmed': True, 'patches': []})
    finally:
        runtime._task_executor.close()


def test_duplicate_identity_cannot_be_selected_even_with_source_quote():
    proposal = semantic_proposal()
    proposal['semantic_plan']['base_values'].append(deepcopy(proposal['semantic_plan']['base_values'][0]))
    runtime, parent = runtime_with_parent(proposal)
    seen = []
    try:
        identity = proposal['semantic_plan']['base_values'][0]['value_id']
        target = f'base_values/{identity}/kind'
        assert target not in {r['target'] for r in correction_fields(parent)}
        with pytest.raises(ValueError, match='scope'):
            correct(runtime, parent, [patch_row(target, 'nonce')], seen=seen)
        assert not seen
    finally:
        runtime._task_executor.close()


def test_incomplete_response_retains_full_raw_and_located_complete_fragments():
    runtime, _ = runtime_with_parent()
    # A complete first member followed by an incomplete member. No guessed tail.
    raw = '{"semantic_plan":' + json.dumps(semantic_proposal()['semantic_plan']) + ',"issues":[' + ' ' * 100001
    runtime._call_generation_chat = lambda **_: {
        'choices': [{'message': {'content': raw}, 'finish_reason': 'length'}]}
    try:
        draft = prepare_requirement_clarification(runtime, review_request())
        assert draft['untrusted_raw_output']['text'] == raw
        fragments = draft['response_recovery']['fragments']
        plan_fragment = next(f for f in fragments if f['path'] == '/semantic_plan')
        assert json.loads(raw[plan_fragment['start']:plan_fragment['end']]) == semantic_proposal()['semantic_plan']
        assert draft['response_recovery']['status'] == 'incomplete'
        assert draft['response_recovery']['unparsed_range']['end'] == len(raw)
        assert not draft['correction_fields']
        assert not draft['ready_to_resolve'] and not draft['accepted']
        assert draft['semantic_plan'] == {}
    finally:
        runtime._task_executor.close()


def test_malformed_initial_wire_preserves_raw_rows_and_allows_independent_public_correction():
    from sylph_tr.requirements.structured_requirement_review import IDS, REVIEW_VERSION
    from unit.test_structured_requirement_review import SOURCE
    plan = semantic_proposal()['semantic_plan']
    plan['messages'][0]['fields'] = ['UnknownValue']
    for group in IDS:
        for row in plan.get(group, []):
            row['source_quotes'] = [SOURCE]
    plan['base_values'].append({'kind': 'nonce', 'source_quotes': [SOURCE]})
    wire = dict(review_version=REVIEW_VERSION,semantic_plan=plan,issues=[],
        assumption_quotes={key:[SOURCE] for key in ('threat_assumptions','modeling_abstractions')})
    raw = json.dumps(wire)
    runtime, _ = runtime_with_parent()
    runtime._call_generation_chat = lambda **_: {
        'choices':[{'message':{'content':raw},'finish_reason':'stop'}]}
    try:
        initial = prepare_requirement_clarification(runtime, review_request())
        assert initial['untrusted_raw_output']['text'] == raw
        assert initial['semantic_plan']['base_values'][-1] == {'kind':'nonce'}
        assert initial['recovery_projection']['blocked_fragments']
        fixed = correct(runtime, initial, [patch_row('messages/ChallengeMessage/fields',['challenge'])])
        assert fixed['semantic_plan']['messages'][0]['fields'] == ['challenge']
        assert fixed['semantic_plan']['base_values'][-1] == {'kind':'nonce'}
        assert not fixed['ready_to_resolve'] and not fixed['accepted']
        assert get_requirement_clarification(runtime,initial['clarification_id'])['untrusted_raw_output']['text'] == raw
    finally:
        runtime._task_executor.close()


def test_missing_required_field_has_presence_bound_repair_and_reaches_full_review():
    proposal = semantic_proposal()
    del proposal['semantic_plan']['authentications'][0]['message_ref']
    runtime, parent = runtime_with_parent(proposal)
    try:
        target = 'authentications/AliceAuthentication/message_ref'
        spec = next(r for r in correction_fields(parent) if r['target'] == target)
        assert spec['before_present'] is False
        fixed = correct(runtime, parent, [patch_row(target, 'auth_transcript')])
        assert fixed['status'] == 'needs_outline_confirmation', fixed['issues']
        assert not any(i['blocking'] for i in fixed['issues'])
        assert fixed['correction_audit'][-1]['before_present'] is False
        assert not fixed['accepted'] and not fixed['semantic_fidelity_passed']
        assert 'message_ref' not in parent['semantic_plan']['authentications'][0]
    finally:
        runtime._task_executor.close()


def test_missing_field_auto_transaction_reaches_current_unconfirmed_candidate():
    from unit.test_requirement_auto_repair import provider, request
    from sylph_tr.runtime.api.runtime_clarification import get_requirement_clarification
    proposal = semantic_proposal()
    del proposal['semantic_plan']['authentications'][0]['message_ref']
    runtime, parent = runtime_with_parent(proposal)
    seen = []
    target = 'authentications/AliceAuthentication/message_ref'
    provider(runtime, [patch_row(target, 'auth_transcript')], seen)
    try:
        job = prepare_requirement_clarification(runtime,
            request(parent, strategy='case_guided', allowed_targets=[target], max_rounds=1))
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert child['semantic_plan']['authentications'][0]['message_ref'] == 'auth_transcript', job
        assert len(seen) == job['budget']['host_model_calls'] == 1
        assert not job['rounds'][0]['checks']['content_checks']['incomplete_obligations']
        assert job['rounds'][0]['outcome'] == 'proposed'
        assert not child['accepted'] and not child['semantic_fidelity_passed']
    finally:
        runtime._task_executor.close()


def test_identity_ambiguity_returns_local_recovery_instruction_before_model_dispatch():
    from unit.test_requirement_auto_repair import provider, request
    p = semantic_proposal()
    p['semantic_plan']['transcripts'].append({'components': ['challenge']})
    runtime, parent = runtime_with_parent(p)
    seen = []
    provider(runtime, [], seen)
    try:
        with pytest.raises(ValueError, match='repair.recovery_required'):
            prepare_requirement_clarification(runtime, request(parent, strategy='case_guided'))
        assert not seen
        assert 'messages/ChallengeMessage/fields' in {r['target'] for r in correction_fields(parent)}
    finally:
        runtime._task_executor.close()


def alias_rename_pair():
    from sylph_tr.requirements.requirement_review_correction import apply_correction
    from sylph_tr.requirements.structured_requirement_review import build_review
    runtime, parent = runtime_with_parent()
    runtime._task_executor.close()
    auth, wire, receive, atomic = (
        'authentications/AliceAuthentication/evidence_ref',
        'messages/AuthenticationMessage/fields',
        'behavior_constraints/AuthenticationMessageReceive/receive_fields',
        'atomic_groups/AliceResponseAtomic/operations')
    operations = deepcopy(parent['semantic_plan']['atomic_groups'][1]['operations'])
    operations[2]['ref'] = 'AnotherSignatureAlias'
    patches = [patch_row(auth, 'AnotherSignatureAlias'),
        patch_row(wire, ['auth_transcript', 'AnotherSignatureAlias']),
        patch_row(receive, ['auth_transcript', 'AnotherSignatureAlias']),
        patch_row(atomic, operations)]
    targets = [p['target'] for p in patches]
    proposal, audit, pending = apply_correction(parent, {'patches': patches}, targets)
    child = build_review(parent['input'], proposal, supplement_proposals=pending)
    child['correction_audit'] = audit
    assert not any(i['blocking'] for i in child['issues']), child['issues']
    return parent, child, targets, patches


def test_consistent_derived_alias_rename_is_not_content_progress():
    from sylph_tr.requirements.review_auto_repair import candidate_key, validate_transition
    parent, child, targets, _ = alias_rename_pair()
    assert candidate_key(parent) != candidate_key(child)  # Identity binding is deliberately distinct.
    with pytest.raises(ValueError, match='repair.representation_only'):
        validate_transition(parent, child, targets, strategy='case_guided')


def test_finite_comparison_keeps_order_keys_instances_and_atomic_boundaries():
    from sylph_tr.requirements.repair_equivalence import compare_representations
    parent, child, _, _ = alias_rename_pair()
    base = parent['semantic_plan']
    assert compare_representations(base, child['semantic_plan'])['representation_only']
    def rename(value):
        if isinstance(value, dict): return {k: rename(v) for k, v in value.items()}
        if isinstance(value, list): return [rename(v) for v in value]
        return 'RenamedTuple' if value == 'auth_transcript' else value
    assert compare_representations(base, rename(base))['representation_only']
    changes = []
    ordered = deepcopy(base); ordered['transcripts'][0]['components'].reverse(); changes.append(ordered)
    key = deepcopy(base); key['authentications'][0]['key_pair_id'] = 'DistinctKey'; changes.append(key)
    instance = deepcopy(base); instance['authentications'][0]['key_initialization'] = 'at_most_once'; changes.append(instance)
    boundary = deepcopy(base); boundary['atomic_groups'][1]['operations'].reverse(); changes.append(boundary)
    role = deepcopy(base); role['messages'][0]['sender'] = 'Alice'; changes.append(role)
    for changed in changes:
        comparison = compare_representations(base, changed)
        assert not comparison['representation_only']
        assert not comparison['protocol_equivalence_proved']
    invalid = deepcopy(base); invalid['messages'][0]['fields'] = ['unknown_value']
    comparison = compare_representations(invalid, invalid)
    assert comparison['status'] == 'unknown_equivalence'
    assert comparison['before']['fingerprint'] is None


def test_representation_only_auto_attempt_stops_once_and_does_not_replace_parent():
    from unit.test_requirement_auto_repair import provider, request
    parent, _, targets, patches = alias_rename_pair()
    runtime, stored = runtime_with_parent(parent['proposal'])
    seen = []
    provider(runtime, patches, seen)
    try:
        job = prepare_requirement_clarification(runtime,
            request(stored, strategy='case_guided', allowed_targets=targets))
        assert job['stop_reason'] == 'repair.representation_only', job
        assert len(seen) == job['budget']['host_model_calls'] == 1
        assert job['current_clarification_id'] == stored['clarification_id']
        assert job['rounds'][0]['checks']['representation_comparison']['representation_only']
        assert not job['accepted']
    finally:
        runtime._task_executor.close()


def test_same_payload_does_not_collapse_opposite_source_directions():
    from sylph_tr.requirements.repair_obligations import _source_for_message, source_commitments
    source = 'Alice -> Bob: challenge\nBob -> Alice: challenge'
    parent = dict(input=dict(natural_language=source),
                  proposal=dict(provenance=[dict(target='messages/Transfer', quotes=[source])]))
    row = dict(message_id='Transfer', sender='Alice', receiver='Bob', fields=['challenge'])
    assert _source_for_message(parent, row, source_commitments(source)) is None
    parent['proposal']['provenance'][0]['quotes'] = ['Alice -> Bob: challenge']
    located = _source_for_message(parent, row, source_commitments(source))
    assert (located['sender'], located['receiver']) == ('Alice', 'Bob')
    assert source[located['start']:located['end']].strip() == located['quote']


def test_complete_cross_scenario_transaction_and_missing_consumer_are_distinguished():
    from sylph_tr.requirements.repair_cases import BUILTIN_CASES
    from sylph_tr.requirements.repair_examples import check_example
    case = next(c for c in BUILTIN_CASES if c['case_id'] == 'executable-receipt-consumer')
    result = check_example(json.dumps(case, sort_keys=True))
    assert result['passed'], result
    witnesses = result['content_checks']['transformation_witnesses']
    assert any(w['kind'] == 'source_bound_wire_receive_binding' for w in witnesses)
    missing = deepcopy(case)
    missing['example']['transaction']['patches'].pop()
    failed = check_example(json.dumps(missing, sort_keys=True))
    assert not failed['passed']
    assert case['example']['before_proposal']['semantic_plan']['authentications'] == []
    # Teaching source explicitly contains the defect; no authentication is added.
    assert 'not authenticated' in case['example']['source']


def test_unknown_family_paraphrase_and_name_change_cannot_claim_case_isolation():
    from sylph_tr.requirements.repair_cases import BUILTIN_CASES, retrieve_case
    from sylph_tr.requirements.repair_case_isolation import manifest
    from sylph_tr.hashing import text_sha256
    runtime, parent = runtime_with_parent()
    runtime._task_executor.close()
    cases = [c for c in BUILTIN_CASES if c['quality'] == 'authored_executable_example']
    selected = retrieve_case(parent, ['messages/ChallengeMessage/fields'], cases)
    assert selected['selected']['case_id'] == 'executable-receipt-consumer'
    assert selected['selected']['family_evidence']['status'] == 'registered_independent_scenarios'
    renamed = deepcopy(parent)
    renamed['input']['protocol_id'] = 'EntirelyNewProtocolName'
    result = retrieve_case(renamed, ['messages/ChallengeMessage/fields'], cases)
    assert not any(c['case_id'].startswith('executable-typed_reference') for c in result['ranking'])
    unknown = deepcopy(parent)
    unknown['input']['natural_language'] += ' Unregistered paraphrase.'
    unknown['source_sha256'] = text_sha256(unknown['input']['natural_language'])
    result = retrieve_case(unknown, ['messages/ChallengeMessage/fields'], cases)
    assert result['selected'] is None
    assert any(r['reason'] == 'unknown_family_relation' for r in result['excluded'])
    assert manifest(BUILTIN_CASES)['evaluation_sources'] == []


def test_hash_source_location_survives_consistent_internal_output_rename():
    from unit.test_requirement_repair_controller import hash_fixture
    from sylph_tr.requirements.structured_requirement_review import build_review
    from sylph_tr.requirements.repair_obligations import transition_content
    source, proposal = hash_fixture()
    before = build_review({**review_request(), 'natural_language': source}, proposal)
    def rename(value):
        if isinstance(value, dict): return {k: rename(v) for k, v in value.items()}
        if isinstance(value, list): return [rename(v) for v in value]
        if value == 'Receipt': return 'OpaqueOutput'
        if isinstance(value, str) and value.startswith('hash_bindings/Receipt'):
            return value.replace('hash_bindings/Receipt', 'hash_bindings/OpaqueOutput', 1)
        return value
    after = build_review(before['input'], rename(proposal))
    original = transition_content(before, before, [])['source_formula_obligations']
    renamed = transition_content(after, after, [])['source_formula_obligations']
    assert len(original) == len(renamed) == 1
    assert original[0]['status'] == renamed[0]['status']
    assert original[0]['source_span'] == renamed[0]['source_span']


def test_symmetric_source_notation_is_not_normalized_to_asymmetric_encryption():
    from sylph_tr.requirements.repair_obligations import parse_term
    assert parse_term('senc(note,pk(Archive))') != parse_term('aenc(note,pk(Archive))')


@pytest.mark.parametrize('expression, primitive', [
    ('senc(note,key)', 'symmetric_encryption'), ('kem(key)', 'kem'),
    ('hkdf(note,tag)', 'hkdf'), ('aead(note,key)', 'aead'), ('xor(note,tag)', 'xor')])
def test_explicit_unsupported_notation_retains_exact_source_and_blocks_review(expression, primitive):
    from sylph_tr.requirements.structured_requirement_review import build_review
    from unit.test_structured_requirement_review import SOURCE
    text = SOURCE + '\n  2. Alice → Bob: ' + expression
    draft = build_review({**review_request(), 'natural_language': text}, semantic_proposal())
    issue = next(i for i in draft['issues'] if i['code'] == 'review.notation_unsupported')
    assert primitive in issue['unsupported_primitives']
    assert issue['kind'] == 'unsupported_semantics'
    span = issue['reported_source_spans'][0]
    assert text[span['start']:span['end']] == span['quote']
    assert draft['input']['natural_language'] == text
    assert not draft['ready_to_resolve'] and not draft['accepted']
    assert draft['elaboration'] is None


def test_raw_fragment_decoder_is_bounded_and_does_not_invent_a_complete_document():
    from sylph_tr.requirements.review_recovery import response_fragments
    for raw in ('[' * 2000, '{"n":' + '9' * 5000):
        recovery = response_fragments(raw)
        assert recovery['status'] != 'complete_json'
        assert not recovery['grants_confirmation']
        assert len(recovery['fragments']) <= 2048


def test_bidirectional_notation_ledger_preserves_unlocated_as_review_work():
    from sylph_tr.requirements.structured_requirement_review import build_review
    from unit.test_structured_requirement_review import SOURCE
    text = SOURCE + '\nRecorder -> Reviewer: missing_from_proposal'
    draft = build_review({**review_request(), 'natural_language': text}, semantic_proposal())
    ledger = draft['semantic_audit']['finite_notation']
    assert ledger['coverage_complete'] is False
    item = ledger['source_to_plan'][0]
    assert item['status'] == 'evidence_not_located' and item['targets'] == []
    assert item['question']
    assert text[item['source_span']['start']:item['source_span']['end']] == item['source_span']['quote']
    assert not ledger['source_entailment_proved'] and not ledger['grants_confirmation']


def test_source_mapping_cannot_be_erased_by_citation_or_internal_name():
    from unit.test_requirement_repair_controller import hash_fixture
    from sylph_tr.requirements.structured_requirement_review import build_review
    from sylph_tr.requirements.repair_obligations import transition_content, source_hash_claim, source_commitments
    source, proposal = hash_fixture()
    before = build_review({**review_request(), 'natural_language': source}, proposal)
    changed = deepcopy(proposal)
    next(p for p in changed['provenance'] if p['target'] == 'hash_bindings/Receipt')['quotes'] = ['Alice']
    child = build_review(before['input'], changed)
    checks = transition_content(before, child, [])
    assert any(v['code'] == 'repair.source_mapping_changed' for v in checks['violations'])
    assert len(checks['source_formula_obligations']) == 1
    row = proposal['semantic_plan']['hash_bindings'][0]
    assert source_hash_claim(child, row, source_commitments(source)) is None


def test_fragmentary_quote_and_conditional_equation_do_not_authorize_replacement():
    from sylph_tr.requirements.repair_obligations import _source_for_message, source_commitments, parse_term
    text = 'Alice -> Bob: challenge'
    record = dict(input=dict(natural_language=text),
                  proposal=dict(provenance=[dict(target='messages/Transfer', quotes=['Alice'])]))
    assert _source_for_message(record, dict(message_id='Transfer',sender='Alice',receiver='Bob'),
                               source_commitments(text)) is None
    for text in ('Do not set Digest = H(a,b)', 'Digest = H(a,b) only if accepted.'):
        assert source_commitments(text) == []
    with pytest.raises(ValueError, match='bound'):
        parse_term('(' * 2000 + 'note' + ')' * 2000)


@pytest.mark.parametrize('case_id', ['executable-envelope-input', 'executable-receipt-consumer'])
def test_independent_scenarios_reach_public_pending_draft_with_scripted_provider(case_id):
    from sylph_tr.requirements.repair_cases import BUILTIN_CASES
    from sylph_tr.requirements.structured_requirement_review import build_review
    from unit.test_requirement_case_repair import scripted, start
    example = next(c['example'] for c in BUILTIN_CASES if c['case_id'] == case_id)
    runtime, _ = runtime_with_parent()
    parent = build_review({**review_request(), 'natural_language': example['source'], 'task_mode':'model_existing',
        'protocol_id': example['before_proposal']['semantic_plan']['protocol_id']}, example['before_proposal'])
    parent['clarification_id'] = 'd8' * 12
    runtime._contract_store.save_clarification(parent['clarification_id'], 'draft', parent)
    seen = []
    scripted(runtime, [deepcopy(example['transaction'])], seen)
    try:
        job = start(runtime, parent, allowed_targets=example['targets'], max_rounds=1)
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert len(seen) == job['budget']['host_model_calls'] == 1
        assert job['rounds'][0]['outcome'] == 'proposed', job
        assert child['clarification_id'] != parent['clarification_id']
        assert not child['accepted'] and not child['semantic_fidelity_passed']
        assert not any(i['blocking'] for i in child['issues'])
        for patch in example['transaction']['patches']:
            assert next(a for a in child['correction_audit'] if a['target'] == patch['target'])['value'] == patch['value']
        assert get_requirement_clarification(runtime, parent['clarification_id']) == parent
    finally:
        runtime._task_executor.close()


def test_teaching_transaction_cannot_map_cipher_input_to_role_or_other_receive_instance():
    from sylph_tr.requirements.repair_cases import BUILTIN_CASES
    from sylph_tr.requirements.repair_examples import check_example
    for case_id, wrong in [('executable-envelope-input', 'Courier'),
                           ('executable-receipt-consumer', ['sample'])]:
        case = deepcopy(next(c for c in BUILTIN_CASES if c['case_id'] == case_id))
        case['example']['transaction']['patches'][0]['value'] = wrong
        result = check_example(json.dumps(case,sort_keys=True))
        assert not result['passed'], result
