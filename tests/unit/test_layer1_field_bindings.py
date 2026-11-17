"""Source-to-field obligations remain review proposals, never self-approval."""
from copy import deepcopy

from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from tests.layer1_cases import known, unknown
from tests.unit.test_layer1_language_alignment import _candidate


def aligned(source, fields, *, kind='local_check'):
    record = build_language_relation_record(source)
    candidate = _candidate(record['statements'][0]['source_segment_id'], fact_ids=['action'])
    candidate['structure']['modules']['interaction']['facts'] = [
        {'id': 'action', 'kind': kind, 'fields': fields}]
    candidate['sections'] = {'interaction': {'text': source}}
    return candidate, record, check_language_alignment(record, candidate, source=source)


def test_summary_and_fact_mapping_do_not_hide_missing_field_condition():
    source = 'If the signature is valid, the server MUST accept the message.'
    _, _, report = aligned(source, {'predicate': known('Accept the message'), 'on_success': unknown()})
    rows = report['field_bindings']
    trigger = next(r for r in rows if r['facet_kind'] == 'conditional_trigger')
    assert trigger['binding_status'] == 'unrepresented'
    assert trigger['condition']['operator'] == 'EVENT'
    assert any(f['path'].endswith('/fields/predicate') for f in trigger['candidate_fields'])
    assert any(d['code'] == 'language_relation.field_binding_missing' for d in report['diagnostics'])
    assert report['repair_authorized_paths'] == []


def test_full_text_in_field_is_visible_but_does_not_prove_fidelity():
    source = 'The server MAY accept the message only if C or D.'
    _, _, report = aligned(source, {'predicate': known(source)})
    condition = next(r for r in report['field_bindings'] if r['facet_kind'] == 'necessary_condition')
    assert condition['binding_status'] == 'text_present_requires_review'
    assert condition['direction'] == 'right_required_for_left'
    assert condition['source_statement_id']
    assert report['semantic_fidelity_passed'] is False
    assert not any(d['code'] == 'language_relation.field_binding_missing' for d in report['diagnostics'])


def test_success_requirement_copied_into_failure_branch_is_flagged():
    source = 'After successfully validating the OTP, the server MUST reject reuse of that OTP.'
    _, _, report = aligned(source, {'predicate': known('Compare the time'), 'on_failure': known(source)})
    issues = [d for d in report['diagnostics'] if d['code'] == 'language_relation.success_in_failure_branch']
    assert issues and all(d['kind'] == 'semantic_suspicion' for d in issues)
    assert issues[0]['candidate_path'].endswith('/fields/on_failure')
    assert issues[0]['repair_authorized'] is False


def test_negation_and_exception_are_not_satisfied_by_unconditional_goal():
    source = 'The protocol does not provide replay protection unless the server tracks requests.'
    _, _, report = aligned(source, {'predicate': known('Replay protection')})
    assert any(r['facet_kind'] in {'exception', 'negation_scope'} and
               r['binding_status'] == 'unrepresented' for r in report['field_bindings'])


def test_unknown_scoping_stays_unknown_and_field_reordering_preserves_findings():
    source = 'If A or B and C, the server MUST accept the message.'
    candidate, record, report = aligned(source, {'predicate': known('Accept'), 'on_success': unknown()})
    assert any(r.get('condition', {}).get('operator') == 'unknown' for r in report['field_bindings'])
    changed = deepcopy(candidate)
    fields = changed['structure']['modules']['interaction']['facts'][0]['fields']
    changed['structure']['modules']['interaction']['facts'][0]['fields'] = dict(reversed(list(fields.items())))
    result = check_language_alignment(record, changed, source=source)
    assert result['field_bindings'] == report['field_bindings']


def test_source_public_key_used_for_signing_is_suspicion_not_self_confirmation():
    from tests.layer1_constraint_cases import wire_case
    source = 'Credential: represents a public key. It MUST NOT contain a private key.'
    _, candidate = wire_case()
    candidate['structure']['modules']['initial_trust']['facts'][0]['fields']['key_kind'] = known('asymmetric key pair')
    record = build_language_relation_record(source)
    report = check_language_alignment(record, candidate, source=source)
    issues = [d for d in report['diagnostics'] if d['code'] == 'crypto.source_key_capability']
    assert issues and issues[0]['candidate_path'].endswith('/fields/key')
    assert issues[0]['kind'] == 'semantic_suspicion'
    assert issues[0]['repair_authorized'] is False
    assert report['repair_authorized_paths'] == []
