"""Source-grounded semantic diagnostics must never certify model fidelity."""
from copy import deepcopy
import importlib
import importlib.util
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256, text_sha256
from unit.test_layer1_audit_repair import case, SOURCE


def checker():
    name = 'sylph_tr.requirements.statement_semantics'
    assert importlib.util.find_spec(name) is not None, 'statement semantic checker is missing'
    return importlib.import_module(name)


def baseline():
    _, candidate = case('wrong_kind_cross_sentence_key')
    candidate['structure']['modules']['cryptography']['facts'][0]['fields']['key'] = {
        'status': 'specified', 'value': 'key_sk', 'question': ''}
    return candidate


def rule(kind, target, expected, statement='statement_sign', source_ids=None):
    return {'id': 'expectation_1', 'statement_id': statement,
            'source_segment_ids': source_ids or ['source_0002'], 'kind': kind,
            'target': target, 'expected': expected, 'reason': 'Source-supported test expectation.'}


def contract(candidate, rules, source=SOURCE):
    body = {'schema_version': 'sylph-tr.statement-semantic-contract/1.0',
            'checker_version': 'sylph-tr.statement-semantics/1.0',
            'source_sha256': text_sha256(source), 'source_version_sha256': None,
            'candidate_sha256': canonical_sha256(candidate), 'rules': rules}
    return {**body, 'contract_sha256': canonical_sha256(body)}


def codes(report):
    return {row['code'] for row in report['diagnostics']}


def test_equal_contract_checks_do_not_issue_fidelity_approval():
    c = baseline()
    r = checker().check_statement_semantics(c, source_text=SOURCE, contract=contract(c, [
        rule('field_value', {'fact_id': 'fact_sign', 'field': 'primitive'}, 'signature')]))
    assert r['rule_results'][0]['result'] == 'matched'
    assert r['semantic_fidelity_passed'] is False
    assert r['handoff_authorized'] is False
    assert r['coverage']['unassessed_statement_ids']


def test_wrong_declared_object_kind_is_detected_against_pinned_expectation():
    c = baseline(); c['structure']['objects'][2]['kind'] = 'key'
    report = checker().check_statement_semantics(c, source_text=SOURCE, contract=contract(c, [
        rule('object_kind', {'object_id': 'data_nonce'}, 'data')]))
    assert report['rule_results'][0]['result'] == 'mismatch'
    assert 'semantic.object_kind_mismatch' in codes(report)
    diagnostic = next(row for row in report['diagnostics'] if row['code'] == 'semantic.object_kind_mismatch')
    assert diagnostic['state'] == 'pending_review'
    assert diagnostic['source_positions'][0]['text'].startswith('Alice signs nonce')


def test_sign_changed_to_hash_is_a_contract_difference():
    c = baseline(); c['structure']['modules']['cryptography']['facts'][0]['fields']['primitive']['value'] = 'hash'
    report = checker().check_statement_semantics(c, source_text=SOURCE, contract=contract(c, [
        rule('field_value', {'fact_id': 'fact_sign', 'field': 'primitive'}, 'signature')]))
    assert report['rule_results'][0]['result'] == 'mismatch'
    assert 'semantic.field_value_mismatch' in codes(report)


def test_unknown_cell_is_not_treated_as_preserved_requirement():
    c = baseline(); c['structure']['modules']['cryptography']['facts'][0]['fields']['primitive'] = {
        'status': 'not_stated', 'value': None, 'question': 'Which primitive?'}
    report = checker().check_statement_semantics(c, source_text=SOURCE, contract=contract(c, [
        rule('field_value', {'fact_id': 'fact_sign', 'field': 'primitive'}, 'signature')]))
    assert report['rule_results'][0]['result'] == 'information_needed'


@pytest.mark.parametrize('field,expected', [
    ('scope', 'per_prover'), ('composition', 'sign(N, SK) only if permission is granted'),
])
def test_scope_and_condition_differences_remain_reviewable(field, expected):
    c = baseline()
    report = checker().check_statement_semantics(c, source_text=SOURCE, contract=contract(c, [
        rule('field_value', {'fact_id': 'fact_sign', 'field': field}, expected)]))
    assert report['rule_results'][0]['result'] == 'mismatch'
    assert report['repair_authorized_paths'] == []


@pytest.mark.parametrize('change', ['source', 'candidate', 'version', 'digest'])
def test_changed_binding_rejects_old_contract(change):
    c = baseline(); gold = contract(c, [])
    source = SOURCE
    if change == 'source': source += '\nAlice logs the result.'
    if change == 'candidate': c['sections']['goals']['text'] = 'Changed summary'
    if change == 'version':
        gold['checker_version'] = 'sylph-tr.statement-semantics/old'
        gold['contract_sha256'] = canonical_sha256({k:v for k,v in gold.items() if k!='contract_sha256'})
    if change == 'digest': gold['contract_sha256'] = '0' * 64
    with pytest.raises(ValueError, match='semantic.contract.binding'):
        checker().check_statement_semantics(c, source_text=source, contract=gold)


def test_contract_cannot_cite_a_different_statements_source():
    c = baseline()
    with pytest.raises(ValueError, match='semantic.contract.source'):
        checker().check_statement_semantics(c, source_text=SOURCE, contract=contract(c, [
            rule('field_value', {'fact_id':'fact_sign','field':'primitive'}, 'sign', source_ids=['source_0001'])]))


def test_complete_reference_ledger_is_not_semantic_approval():
    report = checker().check_statement_semantics(baseline(), source_text=SOURCE)
    assert len(report['statement_results']) == 3
    assert all(row['semantic_assessment'] == 'unassessed' for row in report['statement_results'])
    assert report['semantic_fidelity_passed'] is False


@pytest.mark.parametrize('field,value', [('structure', None), ('sections', None), ('structure', []), ('structure', 1)])
def test_malformed_candidate_never_crashes_or_looks_approved(field, value):
    c = baseline(); c[field] = value
    report = checker().check_statement_semantics(c, source_text=SOURCE)
    assert report['status'] == 'invalid_input'
    assert report['semantic_fidelity_passed'] is False


def test_checker_does_not_mutate_candidate_or_approve_report_after_hash_change():
    c = baseline(); saved = deepcopy(c)
    report = checker().check_statement_semantics(c, source_text=SOURCE)
    assert c == saved
    checker().validate_statement_semantic_report(report, c, source_text=SOURCE)
    report['semantic_fidelity_passed'] = True
    report['report_sha256'] = canonical_sha256({k:v for k,v in report.items() if k!='report_sha256'})
    with pytest.raises(ValueError, match='semantic.report.binding'):
        checker().validate_statement_semantic_report(report, c, source_text=SOURCE)


@pytest.mark.parametrize('name,expected_code', [('totp','semantic.algorithm_as_role_suspect'),
    ('dpop','semantic.object_kind_suspect'), ('sigfox','semantic.check_target_suspect')])
def test_saved_real_errors_are_source_bound_suspicions(name, expected_code):
    root = Path(__file__).parents[2] / 'artifacts/layer1-correctness-20260930'
    data = json.loads((root/f'recharged-{name}-source-candidate.json').read_text(encoding='utf8'))
    report = checker().check_statement_semantics(data['candidate'], source_text=data['source_text'])
    assert expected_code in codes(report)
    assert all(row['state']=='pending_review' for row in report['diagnostics'])
    assert report['repair_authorized_paths'] == []


def test_candidate_change_invalidates_report_even_when_source_is_unchanged():
    c = baseline(); report = checker().check_statement_semantics(c, source_text=SOURCE)
    c['sections']['interaction']['text'] = 'New interpretation'
    with pytest.raises(ValueError, match='semantic.report.binding'):
        checker().validate_statement_semantic_report(report, c, source_text=SOURCE)


def test_non_english_source_is_rejected_without_rewriting_it():
    with pytest.raises(ValueError, match='source.language'):
        checker().check_statement_semantics(baseline(), source_text='客户端发送随机数。')


@pytest.mark.parametrize('target,bad', [('object', []), ('object', {}), ('fact', []), ('fact', {})])
def test_unhashable_kind_is_diagnosed_instead_of_crashing(target, bad):
    c = baseline()
    row = c['structure']['objects'][0] if target=='object' else c['structure']['modules']['cryptography']['facts'][0]
    row['kind'] = bad
    report = checker().check_statement_semantics(c, source_text=SOURCE)
    assert report['status'] == 'invalid_input'


@pytest.mark.parametrize('bad', [[], {}, None])
def test_malformed_contract_kind_has_a_clear_contract_error(bad):
    c = baseline(); r = rule('field_value', {'fact_id':'fact_sign','field':'primitive'}, 'signature')
    r['kind'] = bad
    with pytest.raises(ValueError, match='semantic.contract.rule'):
        checker().check_statement_semantics(c, source_text=SOURCE, contract=contract(c, [r]))


def test_array_binding_order_is_not_silently_normalized():
    c = baseline(); c['structure']['modules']['cryptography']['facts'][0]['fields']['inputs']['value'] = ['data_sig','data_nonce']
    report = checker().check_statement_semantics(c, source_text=SOURCE, contract=contract(c, [
        rule('field_value', {'fact_id':'fact_sign','field':'inputs'}, ['data_nonce','data_sig'])]))
    assert report['rule_results'][0]['result'] == 'mismatch'


def test_invented_approval_field_in_contract_is_rejected():
    c = baseline(); gold = contract(c, [])
    gold['semantic_fidelity_passed'] = True
    gold['contract_sha256'] = canonical_sha256({k:v for k,v in gold.items() if k!='contract_sha256'})
    with pytest.raises(ValueError, match='semantic.contract.binding'):
        checker().check_statement_semantics(c, source_text=SOURCE, contract=gold)


def test_multidocument_positions_keep_document_authority_and_version():
    from unit.test_layer1_multi_source_agreement import _case
    candidate, manifest = _case()
    report = checker().check_statement_semantics(candidate, source_text=manifest)
    assert report['source_version_sha256'] == manifest['source_version_sha256']
    positions = [p for row in report['statement_results'] for p in row['source_positions']]
    assert positions and all('document_id' in p and 'source_kind' in p for p in positions)


def test_check_target_contract_catches_wrong_message_without_requiring_every_input_to_be_message():
    c = baseline(); s = c['structure']
    template = deepcopy(s['objects'][2])
    for identity in ('msg_one','msg_two'):
        obj = deepcopy(template); obj.update(id=identity, kind='message', name=identity); s['objects'].append(obj)
    message = {'id':'message_two','kind':'message','source':deepcopy(s['statements'][1]['source']),
        'fields':{'message':{'status':'specified','value':'msg_two','question':''},
                  'checks':{'status':'specified','value':['fact_check'],'question':''}}}
    s['modules']['interaction']['facts'].append(message)
    s['statements'][1]['fact_ids'].append('message_two')
    check = s['modules']['interaction']['facts'][0]
    check['fields']['inputs']['value'] = ['msg_one','data_nonce']
    gold = contract(c, [rule('check_targets', {'message_fact_id':'message_two','check_fact_id':'fact_check'}, ['msg_two'])])
    report = checker().check_statement_semantics(c, source_text=SOURCE, contract=gold)
    assert report['rule_results'][0]['result'] == 'mismatch'
    check['fields']['inputs']['value'] = ['msg_two','data_nonce']
    with pytest.raises(ValueError, match='semantic.contract.binding'):
        checker().check_statement_semantics(c, source_text=SOURCE, contract=gold)
    gold = contract(c, [rule('check_targets', {'message_fact_id':'message_two','check_fact_id':'fact_check'}, ['msg_two'])])
    report = checker().check_statement_semantics(c, source_text=SOURCE, contract=gold)
    assert report['rule_results'][0]['result'] == 'matched'


@pytest.mark.parametrize('bad', [[{}], [None], {'value':'data_nonce'}, 1])
def test_malformed_reference_value_is_diagnosed_before_semantic_walk(bad):
    c = baseline()
    c['structure']['modules']['cryptography']['facts'][0]['fields']['inputs']['value'] = bad
    report = checker().check_statement_semantics(c, source_text=SOURCE)
    assert report['status'] == 'invalid_input'


def test_mapped_statement_without_a_fact_is_visible_as_a_coverage_problem():
    c = baseline()
    c['structure']['statements'][0]['status'] = 'mapped'
    report = checker().check_statement_semantics(c, source_text=SOURCE)
    assert 'semantic.statement_mapping_empty' in codes(report)


def test_logic_group_mapping_is_not_mistaken_for_an_empty_statement():
    c = baseline()
    c['structure']['statements'][0]['status'] = 'mapped'
    c['structure']['logic_groups'] = [{'id':'key_choice','operator':'at_least_one',
        'statement_ids':['statement_key'], 'alternatives':[
            {'id':'option_one','text':'First interpretation','object_ids':['key_sk']},
            {'id':'option_two','text':'Second interpretation','object_ids':['key_sk']}],
        'source':deepcopy(c['structure']['statements'][0]['source'])}]
    report = checker().check_statement_semantics(c, source_text=SOURCE)
    assert not any(row['code']=='semantic.statement_mapping_empty' and row['statement_ids']==['statement_key']
                   for row in report['diagnostics'])
