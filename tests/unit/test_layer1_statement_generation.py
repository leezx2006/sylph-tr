"""Source-led generation accounting is an untrusted claim, not an approval."""
from copy import deepcopy
import importlib
import pytest

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.requirements.layer1_extraction import anchored_extraction_schema
from tests.layer1_constraint_cases import wire_case


def api():
    return importlib.import_module('sylph_tr.requirements.layer1_statement_generation')


def response(plan, candidate):
    return {'schema_version': 'sylph-tr.layer1-statement-generation-output/1.0',
        'plan_sha256': plan['plan_sha256'], 'candidate': candidate,
        'statement_accounting': [
            {'source_statement_id': r['source_statement_id'], 'outcome': 'partial',
             'candidate_statement_ids': [candidate['structure']['statements'][0]['id']],
             'targets': [{'kind': 'field', 'path': '/structure/modules/cryptography/facts/0/fields/actor',
                          'facets': ['actor']}],
             'gaps': [{'facet': 'scope', 'cause': 'source_ambiguous',
                      'description': 'The instance scope needs a source review.'}],
             'reason': 'A model claim awaiting independent review.'} for r in plan['statements']]}


@pytest.mark.parametrize('broken_field', ['fact_ids', 'citation_ids', 'fact_id', 'fact_row'])
def test_invalid_candidate_lists_do_not_crash_accounting_before_first_attempt_save(broken_field):
    request, candidate = wire_case(); plan = api().build_statement_generation_plan(request['natural_language'])
    statement = candidate['structure']['statements'][0]
    if broken_field == 'fact_ids':
        statement['fact_ids'] = None
    elif broken_field == 'citation_ids':
        statement['source']['citation_ids'] = None
    elif broken_field == 'fact_id':
        candidate['structure']['modules']['cryptography']['facts'][0]['id'] = {}
    else:
        candidate['structure']['modules']['cryptography']['facts'][0] = None
    report = api().inspect_statement_accounting(response(plan, candidate), plan, candidate)
    assert report['diagnostics']
    assert report['semantic_fidelity_passed'] is False and report['handoff_authorized'] is False


def test_plan_retains_every_source_row_and_unknown_roles_without_extra_model_calls():
    source = '\n\n'.join(f'If check {i} succeeds, the receiver MUST accept message {i}.' for i in range(40))
    plan = api().build_statement_generation_plan(source)
    assert len(plan['statements']) == 40  # The former assist context cut hints at 32.
    assert all(row['source']['text'] in source for row in plan['statements'])
    assert any(row['relations'] for row in plan['statements'])
    assert any(row['requirements'] for row in plan['statements'])
    assert all(e['actor'] == 'unknown' for row in plan['statements'] for e in row['events'])
    assert plan['model_calls'] == 0 and plan['semantic_fidelity_passed'] is False
    assert 'function.when' in plan['field_options']['condition']
    assert 'operation.actor' in plan['field_options']['actor']


def test_envelope_keeps_original_candidate_schema_and_pins_source_plan():
    request, candidate = wire_case(); source = request['natural_language']
    plan = api().build_statement_generation_plan(source)
    schema = api().statement_generation_schema(anchored_extraction_schema(source, revision='2.3'), plan)
    envelope = response(plan, candidate)
    assert validate_json_schema(envelope, schema)['passed']
    envelope['plan_sha256'] = '0'*64
    assert not validate_json_schema(envelope, schema)['passed']
    envelope = response(plan, candidate); envelope['candidate']['structure'] = None
    assert not validate_json_schema(envelope, schema)['passed']


def test_field_accounting_does_not_certify_meaning_or_mutate_the_candidate():
    request, parent = wire_case(); source = request['natural_language']
    plan = api().build_statement_generation_plan(source)
    result = api().inspect_statement_accounting(response(plan, parent), plan, parent)
    assert result['accounting_available'] and result['missing_statement_ids'] == []
    assert result['entries'][0]['target_values'][0]['value']['value'] == 'alice'
    assert result['entries'][0]['model_claim']['gaps'][0]['cause'] == 'source_ambiguous'
    assert result['entries'][0]['human_decision'] is None
    assert 'accounting.target_not_mapped' not in {r['code'] for r in result['diagnostics']}
    assert result['semantic_fidelity_passed'] is False and result['handoff_authorized'] is False


def test_summary_or_nonexistent_path_cannot_substitute_for_a_structured_field():
    request, candidate = wire_case(); plan = api().build_statement_generation_plan(request['natural_language'])
    envelope = response(plan, candidate)
    envelope['statement_accounting'][0]['targets'][0]['path'] = '/sections/cryptography/text'
    report = api().inspect_statement_accounting(envelope, plan, candidate)
    assert 'accounting.target_path' in {r['code'] for r in report['diagnostics']}
    envelope['statement_accounting'][0]['targets'][0]['path'] = '/structure/modules/cryptography/facts/99/fields/actor'
    assert 'accounting.target_missing' in {r['code'] for r in api().inspect_statement_accounting(envelope, plan, candidate)['diagnostics']}


def test_missing_rows_duplicate_rows_and_changed_parent_remain_visible():
    request, candidate = wire_case(); plan = api().build_statement_generation_plan(request['natural_language'])
    envelope = response(plan, candidate)
    envelope['statement_accounting'] *= 2
    assert 'accounting.duplicate_statement' in {r['code'] for r in api().inspect_statement_accounting(envelope, plan, candidate)['diagnostics']}
    envelope['statement_accounting'] = []
    assert api().inspect_statement_accounting(envelope, plan, candidate)['missing_statement_ids']
    envelope = response(plan, candidate); changed = deepcopy(candidate)
    changed['structure']['objects'][0]['name'] = 'Different candidate'
    report = api().inspect_statement_accounting(envelope, plan, changed)
    assert 'accounting.parent_binding' in {r['code'] for r in report['diagnostics']}


def test_historical_output_stays_readable_and_is_never_claimed_fully_accounted():
    request, candidate = wire_case(); plan = api().build_statement_generation_plan(request['natural_language'])
    parsed, present = api().split_statement_generation_output(candidate)
    assert parsed == candidate and present is False
    report = api().inspect_statement_accounting(candidate, plan, candidate)
    assert report['accounting_available'] is False and report['missing_statement_ids']
    envelope = response(plan, candidate)
    parsed, present = api().split_statement_generation_output(envelope)
    assert parsed == candidate and present is True


def test_actor_field_cannot_be_counted_as_condition_and_missing_facets_stay_visible():
    request, candidate = wire_case(); plan = api().build_statement_generation_plan(request['natural_language'])
    envelope = response(plan, candidate)
    envelope['statement_accounting'][0]['targets'][0]['facets'] = ['condition']
    report = api().inspect_statement_accounting(envelope, plan, candidate)
    codes = {d['code'] for d in report['diagnostics']}
    assert 'accounting.target_facet_mismatch' in codes
    assert 'accounting.facet_unaccounted' in codes


def test_necessary_condition_and_negated_requirement_are_on_the_generation_checklist():
    source = 'Alice MUST accept the message only if the signature is valid.'
    plan = api().build_statement_generation_plan(source)
    assert 'condition' in plan['statements'][0]['facets_to_account_for']
    negated = api().build_statement_generation_plan('The client is not REQUIRED to cache a key.')
    assert 'negation' in negated['statements'][0]['facets_to_account_for']
