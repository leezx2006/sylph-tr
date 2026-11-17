"""Confirmed source errors permit bounded, atomic edits, never deletion."""
from copy import deepcopy
import importlib
import importlib.util

import pytest

from integration.test_layer1_registry_runtime import valid_case
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
from sylph_tr.requirements.layer1_language_review import create_language_review, transition_language_review


PATH = '/structure/modules/interaction/facts/1/fields/predicate'


def api():
    name = 'sylph_tr.requirements.layer1_language_repair'
    assert importlib.util.find_spec(name) is not None, 'confirmed relation patch executor is missing'
    return importlib.import_module(name)


def prepared(*, confirmed=True):
    request, complete = valid_case()
    parent = deepcopy(complete)
    parent['structure']['modules']['interaction']['facts'][1]['fields']['predicate'] = {
        'status': 'not_stated', 'value': None, 'question': 'Which reuse condition applies?'}
    source = request['natural_language']
    record = build_language_relation_record(source)
    report = check_language_alignment(record, parent, source=source)
    review = create_language_review(record, report, parent, source=source)
    relation = record['relations'][0]
    statement = next(s for s in record['statements'] if s['statement_id'] == relation['statement_id'])
    diagnostic = next(d for d in report['diagnostics'] if d['source_statement_id'] == statement['statement_id'])
    if confirmed:
        review = transition_language_review(review, {'review_sha256': review['review_sha256'],
            'decisions': [{'relation_id': relation['relation_id'], 'source_state': 'confirmed',
                'alignment_state': 'confirmed_error', 'evidence_start': statement['start'],
                'evidence_end': statement['end'], 'quote': statement['text'],
                'candidate_path': diagnostic['candidate_path'], 'reason': 'The explicit rejection condition is missing.'}]},
            record, report, parent, source=source)
    return request, parent, complete, record, report, review, relation['relation_id'], statement


def context(data, **kwargs):
    request, parent, _, record, report, review, identity, _ = data
    return api().build_language_repair_context(parent, record, report, review, identity,
        source=request['natural_language'], original_response={'immutable': 'raw'},
        allowed_paths=[PATH], round_index=1, **kwargs)


def proposal(data, ctx):
    _, _, complete, _, _, _, _, statement = data
    return {'schema_version': 'sylph-tr.layer1-language-repair-patch/1.0',
        'context_sha256': ctx['context_sha256'], 'decision': 'patch', 'reason': 'Restore the rejection condition.',
        'affected_entities': [{'kind': 'fact', 'id': 'fact_local_check_otp_reuse'}],
        'edits': [{'op': 'replace', 'path': PATH,
            'value': complete['structure']['modules']['interaction']['facts'][1]['fields']['predicate'],
            'source_segment_ids': [statement['source_segment_id']],
            'evidence': [{'document_id': statement['source_document_id'], 'start': statement['start'],
                          'end': statement['end'], 'quote': statement['text']}],
            'reason': 'The source requires rejecting a repeat after successful validation.'}]}


def apply(data, patch, ctx):
    request, parent, _, record, report, review, _, _ = data
    return api().apply_language_repair_patch(parent, patch, ctx, record, report, review,
        source=request['natural_language'], original_response={'immutable': 'raw'})


def test_pending_model_suspicion_cannot_create_patch_authority():
    with pytest.raises(ValueError, match='confirmed'):
        context(prepared(confirmed=False))


def test_patch_changes_only_authorized_cell_and_rechecks_full_candidate():
    data = prepared()
    ctx = context(data)
    before = deepcopy(data[1])
    repaired, receipt = apply(data, proposal(data, ctx), ctx)
    assert repaired == data[2]
    assert data[1] == before
    assert receipt['candidate_status'] == 'structurally_valid_requires_source_review'
    assert receipt['inspection']['schema_passed']
    assert receipt['inspection']['consistency_status'] == 'needs_review'
    assert receipt['dependency_impact']['recheck_ids']
    assert receipt['relation_review_sha256'] == data[5]['review_sha256']
    assert receipt['semantic_fidelity_passed'] is False


@pytest.mark.parametrize('mutation', ['delete_operation', 'unrelated_path', 'bad_type', 'wrong_evidence', 'missing_affected'])
def test_atomic_patch_rejects_overreach_invalid_reference_or_incomplete_evidence(mutation):
    data = prepared()
    ctx = context(data)
    patch = proposal(data, ctx)
    if mutation == 'delete_operation':
        patch['edits'][0]['op'] = 'remove'
        patch['edits'][0]['path'] = '/structure/modules/interaction/facts/1'
    elif mutation == 'unrelated_path':
        patch['edits'][0]['path'] = '/structure/modules/participants/facts/0/fields/duties'
    elif mutation == 'bad_type':
        patch['edits'][0]['value'] = {'status': 'specified', 'value': 17, 'question': ''}
    elif mutation == 'wrong_evidence':
        patch['edits'][0]['evidence'][0]['quote'] = 'An invented source sentence.'
    else:
        patch['affected_entities'] = []
    before = deepcopy(data[1])
    with pytest.raises(ValueError, match='language_repair'):
        apply(data, patch, ctx)
    assert data[1] == before


def test_round_limit_and_stale_context_are_rejected_before_editing():
    data = prepared()
    with pytest.raises(ValueError, match='limit'):
        request, parent, _, record, report, review, identity, _ = data
        api().build_language_repair_context(parent, record, report, review, identity,
            source=request['natural_language'], original_response={}, allowed_paths=[PATH], round_index=3)
    ctx = context(data)
    patch = proposal(data, ctx)
    patch['context_sha256'] = '0' * 64
    with pytest.raises(ValueError, match='binding'):
        apply(data, patch, ctx)


def test_information_needed_does_not_change_candidate():
    data = prepared()
    ctx = context(data)
    patch = proposal(data, ctx)
    patch.update(decision='information_needed', edits=[], affected_entities=[], reason='The source does not specify storage.')
    candidate, receipt = apply(data, patch, ctx)
    assert candidate == data[1]
    assert receipt['candidate_status'] == 'information_needed'
    assert receipt['handoff_authorized'] is False


def test_listing_confirmed_citation_without_quoting_it_does_not_authorize_an_edit():
    data = prepared()
    ctx = context(data)
    value = proposal(data, ctx)
    other = next(s for s in data[3]['statements']
                 if s['source_segment_id'] != data[-1]['source_segment_id'])
    value['edits'][0]['source_segment_ids'].append(other['source_segment_id'])
    value['edits'][0]['evidence'] = [{'document_id': other['source_document_id'],
        'start': other['start'], 'end': other['end'], 'quote': other['text']}]
    with pytest.raises(ValueError, match='evidence'):
        apply(data, value, ctx)


def test_explicitly_authorized_relation_addition_is_checked_with_its_fact_edit_atomically():
    data = prepared()
    request, parent, _, record, report, review, identity, statement = data
    ctx = api().build_language_repair_context(parent, record, report, review, identity,
        source=request['natural_language'], original_response={'immutable': 'raw'},
        allowed_paths=[PATH, '/structure/relations/-'], round_index=1)
    patch = proposal(data, ctx)
    patch['affected_entities'].append({'kind': 'relation', 'id': 'relation_reuse_order'})
    patch['edits'].append({**deepcopy(patch['edits'][0]), 'op': 'append', 'path': '/structure/relations/-',
        'value': {'id': 'relation_reuse_order', 'kind': 'before',
            'from_id': 'fact_message_otp', 'to_id': 'fact_local_check_otp_reuse',
            'source': {'kind': 'original_explicit', 'citation_ids': [statement['source_segment_id']]}}})
    candidate, receipt = apply(data, patch, ctx)
    assert candidate['structure']['relations'][-1]['id'] == 'relation_reuse_order'
    assert receipt['scope']['changed_entities'] == [
        {'kind': 'fact', 'id': 'fact_local_check_otp_reuse'},
        {'kind': 'relation', 'id': 'relation_reuse_order'}]
    bad = deepcopy(patch)
    bad['edits'][-1]['value']['to_id'] = 'a_missing_fact'
    before = deepcopy(parent)
    with pytest.raises(ValueError, match='language_repair'):
        apply(data, bad, ctx)
    assert parent == before
