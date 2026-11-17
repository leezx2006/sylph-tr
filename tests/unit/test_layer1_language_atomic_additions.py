"""Local, source-confirmed permissions permit a connected atomic addition.

The review decisions below are simulated permissions, not independent gold.
"""
from copy import deepcopy

import pytest

from integration.test_layer1_registry_runtime import valid_case
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
from sylph_tr.requirements.layer1_language_review import create_language_review, transition_language_review
from sylph_tr.requirements.layer1_language_repair import build_language_repair_context, apply_language_repair_patch


def cell(value=None, question='The source does not specify this detail.'):
    return {'status': 'specified' if value is not None else 'not_stated',
            'value': value, 'question': '' if value is not None else question}


def prepared(sentence='After successful verification, the server MUST send a receipt message.'):
    request, parent = valid_case()
    source = request['natural_language'] + '\n\n' + sentence
    record = build_language_relation_record(source)
    report = check_language_alignment(record, parent, source=source)
    statement = next(s for s in record['statements'] if 'a receipt message' in s['text'])
    relation = next(r for r in record['relations'] if r['statement_id'] == statement['statement_id'])
    review = create_language_review(record, report, parent, source=source)
    diagnostic = next(d for d in report['diagnostics'] if d['source_statement_id'] == statement['statement_id'])
    review = transition_language_review(review, {'review_sha256': review['review_sha256'], 'decisions': [{
        'relation_id': relation['relation_id'], 'source_state': 'confirmed', 'alignment_state': 'confirmed_error',
        'evidence_start': statement['start'], 'evidence_end': statement['end'], 'quote': statement['text'],
        'candidate_path': diagnostic['candidate_path'], 'reason': 'Synthetic source requirement was not extracted.'}]},
        record, report, parent, source=source)
    citation = {'kind': 'original_explicit', 'citation_ids': [statement['source_segment_id']]}
    values = [
        ('/structure/objects/-', 'object', 'role_receipt_server', 'role', {
            'id': 'role_receipt_server', 'kind': 'role', 'name': 'server', 'aliases': [],
            'scope': cell(), 'source': citation}),
        ('/structure/objects/-', 'object', 'message_receipt', 'message', {
            'id': 'message_receipt', 'kind': 'message', 'name': 'receipt message', 'aliases': [],
            'scope': cell(), 'source': citation}),
        ('/structure/modules/interaction/facts/-', 'fact', 'fact_receipt_check', 'local_check', {
            'id': 'fact_receipt_check', 'kind': 'local_check', 'source': citation,
            'fields': {'actor': cell(), 'inputs': cell(), 'predicate': cell('verification succeeds'),
                'on_success': cell(), 'on_failure': cell(), 'scope': cell()}}),
        ('/structure/modules/interaction/facts/-', 'fact', 'fact_receipt_send', 'message', {
            'id': 'fact_receipt_send', 'kind': 'message', 'source': citation,
            'fields': {'message': cell('message_receipt'), 'sender': cell('role_receipt_server'),
                'receiver': cell(), 'contents': cell(), 'checks': cell(['fact_receipt_check']),
                'on_success': cell(), 'on_failure': cell(), 'repeat_condition': cell(), 'scope': cell()}}),
        ('/structure/statements/-', 'statement', 'statement_receipt', 'statement', {
            'id': 'statement_receipt', 'source': citation, 'fact_ids': ['fact_receipt_check', 'fact_receipt_send'],
            'status': 'mapped', 'note': 'Preserve verification success as a prerequisite.'}),
        ('/structure/relations/-', 'relation', 'relation_receipt_order', 'before', {
            'id': 'relation_receipt_order', 'kind': 'before', 'from_id': 'fact_receipt_check',
            'to_id': 'fact_receipt_send', 'source': citation}),
    ]
    permissions = [{'path': p, 'kind': k, 'id': i, 'entity_type': t,
        'source_segment_ids': [statement['source_segment_id']],
        'reason': 'Local permission for this source-supported entity.'} for p, k, i, t, _ in values]
    return source, parent, record, report, review, relation['relation_id'], statement, values, permissions


def context(data):
    source, parent, record, report, review, identity, _, values, permissions = data
    return build_language_repair_context(parent, record, report, review, identity,
        source=source, original_response={'fixture': 'immutable'}, round_index=1,
        allowed_paths=sorted({p for p, *_ in values}), addition_permissions=permissions)


def patch(data, ctx):
    *_, statement, values, _ = data
    return {'schema_version': 'sylph-tr.layer1-language-repair-patch/1.0',
        'context_sha256': ctx['context_sha256'], 'decision': 'patch', 'reason': 'Restore the omitted requirement.',
        'affected_entities': [{'kind': k, 'id': i} for _, k, i, _, _ in values],
        'edits': [{'op': 'append', 'path': p, 'value': deepcopy(v),
            'source_segment_ids': [statement['source_segment_id']], 'reason': 'Restore the source statement.',
            'evidence': [{'document_id': statement['source_document_id'], 'start': statement['start'],
                'end': statement['end'], 'quote': statement['text']}]} for p, _, _, _, v in values]}


def apply(data, value, ctx):
    source, parent, record, report, review, *_ = data
    return apply_language_repair_patch(parent, value, ctx, record, report, review,
        source=source, original_response={'fixture': 'immutable'})


def test_unmapped_source_can_receive_objects_facts_statement_and_relation_atomically():
    data = prepared()
    ctx = context(data)
    before = deepcopy(data[1])
    child, receipt = apply(data, patch(data, ctx), ctx)
    assert data[1] == before
    assert {o['id'] for o in child['structure']['objects']} - {o['id'] for o in before['structure']['objects']} == {
        'role_receipt_server', 'message_receipt'}
    assert child['structure']['statements'][-1]['fact_ids'] == ['fact_receipt_check', 'fact_receipt_send']
    assert receipt['inspection']['schema_passed']
    assert not receipt['inspection']['deterministic_diagnostics']
    assert receipt['semantic_fidelity_passed'] is False
    assert receipt['handoff_authorized'] is False


@pytest.mark.parametrize('mutation', ['wrong_type', 'undeclared', 'duplicate_id', 'missing_affected', 'isolated'])
def test_atomic_addition_rejects_unauthorized_types_incomplete_references_and_isolated_entities(mutation):
    data = prepared()
    if mutation == 'isolated':
        unused = deepcopy(data[-1][0])
        unused.update(id='role_unrelated_server')
        data[-1].append(unused)
        data[-2].append(('/structure/objects/-', 'object', unused['id'], 'role', {
            **deepcopy(data[-2][0][-1]), 'id': unused['id']}))
    ctx = context(data)
    value = patch(data, ctx)
    if mutation == 'wrong_type':
        value['edits'][1]['value']['kind'] = 'key'
    elif mutation == 'undeclared':
        value['edits'][3]['value']['fields']['sender']['value'] = 'role_absent'
    elif mutation == 'duplicate_id':
        value['edits'][1]['value']['id'] = 'role_receipt_server'
    elif mutation == 'missing_affected':
        value['affected_entities'].pop()
    before = deepcopy(data[1])
    with pytest.raises(ValueError, match='language_repair|language_revision'):
        apply(data, value, ctx)
    assert data[1] == before


def test_collection_path_alone_does_not_authorize_new_objects_or_facts():
    data = prepared()
    source, parent, record, report, review, identity, *_ = data
    with pytest.raises(ValueError, match='permission|scope'):
        build_language_repair_context(parent, record, report, review, identity,
            source=source, original_response={}, round_index=1, allowed_paths=['/structure/objects/-'])


@pytest.mark.parametrize('permissions', [{}, '', [{'invalid': 'permission'}]])
def test_malformed_local_addition_permission_is_rejected_before_generation(permissions):
    data = prepared()
    source, parent, record, report, review, identity, *_ = data
    with pytest.raises(ValueError, match='scope'):
        build_language_repair_context(parent, record, report, review, identity,
            source=source, original_response={}, round_index=1,
            allowed_paths=['/structure/relations/-'], addition_permissions=permissions)


def test_unhashable_entity_type_returns_a_scope_diagnostic_instead_of_crashing():
    data = prepared()
    data[-1][0]['entity_type'] = {'model': 'role'}
    with pytest.raises(ValueError, match='scope'):
        context(data)


@pytest.mark.parametrize('invalid_statement', [False, True])
def test_atomic_addition_preserves_source_alternatives_and_validates_logic_group_references(invalid_statement):
    data = prepared('After successful verification, the server MUST send either a receipt message or an error message.')
    statement = data[6]
    citation = deepcopy(data[7][0][-1]['source'])
    additions = [
        ('/structure/objects/-', 'object', 'message_error', 'message', {
            'id': 'message_error', 'kind': 'message', 'name': 'error message', 'aliases': [],
            'scope': cell(), 'source': citation}),
        ('/structure/logic_groups/-', 'logic_group', 'logic_receipt_alternatives', 'at_least_one', {
            'id': 'logic_receipt_alternatives', 'operator': 'at_least_one',
            'alternatives': [{'id': 'alternative_receipt', 'text': 'a receipt message', 'object_ids': ['message_receipt']},
                             {'id': 'alternative_error', 'text': 'an error message', 'object_ids': ['message_error']}],
            'statement_ids': ['statement_receipt'], 'source': citation})]
    data[7].extend(additions)
    data[8].extend({'path': path, 'kind': kind, 'id': identity, 'entity_type': entity_type,
        'source_segment_ids': [statement['source_segment_id']], 'reason': 'Preserve the stated alternatives.'}
        for path, kind, identity, entity_type, _ in additions)
    ctx = context(data)
    value = patch(data, ctx)
    if invalid_statement:
        value['edits'][-1]['value']['statement_ids'] = ['statement_missing']
        with pytest.raises(ValueError, match='language_repair'):
            apply(data, value, ctx)
    else:
        child, receipt = apply(data, value, ctx)
        group = child['structure']['logic_groups'][-1]
        assert group['operator'] == 'at_least_one'
        assert [alt['object_ids'] for alt in group['alternatives']] == [['message_receipt'], ['message_error']]
        assert not receipt['inspection']['deterministic_diagnostics']
