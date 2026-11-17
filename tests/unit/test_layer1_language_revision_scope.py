"""A confirmed source relation cannot authorize unrelated candidate deletion."""
from copy import deepcopy

import pytest

from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_language_review import (
    create_language_review, transition_language_review,
)
from sylph_tr.requirements.layer1_language_revision import require_language_revision_scope


SOURCE = 'If A, the server MUST reject B.\n\nThe client sends C.'


def _candidate():
    sections = {name: {'text': '', 'citation_ids': [], 'question': ''}
                for name in ('participants', 'cryptography', 'initial_trust',
                             'interaction', 'state_and_threat', 'goals')}
    return {'schema_version': 'sylph-tr.layer1-extraction/2.3', 'sections': sections,
        'structure': {'schema_version': 'sylph-tr.layer1-structure/1.2',
            'objects': [], 'modules': {
                'participants': {'facts': []}, 'cryptography': {'facts': []},
                'initial_trust': {'facts': []}, 'interaction': {'facts': []},
                'state_and_threat': {'state_facts': [], 'threat_facts': []},
                'goals': {'functional_facts': [], 'security_facts': []},
            }, 'relations': [], 'logic_groups': [], 'statements': [
                {'id': 's_first', 'source': {'citation_ids': ['source_0001']},
                 'fact_ids': [], 'status': 'unmapped', 'note': 'First statement.'},
                {'id': 's_other', 'source': {'citation_ids': ['source_0002']},
                 'fact_ids': [], 'status': 'unmapped', 'note': 'Second statement.'},
            ]}}


def _review(parent):
    record = build_language_relation_record(SOURCE)
    report = check_language_alignment(record, parent, source=SOURCE)
    review = create_language_review(record, report, parent, source=SOURCE)
    statement = record['statements'][0]
    relation_id = record['relations'][0]['relation_id']
    payload = {'review_sha256': review['review_sha256'], 'decisions': [{
        'relation_id': relation_id, 'source_state': 'confirmed',
        'alignment_state': 'confirmed_error', 'evidence_start': statement['start'],
        'evidence_end': statement['end'], 'quote': statement['text'],
        'candidate_path': '/structure/statements/0/status',
        'reason': 'The conditional requirement is not mapped.'}]}
    review = transition_language_review(review, payload, record, report, parent,
                                        source=SOURCE)
    return record, report, review, relation_id


def test_confirmed_relation_allows_only_its_cited_statement_change():
    parent = _candidate()
    record, report, review, relation_id = _review(parent)
    revised = deepcopy(parent)
    revised['structure']['statements'][0]['note'] = 'Condition retained for review.'
    evidence = [{'kind': 'statement', 'id': 's_first',
                 'source_segment_ids': ['source_0001'], 'reason': 'Restore condition.'}]
    scope = require_language_revision_scope(parent, revised, evidence, record, report,
                                            review, relation_id, source=SOURCE)
    assert scope['changed_entities'] == [{'kind': 'statement', 'id': 's_first'}]
    assert scope['relation_review_sha256'] == review['review_sha256']
    assert scope['candidate_sha256']


def test_confirmed_relation_does_not_authorize_unrelated_statement_change():
    parent = _candidate()
    record, report, review, relation_id = _review(parent)
    revised = deepcopy(parent)
    revised['structure']['statements'][1]['note'] = 'Unrelated edit.'
    evidence = [{'kind': 'statement', 'id': 's_other',
                 'source_segment_ids': ['source_0002'], 'reason': 'Not related.'}]
    with pytest.raises(ValueError, match='scope'):
        require_language_revision_scope(parent, revised, evidence, record, report,
                                        review, relation_id, source=SOURCE)


def test_confirmed_relation_cannot_delete_a_fact():
    parent = _candidate()
    fact = {'id': 'fact_other', 'source': {'citation_ids': ['source_0002']},
            'kind': 'message', 'fields': {}}
    parent['structure']['modules']['interaction']['facts'].append(fact)
    record, report, review, relation_id = _review(parent)
    revised = deepcopy(parent)
    revised['structure']['modules']['interaction']['facts'].clear()
    evidence = [{'kind': 'fact', 'id': 'fact_other',
                 'source_segment_ids': ['source_0002'], 'reason': 'Delete operation.'}]
    with pytest.raises(ValueError, match='scope'):
        require_language_revision_scope(parent, revised, evidence, record, report,
                                        review, relation_id, source=SOURCE)


def test_confirmed_relation_can_revise_a_cited_fact_in_unmapped_statement():
    parent = _candidate()
    parent['structure']['statements'][0]['fact_ids'] = ['fact_first']
    parent['structure']['modules']['interaction']['facts'].append({
        'id': 'fact_first', 'source': {'citation_ids': ['source_0001']},
        'kind': 'message', 'fields': {'predicate': 'unknown'}})
    record, report, review, relation_id = _review(parent)
    assert report['mappings'][0]['candidate_fact_ids'] == ['fact_first']
    revised = deepcopy(parent)
    revised['structure']['modules']['interaction']['facts'][0]['fields']['predicate'] = 'reject'
    evidence = [{'kind': 'fact', 'id': 'fact_first',
                 'source_segment_ids': ['source_0001'], 'reason': 'Restore rejection.'}]
    scope = require_language_revision_scope(parent, revised, evidence, record, report,
                                            review, relation_id, source=SOURCE)
    assert scope['changed_entities'] == [{'kind': 'fact', 'id': 'fact_first'}]


def test_unconfirmed_relation_cannot_authorize_revision():
    parent = _candidate()
    record = build_language_relation_record(SOURCE)
    report = check_language_alignment(record, parent, source=SOURCE)
    review = create_language_review(record, report, parent, source=SOURCE)
    revised = deepcopy(parent)
    revised['structure']['statements'][0]['note'] = 'Changed.'
    evidence = [{'kind': 'statement', 'id': 's_first',
                 'source_segment_ids': ['source_0001'], 'reason': 'Claimed correction.'}]
    with pytest.raises(ValueError, match='confirmed'):
        require_language_revision_scope(parent, revised, evidence, record, report,
            review, record['relations'][0]['relation_id'], source=SOURCE)


def test_source_citation_alone_does_not_authorize_an_isolated_new_object():
    parent = _candidate()
    record, report, review, relation_id = _review(parent)
    revised = deepcopy(parent)
    revised['structure']['objects'].append({'id': 'unconnected_server', 'kind': 'role',
        'name': 'server', 'aliases': [],
        'scope': {'status': 'not_stated', 'value': None, 'question': 'Unknown scope.'},
        'source': {'citation_ids': ['source_0001']}})
    evidence = [{'kind': 'object', 'id': 'unconnected_server',
                 'source_segment_ids': ['source_0001'], 'reason': 'It is cited, but has no mapping.'}]
    with pytest.raises(ValueError, match='connect'):
        require_language_revision_scope(parent, revised, evidence, record, report,
                                        review, relation_id, source=SOURCE)
