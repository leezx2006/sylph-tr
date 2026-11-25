"""Source scope proposals with literal expectations; no independent gold claims."""

from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
from sylph_tr.requirements.layer1_language_relations import (
    build_language_relation_record, validate_language_relation_record,
)
from sylph_tr.requirements.layer1_language_review import create_language_review
from sylph_tr.requirements.layer1_source_versions import (
    append_source_document, create_source_version,
)


def _of_kind(record, kind):
    return [row for row in record.get('context_bindings', []) if row['kind'] == kind]


def test_subject_quantifier_has_exact_domain_and_predicate_without_session_invention():
    source = 'If A, each server MUST reject B.'
    record = build_language_relation_record(source)
    bindings = _of_kind(record, 'quantifier')
    assert len(bindings) == 1
    binding = bindings[0]
    assert binding['marker_span'] == {'start': 6, 'end': 10, 'text': 'each'}
    assert binding['fields']['domain_span'] == {'start': 11, 'end': 17, 'text': 'server'}
    assert binding['fields']['predicate_span'] == {'start': 23, 'end': 31, 'text': 'reject B'}
    assert binding['fields']['resolution'] == 'proposed'
    assert binding['review_state'] == 'pending_review'
    assert binding['fields']['object_id'] == 'unknown'
    assert record['handoff_authorized'] is False


def test_unique_secret_is_quantified_over_the_stated_prover_not_every_session():
    source = 'Each prover has a unique secret.'
    bindings = _of_kind(build_language_relation_record(source), 'quantifier')
    assert len(bindings) == 1
    assert bindings[0]['fields']['domain_span']['text'] == 'prover'
    assert bindings[0]['fields']['predicate_span']['text'] == 'has a unique secret'


def test_coordinated_quantifier_domain_is_retained_as_unknown():
    source = 'Each server and client MUST reject B.'
    binding = _of_kind(build_language_relation_record(source), 'quantifier')[0]
    assert binding['fields']['resolution'] == 'unknown'
    assert binding['fields']['domain_span'] is None
    assert binding['fields']['predicate_span'] is None
    assert binding['scope_span']['text'] == source[:-1]


def test_parent_list_binding_keeps_parent_condition_and_child_exception_separate():
    source = ('If A, the server MUST perform these checks:\n\n'
              '- Verify the signature unless B.\n\n- Check the nonce.')
    record = build_language_relation_record(source)
    parent, child, second = record['statements']
    bindings = _of_kind(record, 'parent_scope')
    assert [b['statement_id'] for b in bindings] == [child['statement_id'], second['statement_id']]
    first = bindings[0]
    assert first['antecedent_statement_ids'] == [parent['statement_id']]
    assert first['fields']['parent_requirement_ids'] == [record['requirements'][0]['requirement_id']]
    assert first['fields']['parent_relation_ids'] == [record['relations'][0]['relation_id']]
    assert first['fields']['inheritance'] == 'unknown'
    assert first['fields']['actor'] == 'unknown'
    assert any(r['type'] == 'exception' and r['statement_id'] == child['statement_id']
               for r in record['relations'])


def test_anaphora_records_source_antecedent_candidates_without_confirming_identity():
    source = ('The server MUST perform these checks:\n\n- Verify the signature.\n\n'
              '- Check the nonce.\n\nThese checks may be performed in any order.')
    record = build_language_relation_record(source)
    binding = next(b for b in _of_kind(record, 'anaphora') if b['marker_span']['text'] == 'These checks')
    assert binding['antecedent_statement_ids'] == [s['statement_id'] for s in record['statements'][:3]]
    assert binding['fields']['resolution'] == 'unknown'
    assert not record['relations']  # textual list order cannot introduce BEFORE


def test_anaphora_does_not_reuse_a_previous_document_as_its_antecedent():
    version = create_source_version('The server verifies these checks.')
    version = append_source_document(version, document_id='extra', source_kind='original_addendum',
        text='These checks may run in any order.', parent_candidate_sha256='a' * 64)
    record = build_language_relation_record(version)
    binding = next(b for b in _of_kind(record, 'anaphora')
                   if b['statement_id'] == record['statements'][1]['statement_id'])
    assert binding['antecedent_statement_ids'] == []
    assert binding['fields']['resolution'] == 'unknown'


@pytest.mark.parametrize('source, target_kind, scope', [
    ('The server MUST NOT accept B.', 'event', 'accept B'),
    ('The server is not REQUIRED to accept B.', 'obligation', 'to accept B'),
    ('Unless A or B, the server MUST reject C.', 'condition', 'A or B'),
])
def test_negation_binding_distinguishes_action_obligation_and_condition(source, target_kind, scope):
    record = build_language_relation_record(source)
    bindings = _of_kind(record, 'negation')
    assert len(bindings) == 1
    assert bindings[0]['fields']['target_kind'] == target_kind
    assert bindings[0]['scope_span']['text'] == scope
    if target_kind == 'obligation':
        assert record['requirements'][0]['requirement_kind'] == 'unknown'


def test_new_scope_bindings_are_visible_to_alignment_and_local_review():
    source = 'Each prover has a unique secret.'
    record = build_language_relation_record(source)
    candidate = {'structure': {'statements': [], 'modules': {}}}
    report = check_language_alignment(record, candidate, source=source)
    assert report['diagnostics'][0]['source_context_bindings']
    binding_id = record['context_bindings'][0]['binding_id']
    assert binding_id in report['mappings'][0]['relation_ids']
    review = create_language_review(record, report, candidate, source=source)
    assert any(f['relation_id'] == binding_id and f['source_state'] == 'pending_review'
               for f in review['findings'])


def test_scope_record_uses_a_new_contract_and_rejects_forged_binding():
    source = 'Each prover has a unique secret.'
    record = build_language_relation_record(source)
    assert record['schema_version'] == 'sylph-tr.layer1-language-relations/1.1'
    schema_path = Path(__file__).resolve().parents[2] / 'docs/contracts/layer1-language-relations-1.1.schema.json'
    assert validate_json_schema(record, json.loads(schema_path.read_text(encoding='utf-8')))['passed']
    altered = deepcopy(record)
    altered['context_bindings'][0]['fields']['domain_span']['text'] = 'session'
    with pytest.raises(ValueError, match='binding'):
        validate_language_relation_record(altered, source)


@pytest.mark.parametrize('first, second', [
    ('1. Verify the signature.', '2. Check the nonce.'),
    ('- Verify the signature.', '- Check the nonce.'),
])
def test_list_without_blank_lines_keeps_child_scopes_in_the_existing_source_catalog(first, second):
    from sylph_tr.requirements.layer1_extraction import source_catalog
    source = f'The server MUST perform these checks:\n{first}\n{second}'
    catalog = source_catalog(source, granularity='sentence')
    record = build_language_relation_record(source)
    assert len(record['statements']) == 3
    parent, child1, child2 = record['statements']
    assert [s['layout_kind'] for s in record['statements']] == ['prose', 'list_item', 'list_item']
    assert child1['parent_statement_id'] == child2['parent_statement_id'] == parent['statement_id']
    assert len(_of_kind(record, 'parent_scope')) == 2
    catalog_ids = {s['id'] for s in catalog['segments']}
    assert {s['source_segment_id'] for s in record['statements']} == catalog_ids
    assert ''.join(s['text'] for s in record['statements']) == source
    for statement in record['statements']:
        assert source[statement['start']:statement['end']] == statement['text']


def test_nested_list_uses_the_nearest_parent_and_restores_outer_scope_for_a_sibling():
    source = ('The server MUST perform these checks:\n'
              '- Verify the following:\n  - Check the signature.\n- Check the nonce.')
    record = build_language_relation_record(source)
    assert len(record['statements']) == 4
    parent, inner, child, sibling = record['statements']
    assert inner['parent_statement_id'] == parent['statement_id']
    assert child['parent_statement_id'] == inner['statement_id']
    assert sibling['parent_statement_id'] == parent['statement_id']


def test_unless_not_keeps_the_two_distinct_negation_markers():
    source = 'Unless not A, the server MUST reject B.'
    bindings = _of_kind(build_language_relation_record(source), 'negation')
    assert [b['marker_span']['text'] for b in bindings] == ['Unless', 'not']
    assert [b['scope_span']['text'] for b in bindings] == ['not A', 'A']
    for binding in bindings:
        marker = binding['marker_span']
        assert source[marker['start']:marker['end']] == marker['text']
