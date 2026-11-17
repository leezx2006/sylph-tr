"""Source-cited cross-sentence references and atomic mapping corrections."""
from copy import deepcopy
import json
from pathlib import Path
import pytest
from sylph_tr.requirements.layer1_source_repair import inspect_candidate, build_repair_context, apply_repair_patch

SOURCE = ('Alice owns a signing key SK.\n\n'
          'Alice signs nonce N using this key to produce signature SIG.\n\n'
          'Alice checks that SIG is present before sending it.')
KEY_PATH = '/structure/modules/cryptography/facts/0/fields/key'


def case(name):
    candidate = json.loads((Path(__file__).parents[1] / 'fixtures/layer1_repair_v23/signed_nonce_audit.json').read_text())[name]
    request = {'intent': 'extract_protocol_requirements', 'natural_language': SOURCE,
               'protocol_id': 'AuditSignedNonce', 'task_mode': 'model_existing', 'provider': 'deepseek',
               'model': 'deepseek-chat', 'confirm_model_calls': True, 'outline_format': 'structured_v2_3'}
    return request, candidate


def prepare(name):
    request, candidate = case(name)
    report = inspect_candidate(candidate, source_text=SOURCE)
    return candidate, build_repair_context(request, {}, candidate, report, round_index=1)


def key_edit(cross=False):
    return {'op': 'replace_cell', 'path': KEY_PATH,
            'value': {'status': 'specified', 'value': 'key_sk', 'question': ''},
            'source_segment_ids': ['source_0002', 'source_0001'] if cross else ['source_0002'],
            'reason': 'This key refers to SK introduced in the previous sentence.'}


def apply(candidate, context, edits):
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.1', 'context_sha256': context['context_sha256'],
             'decision': 'patch', 'reason': 'Correct the source-bound references.', 'edits': edits}
    return apply_repair_patch(candidate, patch, context, source_text=SOURCE, original_response={})


def entity_edit(context, path, value, ids, identity):
    return {'op': 'replace_entity_field', 'path': path, 'value': value, 'source_segment_ids': ids,
            'affected_reference_ids': sorted({e['owner'] for e in context['dependency_graph']['edges'] if e['target'] == identity}),
            'reason': 'Use the existing entity representing the cited behavior.'}


def test_cross_sentence_key_evidence_reaches_patch_without_changing_sources():
    candidate, context = prepare('wrong_kind_cross_sentence_key')
    assert KEY_PATH in context['allowed']['cell_paths']
    assert {'source_0001', 'source_0002'} <= {s['id'] for s in context['source_segments']}
    repaired, receipt = apply(candidate, context, [key_edit(cross=True)])
    assert repaired['structure']['modules']['cryptography']['facts'][0]['fields']['key']['value'] == 'key_sk'
    assert receipt['candidate_status'] == 'structurally_valid'
    assert repaired['structure']['modules']['cryptography']['facts'][0]['source'] == candidate['structure']['modules']['cryptography']['facts'][0]['source']
    assert not receipt['semantic_fidelity_passed']


@pytest.mark.parametrize('name,path,value,ids,identity', [
    ('missing_key_and_statement_mapping', '/structure/statements/1/fact_ids', ['fact_sign'], ['source_0002'], 'statement_sign'),
    ('missing_key_and_relation_typo', '/structure/relations/0/to_id', 'fact_check', ['source_0003'], 'relation_order'),
])
def test_mapping_and_key_errors_can_be_repaired_atomically(name, path, value, ids, identity):
    candidate, context = prepare(name)
    assert path in context['allowed']['entity_paths']
    parent = deepcopy(candidate)
    repaired, receipt = apply(candidate, context, [key_edit(), entity_edit(context, path, value, ids, identity)])
    assert receipt['candidate_status'] == 'structurally_valid'
    assert candidate == parent
    assert not receipt['semantic_fidelity_passed']
    bad = [] if isinstance(value, list) else 'role_alice'
    with pytest.raises(ValueError):
        apply(candidate, context, [key_edit(), entity_edit(context, path, bad, ids, identity)])


def test_statement_mapping_cannot_erase_existing_valid_fact_or_use_unrelated_source():
    candidate, context = prepare('missing_key_and_statement_mapping')
    with pytest.raises(ValueError, match='source|preservation'):
        apply(candidate, context, [key_edit(), entity_edit(context, '/structure/statements/1/fact_ids',
              ['fact_check'], ['source_0002'], 'statement_sign')])
