"""A non-RFC, non-OTP source probes the same first-layer repair contract.

The hand-authored projection covers one Sigfox signing clause only. The
conflicting payload descriptions remain unresolved; this is not a gold model.
"""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.requirements.layer1_extraction import (
    compile_anchored_extraction, source_catalog,
)
from sylph_tr.requirements.layer1_source_repair import (
    apply_repair_patch, build_repair_context, inspect_candidate,
)


ROOT = Path(__file__).resolve().parents[2]
SOURCE_FILE = (ROOT / 'benchmark/reproduction/upstream/AutoSM-c0fd243'
               / 'benchmark/sigfox.txt')


def cell(value):
    return {'status': 'specified', 'value': value, 'question': ''}


def source(ids):
    return {'kind': 'original_explicit', 'citation_ids': ids}


def sigfox_signing_case():
    text = SOURCE_FILE.read_text(encoding='utf8').split('*/', 1)[1].strip()
    segments = source_catalog(text, granularity='sentence')['segments']
    sign_segment = next(row for row in segments if 'ltkA' in row['text'])
    alternative_segment = next(row for row in segments
                               if "A's ID" in row['text'])
    sign_ids = [sign_segment['id']]
    objects = [
        {'id': identity, 'kind': kind, 'name': name, 'aliases': [],
         'scope': cell('protocol'), 'source': source(sign_ids)}
        for identity, kind, name in (
            ('role_a', 'role', 'Sigfox server A'),
            ('key_ltk_a', 'key', 'server private signing key ltkA'),
            ('data_ciphertext', 'data', 'asymmetrically encrypted message'),
            ('data_signature', 'data', 'server signature'))]
    operation = {'id': 'fact_sign_notification', 'kind': 'operation',
                 'source': source(sign_ids), 'fields': {
                     'primitive': cell('sign'), 'actor': cell('role_a'),
                     'inputs': cell(['data_ciphertext']),
                     'key': cell('key_ltk_a'),
                     'outputs': cell(['data_signature']),
                     'binds': cell(['data_ciphertext']),
                     'composition': cell('sign(message, ltkA)'),
                     'scope': cell('protocol')}}
    modules = {
        'participants': {'facts': []},
        'cryptography': {'facts': [operation]},
        'initial_trust': {'facts': []},
        'interaction': {'facts': []},
        'state_and_threat': {'state_facts': [], 'threat_facts': []},
        'goals': {'functional_facts': [], 'security_facts': []},
    }
    sections = {name: {'text': '', 'citation_ids': [], 'question': ''}
                for name in modules}
    proposal = {'schema_version': 'sylph-tr.layer1-extraction/2.3',
                'sections': sections,
                'structure': {'schema_version': 'sylph-tr.layer1-structure/1.2',
                              'objects': objects, 'modules': modules,
                              'relations': [], 'logic_groups': [],
                              'statements': [
                                  {'id': 'stmt_sign', 'source': source(sign_ids),
                                   'fact_ids': [operation['id']], 'status': 'mapped',
                                   'note': 'Only the signing clause is projected.'},
                                  {'id': 'stmt_inner_field_alternative',
                                   'source': source([alternative_segment['id']]),
                                   'fact_ids': [], 'status': 'unresolved',
                                   'note': 'The source presents an alternative inner field.'}]}}
    request = {'intent': 'extract_protocol_requirements',
               'natural_language': text, 'protocol_id': 'SigfoxSigningProbe',
               'task_mode': 'model_existing', 'provider': 'deepseek',
               'model': 'deepseek-chat', 'confirm_model_calls': True,
               'outline_format': 'structured_v2_3'}
    return request, proposal


def test_sigfox_wrong_kind_reference_only_allows_cited_key_replacement():
    request, good = sigfox_signing_case()
    compile_anchored_extraction(good, source_text=request['natural_language'])
    bad = deepcopy(good)
    key = bad['structure']['modules']['cryptography']['facts'][0]['fields']['key']
    key['value'] = 'data_ciphertext'
    raw = {'choices': [{'message': {'content': json.dumps(bad)}}]}
    inspected = inspect_candidate(bad, source_text=request['natural_language'])
    path = '/structure/modules/cryptography/facts/0/fields/key'
    assert any(row['code'] == 'reference.kind' and row['path'] == path
               for row in inspected['diagnostics'])
    assert path in inspected['allowed']['cell_paths']
    assert inspected['allowed']['remove_fact_ids'] == []
    context = build_repair_context(request, raw, bad, inspected, round_index=1)
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
             'context_sha256': context['context_sha256'], 'decision': 'patch',
             'reason': 'Use the cited private signing key',
             'edits': [{'op': 'replace_cell', 'path': path,
                        'value': cell('key_ltk_a'),
                        'source_segment_ids': bad['structure']['modules'][
                            'cryptography']['facts'][0]['source']['citation_ids'],
                        'reason': 'The source says A signs with ltkA'}]}
    repaired, receipt = apply_repair_patch(
        bad, patch, context, source_text=request['natural_language'],
        original_response=raw)
    assert repaired['structure']['modules']['cryptography']['facts'][0] == (
        good['structure']['modules']['cryptography']['facts'][0])
    assert repaired['structure']['statements'] == good['structure']['statements']
    assert receipt['candidate_status'] == 'structurally_valid'

    weakened = deepcopy(patch)
    weakened['edits'][0]['value'] = {'status': 'not_stated', 'value': None,
                                    'question': 'Which signing key?'}
    with pytest.raises(ValueError, match='layer1.repair.preservation'):
        apply_repair_patch(bad, weakened, context,
                           source_text=request['natural_language'],
                           original_response=raw)
    with pytest.raises(ValueError, match='layer1.repair.binding'):
        apply_repair_patch(bad, patch, context,
                           source_text=request['natural_language'] + '\nNew requirement.',
                           original_response=raw)


def test_sigfox_multi_edit_boundary_reports_the_failing_second_edit():
    request, good = sigfox_signing_case()
    bad = deepcopy(good)
    operation = bad['structure']['modules']['cryptography']['facts'][0]
    operation['fields']['actor']['value'] = 'data_ciphertext'
    operation['fields']['key']['value'] = 'data_ciphertext'
    raw = {'choices': [{'message': {'content': json.dumps(bad)}}]}
    inspection = inspect_candidate(bad, source_text=request['natural_language'])
    actor_path = '/structure/modules/cryptography/facts/0/fields/actor'
    key_path = '/structure/modules/cryptography/facts/0/fields/key'
    assert {actor_path, key_path} <= set(inspection['allowed']['cell_paths'])
    context = build_repair_context(request, raw, bad, inspection, round_index=1)
    weakened = {'status': 'not_stated', 'value': None,
                'question': 'Which signing key?'}
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
             'context_sha256': context['context_sha256'], 'decision': 'patch',
             'reason': 'Test a valid actor edit followed by an invalid key edit',
             'edits': [
                 {'op': 'replace_cell', 'path': actor_path, 'value': cell('role_a'),
                  'source_segment_ids': operation['source']['citation_ids'],
                  'reason': 'Use the cited actor'},
                 {'op': 'replace_cell', 'path': key_path, 'value': weakened,
                  'source_segment_ids': operation['source']['citation_ids'],
                  'reason': 'Test an unauthorized weakening'},
             ]}
    with pytest.raises(ValueError, match='layer1.repair.preservation') as caught:
        apply_repair_patch(bad, patch, context,
            source_text=request['natural_language'], original_response=raw)
    diagnostic = caught.value.diagnostic
    assert diagnostic['edit_index'] == 1
    assert diagnostic['path'] == key_path
    assert diagnostic['current_value'] == operation['fields']['key']
    assert diagnostic['attempted_value'] == weakened
    assert any(row['id'] == 'key_ltk_a' for row in diagnostic['related_objects'])


@pytest.mark.parametrize('failure,expected_path', [
    ('non_object', '$'), ('stale_context', '/context_sha256'),
    ('wrong_version', '/schema_version'), ('missing_reason', '/reason'),
    ('extra_field', '/unexpected'), ('malformed_edits', '/edits'),
    ('empty_edits', '/edits'),
])
def test_sigfox_top_level_repair_patch_failure_has_bound_diagnostic(
        failure, expected_path):
    request, good = sigfox_signing_case()
    bad = deepcopy(good)
    bad['structure']['modules']['cryptography']['facts'][0]['fields'][
        'key']['value'] = 'data_ciphertext'
    raw = {'choices': [{'message': {'content': json.dumps(bad)}}]}
    inspected = inspect_candidate(bad, source_text=request['natural_language'])
    context = build_repair_context(request, raw, bad, inspected, round_index=1)
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
             'context_sha256': context['context_sha256'], 'decision': 'patch',
             'reason': 'Use the cited signing key',
             'edits': [{'op': 'replace_cell',
                 'path': '/structure/modules/cryptography/facts/0/fields/key',
                 'value': cell('key_ltk_a'),
                 'source_segment_ids': bad['structure']['modules']['cryptography'][
                     'facts'][0]['source']['citation_ids'],
                 'reason': 'A signs with ltkA'}]}
    if failure == 'non_object':
        patch = []
    elif failure == 'stale_context':
        patch['context_sha256'] = 'f' * 64
    elif failure == 'wrong_version':
        patch['schema_version'] = 'unknown'
    elif failure == 'missing_reason':
        del patch['reason']
    elif failure == 'extra_field':
        patch['unexpected'] = True
    elif failure == 'malformed_edits':
        patch['edits'] = None
    else:
        patch['edits'] = []

    with pytest.raises(ValueError, match='layer1.repair.binding') as rejected:
        apply_repair_patch(bad, patch, context,
            source_text=request['natural_language'], original_response=raw)
    diagnostic = rejected.value.diagnostic
    assert diagnostic['code'] == 'layer1.repair.binding'
    assert diagnostic['path'] == expected_path
    assert diagnostic['edit_index'] is None
    assert diagnostic['constraints']
    assert bad['structure']['modules']['cryptography']['facts'][0][
        'fields']['key']['value'] == 'data_ciphertext'
