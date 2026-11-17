"""The model chooses facts; only the host locates uniquely quoted source text."""
from copy import deepcopy
import importlib
import importlib.util
import json

import pytest

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.requirements.requirement_outline import build_outline
from unit.test_layer1_outline import payload


def api():
    name = 'sylph_tr.requirements.layer1_extraction'
    assert importlib.util.find_spec(name), 'missing source-citation extraction transport'
    return importlib.import_module(name)


def sample():
    # Unicode code-point offset of Alice is 3; UTF-16 and UTF-8 differ.
    source = '🗝️ Alice signs. Bob receives.'
    value = {'schema_version': 'sylph-tr.layer1-extraction/1.0',
        'citations': [{'id': 'quote_sign', 'quote': 'Alice signs.'}],
        'sections': {m: {'text': 'Alice signs.' if m == 'participants' else '',
                        'citation_ids': ['quote_sign'] if m == 'participants' else [],
                        'question': '' if m == 'participants' else 'Not stated.'}
                     for m in ('participants', 'cryptography', 'initial_trust', 'interaction', 'state_and_threat', 'goals')},
        'structure': {'schema_version': 'sylph-tr.layer1-structure/1.0',
            'objects': [{'id': 'alice', 'kind': 'role', 'name': 'Alice', 'aliases': [],
                'scope': {'status': 'not_stated', 'value': None, 'question': 'Which instance?'},
                'source': {'kind': 'original_explicit', 'citation_ids': ['quote_sign']}}],
            'modules': {m: {b: [] for b in bs} for m, bs in {
                'participants':['facts'], 'cryptography':['facts'], 'initial_trust':['facts'], 'interaction':['facts'],
                'state_and_threat':['state_facts','threat_facts'], 'goals':['functional_facts','security_facts']}.items()},
            'relations': [], 'statements': [{'id': 's_sign', 'source': {'kind': 'original_explicit', 'citation_ids': ['quote_sign']},
                'fact_ids': [], 'status': 'unmapped', 'note': 'No structured fact claims completeness.'}]}}
    return source, value


def test_host_locates_unique_unicode_quote_without_editing_the_proposal():
    source, value = sample(); before = deepcopy(value)
    compiled, receipt = api().compile_extraction(value, source_text=source)
    draft = build_outline(payload(natural_language=source), compiled)
    span = draft['structure']['objects'][0]['source']['spans'][0]
    assert span == {'start':3,'end':15,'quote':'Alice signs.'}
    assert draft['sections']['participants']['source_spans'] == [span]
    assert draft['structure']['objects'][0]['scope']['status'] == 'not_stated'
    assert draft['structure']['statements'][0]['status'] == 'unmapped'
    assert not draft['accepted'] and not draft['semantic_fidelity_passed']
    assert receipt['source_sha256'] and receipt['raw_proposal_sha256'] and receipt['canonical_proposal_sha256']
    assert receipt['semantic_fidelity_passed'] is False
    assert value == before


@pytest.mark.parametrize('source,quote,reason', [
    ('Alice signs. Alice signs.', 'Alice signs.', 'ambiguous'),
    ('Alice signs.', 'Alice verifies.', 'missing'),
    ('aaaa', 'aa', 'ambiguous'),
    ('Alice\n signs.', 'Alice signs.', 'missing'),
])
def test_host_does_not_guess_occurrence_or_normalize_source(source, quote, reason):
    _, value = sample(); value['citations'][0]['quote'] = quote
    with pytest.raises(ValueError, match='citation.' + reason):
        api().compile_extraction(value, source_text=source)


@pytest.mark.parametrize('change', ['duplicate_id', 'missing_reference', 'forged_offset', 'supplement', 'unknown_field', 'empty_quote'])
def test_bad_citation_contract_cannot_create_a_confirmable_draft(change):
    source, value = sample()
    if change == 'duplicate_id': value['citations'].append(deepcopy(value['citations'][0]))
    elif change == 'missing_reference': value['structure']['objects'][0]['source']['citation_ids'] = ['absent']
    elif change == 'forged_offset': value['citations'][0]['start'] = 999
    elif change == 'supplement': value['structure']['objects'][0]['source']['kind'] = 'user_supplement'
    elif change == 'unknown_field': value['hidden_goal'] = 'accept'
    else: value['citations'][0]['quote'] = ''
    with pytest.raises(ValueError, match='extraction'):
        api().compile_extraction(value, source_text=source)


def test_declared_same_names_remain_distinct_and_unresolved_ids_are_not_remapped():
    source, value = sample()
    value['structure']['objects'].append({**deepcopy(value['structure']['objects'][0]), 'id':'alice_other'})
    unknown = {'status':'not_stated','value':None,'question':'Not given.'}
    value['structure']['modules']['participants']['facts'] = [{'id':'actor_fact','kind':'participant',
        'fields': {'role':{'status':'specified','value':'Alice','question':''}, 'duties':deepcopy(unknown),
                   'identity':deepcopy(unknown),'instance_scope':deepcopy(unknown)},
        'source':{'kind':'model_interpretation','citation_ids':['quote_sign']}}]
    compiled, _ = api().compile_extraction(value, source_text=source)
    draft = build_outline(payload(natural_language=source), compiled)
    assert len(draft['structure']['objects']) == 2
    assert draft['structure']['modules']['participants']['facts'][0]['fields']['role']['value'] == 'Alice'
    assert any(d['code']=='reference.missing' for d in draft['consistency']['diagnostics'])
    assert compiled['structure']['modules']['participants']['facts'][0]['source']['kind'] == 'model_interpretation'


def test_transport_schema_constrains_the_actual_source_contract_and_survives_codex_wrapping():
    from sylph_tr.runtime.providers.codex_cli_provider import codex_output_schema
    source, value = sample(); schema = api().extraction_schema()
    assert validate_json_schema(value, schema)['passed']
    assert validate_json_schema({'result':value}, codex_output_schema(schema))['passed']
    bad = deepcopy(value); bad['structure']['objects'][0]['scope']['value'] = 'invented_scope'
    assert not validate_json_schema(bad, schema)['passed']
    assert not validate_json_schema({'result':bad}, codex_output_schema(schema))['passed']
    # Bound prompt transport size; schema reuse must not erase field validation.
    assert len(json.dumps(schema)) < 24000


def anchored_sample():
    source, value = sample()
    value['schema_version'] = 'sylph-tr.layer1-extraction/2.0'
    value.pop('citations')
    value['sections']['participants']['citation_ids'] = ['source_0001']
    value['structure']['objects'][0]['source']['citation_ids'] = ['source_0001']
    value['structure']['statements'][0]['source']['citation_ids'] = ['source_0001']
    return source, value


def test_anchored_extraction_v21_can_place_network_key_in_interaction_only():
    from sylph_tr.requirements.layer1_schema import FIELDS

    source, value = anchored_sample()
    value['schema_version'] = 'sylph-tr.layer1-extraction/2.1'
    value['structure']['schema_version'] = 'sylph-tr.layer1-structure/1.1'
    value['structure']['objects'].append({
        'id': 'proof_key', 'kind': 'key', 'name': 'proof key', 'aliases': [],
        'scope': {'status': 'not_stated', 'value': None, 'question': 'Scope not stated.'},
        'source': {'kind': 'model_interpretation', 'citation_ids': ['source_0001']},
    })
    cells = {field: {'status': 'not_stated', 'value': None, 'question': 'Not stated.'}
             for field in FIELDS['key']}
    cells['key'] = {'status': 'specified', 'value': 'proof_key', 'question': ''}
    cells['acquisition'] = {'status': 'specified', 'value': 'network', 'question': ''}
    cells['trust_basis'] = {'status': 'not_applicable', 'value': None, 'question': ''}
    value['structure']['modules']['interaction']['facts'].append({
        'id': 'observed_proof_key', 'kind': 'key', 'fields': cells,
        'source': {'kind': 'model_interpretation', 'citation_ids': ['source_0001']},
    })
    value['structure']['statements'][0]['fact_ids'] = ['observed_proof_key']
    compiled, receipt = api().compile_anchored_extraction(value, source_text=source)
    assert compiled['structure']['modules']['interaction']['facts'][0]['id'] == 'observed_proof_key'
    assert receipt['semantic_fidelity_passed'] is False
    value['schema_version'] = 'sylph-tr.layer1-extraction/2.0'
    with pytest.raises(ValueError, match='extraction.schema'):
        api().compile_anchored_extraction(value, source_text=source)


def test_anchored_extraction_points_to_invalid_value_id_inside_state_fact():
    from sylph_tr.requirements.layer1_schema import FIELDS

    source, value = anchored_sample()
    value['schema_version'] = 'sylph-tr.layer1-extraction/2.1'
    value['structure']['schema_version'] = 'sylph-tr.layer1-structure/1.1'
    value['structure']['objects'].append({
        'id': 'seen_jti', 'kind': 'state', 'name': 'seen jti', 'aliases': [],
        'scope': {'status': 'not_stated', 'value': None, 'question': 'Scope not stated.'},
        'source': {'kind': 'original_explicit', 'citation_ids': ['source_0001']},
    })
    cells = {field: {'status': 'not_stated', 'value': None, 'question': 'Not stated.'}
             for field in FIELDS['state']}
    cells['state'] = {'status': 'specified', 'value': 'seen_jti', 'question': ''}
    cells['contents'] = {'status': 'specified', 'value': ['jti values'], 'question': ''}
    value['structure']['modules']['state_and_threat']['state_facts'].append({
        'id': 'jti_fact', 'kind': 'state', 'fields': cells,
        'source': {'kind': 'original_explicit', 'citation_ids': ['source_0001']},
    })
    with pytest.raises(ValueError, match=r'contents\.value\[0\]'):
        api().compile_anchored_extraction(value, source_text=source)


def test_runtime_can_request_v21_without_changing_v20_default():
    from sylph_tr.runtime.api.runtime_clarification import prepare_requirement_clarification

    source, candidate = anchored_sample()
    candidate['schema_version'] = 'sylph-tr.layer1-extraction/2.1'
    candidate['structure']['schema_version'] = 'sylph-tr.layer1-structure/1.1'

    class Store:
        def save_clarification(self, identity, kind, record):
            self.record = record

    class Runtime:
        deepseek_api_key = 'test-only'
        deepseek_model = 'test-model'

        def __init__(self):
            self._model_call_context = type('Context', (), {})()
            self._contract_store = Store()

        def _call_generation_chat(self, **kwargs):
            self.requested_schema = kwargs['response_schema']
            return {'choices': [{'finish_reason': 'stop'}]}

        def _extract_deepseek_result(self, output):
            return candidate

    runtime = Runtime()
    request = payload(natural_language=source, provider='deepseek', outline_format='structured_v2_1')
    draft = prepare_requirement_clarification(runtime, request)
    assert runtime.requested_schema['properties']['schema_version']['const'] == candidate['schema_version']
    assert draft['structure']['schema_version'] == candidate['structure']['schema_version']
    assert draft['extraction']['transport']['schema_version'] == candidate['schema_version']
    assert draft['accepted'] is False
    assert draft['semantic_fidelity_passed'] is False

    old_candidate = deepcopy(candidate)
    old_candidate['schema_version'] = 'sylph-tr.layer1-extraction/2.0'
    old_candidate['structure']['schema_version'] = 'sylph-tr.layer1-structure/1.0'
    candidate.clear()
    candidate.update(old_candidate)
    older = Runtime()
    prepare_requirement_clarification(older, payload(natural_language=source, provider='deepseek'))
    assert older.requested_schema['properties']['schema_version']['const'] == old_candidate['schema_version']


def test_v21_static_contract_matches_runtime_shape_except_source_id_enum():
    from pathlib import Path
    from sylph_tr.requirements.layer1_schema import STRUCTURE_VERSION_11, structure_schema

    contracts = Path(__file__).resolve().parents[2] / 'docs/contracts'
    structure = json.loads((contracts / 'layer1-structure-1.1.schema.json').read_text(encoding='utf8'))
    assert structure == structure_schema(version=STRUCTURE_VERSION_11)
    extraction = json.loads((contracts / 'layer1-extraction-2.1.schema.json').read_text(encoding='utf8'))
    runtime = api().anchored_extraction_schema('sample source', revision='2.1')
    assert runtime['$defs']['citation_id'] == {'type': 'string', 'enum': ['source_0001']}
    extraction.pop('$comment')
    extraction['$defs']['citation_id'] = runtime['$defs']['citation_id']
    assert extraction == runtime


def test_v22_static_contract_matches_runtime_shape_except_source_id_enum():
    from pathlib import Path

    contracts = Path(__file__).resolve().parents[2] / 'docs/contracts'
    extraction = json.loads((contracts / 'layer1-extraction-2.2.schema.json').read_text(encoding='utf8'))
    runtime = api().anchored_extraction_schema('A may send.  B MUST reject.', revision='2.2')
    assert runtime['$defs']['citation_id'] == {'type': 'string', 'enum': ['source_0001', 'source_0002']}
    extraction.pop('$comment')
    extraction['$defs']['citation_id'] = runtime['$defs']['citation_id']
    assert extraction == runtime


def test_host_source_segments_distinguish_repeated_text_without_model_offsets():
    host = api()
    assert hasattr(host, 'source_catalog'), 'host-owned source segments are missing'
    source = 'Alice signs.\n\nAlice signs.'
    catalog = host.source_catalog(source)
    assert catalog['segments'] == [
        {'id':'source_0001','start':0,'end':12,'text':'Alice signs.'},
        {'id':'source_0002','start':14,'end':26,'text':'Alice signs.'}]
    _, value = anchored_sample()
    for row in (value['sections']['participants'],value['structure']['objects'][0]['source'],value['structure']['statements'][0]['source']):
        row['citation_ids'] = ['source_0002']
    compiled, receipt = host.compile_anchored_extraction(value, source_text=source)
    assert compiled['structure']['objects'][0]['source']['spans'] == [{'start':14,'end':26,'quote':'Alice signs.'}]
    draft = build_outline(payload(natural_language=source), compiled, section_source_spans=receipt['section_source_spans'])
    assert draft['sections']['participants']['source_spans'] == [{'start':14,'end':26,'quote':'Alice signs.'}]
    assert receipt['source_catalog_sha256'] == catalog['catalog_sha256']
    assert receipt['reference_rewrites'] == []


def test_sentence_catalog_keeps_old_paragraph_ids_and_separates_distinct_requirements():
    source = ('A prover (e.g., token) may send the same OTP twice.  '
              'The verifier MUST NOT accept the second attempt after success.')
    old = api().source_catalog(source)
    revised = api().source_catalog(source, granularity='sentence')
    assert len(old['segments']) == 1
    assert revised['schema_version'] == 'sylph-tr.layer1-source-catalog/1.1'
    assert [row['text'].strip() for row in revised['segments']] == [
        'A prover (e.g., token) may send the same OTP twice.',
        'The verifier MUST NOT accept the second attempt after success.',
    ]
    assert revised['segments'][0]['end'] <= revised['segments'][1]['start']
    old_ids = api().anchored_extraction_schema(source, revision='2.1')['$defs']['citation_id']['enum']
    revised_ids = api().anchored_extraction_schema(source, revision='2.2')['$defs']['citation_id']['enum']
    assert old_ids == ['source_0001']
    assert revised_ids == ['source_0001', 'source_0002']


def test_v22_anchor_compilation_uses_the_same_fine_catalog_as_its_schema():
    _, value = anchored_sample()
    source = 'Alice signs.  Bob receives.'
    value['schema_version'] = 'sylph-tr.layer1-extraction/2.2'
    value['structure']['schema_version'] = 'sylph-tr.layer1-structure/1.1'
    compiled, receipt = api().compile_anchored_extraction(value, source_text=source)
    catalog = api().source_catalog(source, granularity='sentence')
    assert receipt['source_catalog_sha256'] == catalog['catalog_sha256']
    assert compiled['structure']['objects'][0]['source']['spans'][0]['quote'].strip() == 'Alice signs.'
    assert receipt['semantic_fidelity_passed'] is False


@pytest.mark.parametrize('granularity', ['paragraph', 'sentence'])
@pytest.mark.parametrize('source', ['A'*39999, 'X\n\n'*13000, '🗝️Alice\r\n\r\nBob.'], ids=['long_paragraph','many_paragraphs','unicode_crlf'])
def test_catalog_bounds_large_inputs_and_retains_every_nonwhitespace_character(source, granularity):
    host=api(); assert hasattr(host,'source_catalog'), 'host-owned source segments are missing'
    segments=host.source_catalog(source, granularity=granularity)['segments']
    assert 1 <= len(segments) <= 256
    selected=[]
    for row in segments:
        assert source[row['start']:row['end']] == row['text']
        assert 0 < len(row['text']) <= 3000
        selected.extend(range(row['start'],row['end']))
    assert len(selected)==len(set(selected)), 'source segmentation overlapped text'
    assert set(i for i,c in enumerate(source) if not c.isspace()) <= set(selected)


@pytest.mark.parametrize('change', ['invented_anchor', 'injected_quote', 'wrong_version'])
def test_anchor_transport_cannot_replace_the_host_source_catalog(change):
    host=api(); assert hasattr(host,'compile_anchored_extraction'), 'host-owned source segments are missing'
    source,value=anchored_sample()
    if change=='invented_anchor': value['structure']['objects'][0]['source']['citation_ids']=['source_9999']
    elif change=='injected_quote': value['citations']=[{'id':'source_0001','quote':'fabricated'}]
    else: value['schema_version']='sylph-tr.layer1-extraction/1.0'
    with pytest.raises(ValueError,match='extraction'):
        host.compile_anchored_extraction(value,source_text=source)
