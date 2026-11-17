"""Session evidence must survive the existing source transport without invented facts."""
from copy import deepcopy

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_extraction import anchored_extraction_schema, compile_anchored_extraction
from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
from unit._session_source_fixture import SESSION_QUOTE, session_wire_inputs


def test_session_source_transport_resolves_host_positions_and_keeps_six_modules():
    request, wire = session_wire_inputs()
    untouched = deepcopy(wire)
    proposal, receipt = compile_anchored_extraction(wire, source_text=request['natural_language'])
    draft = build_outline(request, proposal, section_source_spans=receipt['section_source_spans'])
    answer = {'draft_sha256': draft['draft_sha256'], 'confirmed': True,
              'sections': {name: {'text': row['text'], 'retain_unknown': bool(row['question'])}
                           for name, row in draft['sections'].items()},
              'structure_review': {'decisions': [], 'supplements': []}}
    bundle = resolve_outline(draft, answer)['generation_input']['layer1_output']
    fact = bundle['structure']['modules']['participants']['facts'][-1]
    assert fact['fields']['identity_values']['value'] == ['nonce']
    assert fact['fields']['creation_facts']['value'] == ['create_session_nonce']
    assert any(SESSION_QUOTE in span['quote'] for span in fact['source']['spans'])
    for span in fact['source']['spans']:
        assert request['natural_language'][span['start']:span['end']] == span['quote']
    assert set(bundle['structure']['modules']) == {
        'participants', 'cryptography', 'initial_trust', 'interaction', 'state_and_threat', 'goals'}
    assert receipt['semantic_fidelity_passed'] is False
    assert bundle['coverage']['semantic_coverage_certified'] is False
    assert wire == untouched


def test_unspecified_session_creation_stays_unknown_through_transport_and_draft():
    request, wire = session_wire_inputs()
    unknown = {'status': 'not_stated', 'value': None, 'question': 'Which operation creates the session identity?'}
    wire['structure']['modules']['participants']['facts'][-1]['fields']['creation_facts'] = unknown
    proposal, receipt = compile_anchored_extraction(wire, source_text=request['natural_language'])
    draft = build_outline(request, proposal, section_source_spans=receipt['section_source_spans'])
    assert draft['structure']['modules']['participants']['facts'][-1]['fields']['creation_facts'] == unknown
    assert not draft['accepted']


@pytest.mark.parametrize('revision,expected', [
    ('2.0', '0de2745c02f653217c806fd367ff4077cedb77c44c587672276c26f656ff9989'),
    ('2.1', 'a33faddab87ade2e009a2fc9b3d802b95f7ff2a3f545b873767d5c5d9ca0854e'),
    ('2.2', 'b6993a07a75afbfd31da82bd0f4c311bf27a3f53afc0203520ee211fe399570c'),
    ('2.3', '620ed1ce7a2146f3f513e917906c5cadcdd62775fdc25f00411dd5fcee8f7bfe'),
])
def test_new_session_contract_does_not_change_frozen_older_provider_contracts(revision, expected):
    # Independent pre-change snapshots pin the schemas used by saved model calls.
    request, _ = session_wire_inputs()
    assert canonical_sha256(anchored_extraction_schema(request['natural_language'], revision=revision)) == expected


def test_session_transport_rejects_a_model_invented_citation_id():
    request, wire = session_wire_inputs()
    wire['structure']['modules']['participants']['facts'][-1]['source']['citation_ids'] = ['model_claimed_source']
    with pytest.raises(ValueError, match='extraction.schema'):
        compile_anchored_extraction(wire, source_text=request['natural_language'])


def test_old_wire_revision_cannot_smuggle_a_new_session_structure():
    request, wire = session_wire_inputs()
    wire['schema_version'] = 'sylph-tr.layer1-extraction/2.3'
    with pytest.raises(ValueError, match='extraction.schema'):
        compile_anchored_extraction(wire, source_text=request['natural_language'])
