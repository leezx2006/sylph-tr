"""Six views alone cannot replace the shared objects and source relations."""
from copy import deepcopy
import importlib
import importlib.util

import pytest

from layer1_cases import MODULES, SOURCE, structure
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record


def api():
    name = 'sylph_tr.requirements.layer1_interpretation_contract'
    assert importlib.util.find_spec(name) is not None, 'lossless six-view contract is missing'
    return importlib.import_module(name)


def candidate():
    return {'structure': structure(), 'sections': {
        module: {'text': 'Unreviewed module narrative.', 'question': '', 'quotes': [SOURCE]}
        for module in MODULES}, 'name': 'Synthetic contract example'}


def test_views_and_shared_context_reconstruct_the_exact_unreviewed_candidate():
    original = candidate()
    packet = api().project_interpretation(original, source=SOURCE)
    assert set(packet['views']) == set(MODULES)
    assert len(packet['shared_structure']['objects']) == 7
    assert 'modules' not in packet['shared_structure']
    assert packet['views']['cryptography']['facts']['facts'][0]['id'] == 'sign_m'
    assert packet['views']['initial_trust']['facts']['facts'][0]['fields']['trust_basis']['status'] == 'not_stated'
    assert packet['language_record']['relations']
    assert packet['semantic_fidelity_passed'] is False
    rebuilt = api().reconstruct_interpretation(packet, source=SOURCE,
        expected_candidate_sha256=canonical_sha256(original))
    assert rebuilt == original


def test_projection_keeps_conflicting_narrative_without_silently_preferring_it():
    original = candidate()
    original['sections']['cryptography']['text'] = 'Bob signs a different message.'
    packet = api().project_interpretation(original, source=SOURCE)
    assert packet['views']['cryptography']['section']['text'] == 'Bob signs a different message.'
    assert packet['views']['cryptography']['facts']['facts'][0]['fields']['actor']['value'] == 'alice'
    assert packet['semantic_fidelity_passed'] is False
    assert packet['handoff_authorized'] is False


@pytest.mark.parametrize('change', ['remove_module', 'remove_sidecar', 'change_object', 'change_condition'])
def test_rehashed_packet_cannot_hide_loss_against_frozen_source_and_candidate(change):
    original = candidate()
    packet = api().project_interpretation(original, source=SOURCE)
    if change == 'remove_module':
        del packet['views']['cryptography']
    elif change == 'remove_sidecar':
        del packet['language_record']
    elif change == 'change_object':
        packet['shared_structure']['objects'][1]['id'] = 'mallory'
    else:
        packet['language_record']['relations'] = []
    packet['packet_sha256'] = canonical_sha256({k: v for k, v in packet.items() if k != 'packet_sha256'})
    with pytest.raises(ValueError):
        api().reconstruct_interpretation(packet, source=SOURCE,
            expected_candidate_sha256=canonical_sha256(original))


def test_record_from_other_source_is_rejected_without_rewriting_it():
    record = build_language_relation_record('The client MUST reject the message.')
    before = deepcopy(record)
    with pytest.raises(ValueError):
        api().project_interpretation(candidate(), source=SOURCE, relation_record=record)
    assert record == before


def test_projection_is_detached_and_preserves_absent_optional_sections():
    original = {'structure': structure()}
    packet = api().project_interpretation(original, source=SOURCE)
    rebuilt = api().reconstruct_interpretation(packet, source=SOURCE,
        expected_candidate_sha256=canonical_sha256(original))
    assert rebuilt == original
    packet['shared_structure']['objects'].clear()
    assert len(original['structure']['objects']) == 7


def test_reconstruction_requires_external_candidate_binding_even_after_rehashing():
    packet = api().project_interpretation(candidate(), source=SOURCE)
    with pytest.raises(ValueError, match='candidate'):
        api().reconstruct_interpretation(packet, source=SOURCE,
            expected_candidate_sha256='0' * 64)
