"""Independent annotators see source text, not system relation predictions."""
import json

import pytest

from sylph_tr.hashing import text_sha256
from tools.evaluation.prepare_layer1_language_gold_packet import prepare_packet


def test_gold_packet_deduplicates_trials_and_omits_predictions(tmp_path):
    root = tmp_path / 'experiment'
    (root / 'cases' / 'a').mkdir(parents=True)
    source = 'If C, the server MUST reject A.\n\nThe client sends B.'
    (root / 'cases' / 'a' / 'request.json').write_text(
        json.dumps({'natural_language': source}), encoding='utf-8')
    (root / 'dataset-manifest.json').write_text(json.dumps({
        'cases': [{'case_id': 'a', 'protocol': 'sample',
            'group': 'development_control', 'request_file': 'cases/a/request.json',
            'source_sha256': text_sha256(source)}]}), encoding='utf-8')
    (root / 'experiment-results.json').write_text(json.dumps({
        'bindings': [{'run_id': 'a_r1'}, {'run_id': 'a_r2'}]}), encoding='utf-8')
    packet = prepare_packet(root)
    assert len(packet['cases']) == 1
    assert packet['cases'][0]['source_text'] == source
    assert all(row['annotation'] is None for row in packet['cases'][0]['segments'])
    assert 'relation_proposals' not in json.dumps(packet)
    assert packet['independent_gold_complete'] is False


def test_gold_packet_rejects_tampered_source(tmp_path):
    root = tmp_path / 'experiment'
    (root / 'cases').mkdir(parents=True)
    (root / 'cases' / 'a.json').write_text(
        json.dumps({'natural_language': 'Something else.'}), encoding='utf-8')
    (root / 'dataset-manifest.json').write_text(json.dumps({
        'cases': [{'case_id': 'a', 'protocol': 'sample', 'group': 'development_control',
            'request_file': 'cases/a.json', 'source_sha256': '0' * 64}]}), encoding='utf-8')
    (root / 'experiment-results.json').write_text(json.dumps({
        'bindings': [{'run_id': 'a_r1'}]}), encoding='utf-8')
    with pytest.raises(ValueError, match='source'):
        prepare_packet(root)
