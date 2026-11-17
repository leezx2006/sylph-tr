"""Real Tamarin evidence for the bounded D0-D4 replay-state projection."""

import importlib.util
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'tools/evaluation/run_dpop_replay_projection.py'
REPORT = ROOT / 'artifacts/layer1-handoff-20260923/dpop-resource-replay-projection-v4.json'


def _api():
    assert SCRIPT.exists(), 'D0-D4 replay projection runner is missing'
    spec = importlib.util.spec_from_file_location('dpop_replay_projection', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_d0_to_d4_replay_variants_have_actual_bounded_tamarin_results():
    assert REPORT.exists(), 'real DPoP replay projection report is missing'
    report = json.loads(REPORT.read_text(encoding='utf8'))
    _api().validate_report(report)
    assert report['schema_version'] == 'sylph-tr.dpop-replay-projection/4.0'
    assert report['source_candidate_revision'] == 'v11'
    assert report['task_readiness_status'] == 'incomplete'
    assert report['source_to_model_mapping_reviewed'] is False
    assert set(report['profiles']) == {'D0', 'D1', 'D2', 'D3', 'D4'}
    assert report['profiles']['D0']['lemmas']['SameProofReplayReachable']['result'] == 'verified'
    assert report['profiles']['D1']['lemmas']['NoSameJtiTwice']['result'] == 'verified'
    assert report['profiles']['D2']['lemmas']['SameNonceDistinctJtiReachable']['result'] == 'verified'
    assert report['profiles']['D3']['lemmas']['SameProofReplayReachable']['result'] == 'verified'
    assert report['profiles']['D4']['lemmas']['CrossNodeReplayReachable']['result'] == 'verified'
    assert report['negative_control']['result'] == 'falsified - found trace'
    assert report['freshness_policy'] == {
        'D0': 'iat', 'D1': 'iat', 'D2': 'server_issued_nonce',
        'D3': 'server_issued_nonce', 'D4': 'iat',
    }
    assert report['prover_calls'] == 6
    assert report['runtime_admission_granted'] is False
    assert report['full_rfc_9449_conformance_proved'] is False


def test_rehashed_report_cannot_misstate_the_gate_freshness_policy(monkeypatch):
    module = _api()
    report = json.loads(REPORT.read_text(encoding='utf8'))
    false_policy = {**module.FRESHNESS_POLICY, 'D2': 'iat'}
    monkeypatch.setattr(module, 'FRESHNESS_POLICY', false_policy)
    report['freshness_policy'] = false_policy
    report['evidence_sha256'] = canonical_sha256({
        key: value for key, value in report.items() if key != 'evidence_sha256'})
    with pytest.raises(ValueError, match='freshness|policy'):
        module.validate_report(report)


def test_rehashed_bounded_report_cannot_claim_source_mapping_or_task_admission():
    module = _api()
    original = json.loads(REPORT.read_text(encoding='utf8'))
    for change in ({'task_readiness_status': 'complete'},
                   {'source_to_model_mapping_reviewed': True},
                   {'source_candidate_revision': 'v10'}):
        altered = {**original, **change}
        altered['evidence_sha256'] = canonical_sha256({
            key: value for key, value in altered.items() if key != 'evidence_sha256'})
        with pytest.raises(ValueError, match='checksum|source|authority'):
            module.validate_report(altered)
