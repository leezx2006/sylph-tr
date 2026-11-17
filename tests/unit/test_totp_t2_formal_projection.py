"""A bounded Tamarin projection must consume the actual numeric OTP value once."""
import importlib.util
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.totp_t2_acceptance import TotpCredential, TotpVerifier


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'tools/evaluation/run_totp_t2_formal_projection.py'
REPORT = ROOT / 'artifacts/layer1-handoff-20260923/totp-t2-formal-projection-v6.json'
HISTORICAL_REPORT = ROOT / 'artifacts/layer1-handoff-20260923/totp-t2-formal-projection-v5.json'


def api():
    assert SCRIPT.exists(), 'bounded numeric-to-Tamarin projection runner is missing'
    spec = importlib.util.spec_from_file_location('totp_t2_formal_projection', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_current_t2_source_binding_includes_wide_time_obligation():
    source, audit, readiness = api()._source(ROOT)
    assert source['cases']['rfc6238_fragment']['proposal_sha256'] == audit['proposal_sha256']
    assert readiness['schema_version'] == 'sylph-tr.rfc-task-readiness/6.0'
    obligations = readiness['tasks']['totp_validation_core_shared_secret']['source_obligations']
    assert any(row['id'] == 'wide_time_step_support' for row in obligations)


def test_current_t2_proof_report_binds_v6_without_claiming_wide_time_proof():
    assert REPORT.exists(), 'current T2 proof report is missing'
    report = json.loads(REPORT.read_text(encoding='utf8'))
    api().validate_report(report)
    readiness = json.loads((ROOT / 'artifacts/layer1-handoff-20260923/'
                            'rfc-task-readiness-v6.json').read_text(encoding='utf8'))
    assert report['schema_version'] == 'sylph-tr.totp-t2-formal-projection/6.0'
    assert report['task_readiness_sha256'] == readiness['report_sha256']
    assert 'wide_time_step_counter' in report['excluded_scope']
    assert report['source_to_model_mapping_reviewed'] is False
    assert report['security_verified_for_full_rfc'] is False


def test_public_numeric_codes_feed_a_collision_sensitive_tamarin_proof():
    assert REPORT.exists(), 'real Tamarin proof report for the bounded T2 projection is missing'
    report = json.loads(REPORT.read_text(encoding='utf8'))
    api().validate_report(report)
    assert report['schema_version'] == 'sylph-tr.totp-t2-formal-projection/6.0'
    assert report['source_candidate_revision'] == 'v11'
    assert report['task_readiness_status'] == 'incomplete'
    assert report['source_to_model_mapping_reviewed'] is False
    assert report['cases']['standard']['codes'] == ['84755224', '94287082', '37359152']
    assert report['cases']['collision']['codes'] == ['12345678'] * 3
    assert report['cases']['standard']['lemmas']['AtMostOneAcceptancePerValue']['result'] == 'verified'
    assert report['cases']['collision']['lemmas']['NoReplayWhileMatchedStepEligible']['result'] == 'verified'
    assert report['negative_control']['result'] == 'falsified - found trace'
    assert report['prover_calls'] == 4
    assert report['runtime_admission_granted'] is False
    assert report['security_verified_for_full_rfc'] is False


def test_previous_t2_report_is_retained_but_stale_for_changed_adapter():
    from hashlib import sha256

    old = json.loads(HISTORICAL_REPORT.read_text(encoding='utf8'))
    assert old['evidence_sha256'] == canonical_sha256({
        key: value for key, value in old.items() if key != 'evidence_sha256'})
    assert old['numeric_adapter_sha256'] != sha256((
        ROOT / 'src/sylph_tr/verification/totp_t2_acceptance.py').read_bytes()).hexdigest()
    with pytest.raises(ValueError, match='report'):
        api().validate_report(old)


def test_rehashed_policy_change_cannot_relabel_the_saved_tamarin_result():
    report = json.loads(REPORT.read_text(encoding='utf8'))
    report['experiment_policy']['past_steps'] = 4
    report['evidence_sha256'] = canonical_sha256({key: value for key, value in report.items()
                                                  if key != 'evidence_sha256'})
    with pytest.raises(ValueError, match='policy|report'):
        api().validate_report(report)


def test_collision_projection_preserves_numeric_priority_and_ledger_expiry():
    verifier = TotpVerifier(past_steps=1, otp_function=lambda *_: '12345678')
    verifier.provision(TotpCredential('alice', 'alice-device', b'12345678901234567890',
                                      t0=0, step_seconds=30, digest_name='sha1', digits=8))
    assert verifier.verify('alice-device', '12345678', 0).matched_step == 0
    assert verifier.verify('alice-device', '12345678', 30).reason == 'reused'
    assert verifier.verify('alice-device', '12345678', 60).matched_step == 2

    fresh = TotpVerifier(past_steps=1, otp_function=lambda *_: '12345678')
    fresh.provision(TotpCredential('alice', 'alice-device', b'12345678901234567890',
                                   t0=0, step_seconds=30, digest_name='sha1', digits=8))
    assert fresh.verify('alice-device', '12345678', 30).matched_step == 1

    report = json.loads(REPORT.read_text(encoding='utf8'))
    lemmas = report['cases']['collision']['lemmas']
    assert lemmas.get('ReacceptAfterExpiryReachable', {}).get('result') == 'verified'
    assert lemmas.get('CurrentStepCollisionPriorityReachable', {}).get('result') == 'verified'
    assert lemmas.get('NoReplayWhileMatchedStepEligible', {}).get('result') == 'verified'
    assert 'AtMostOneAcceptancePerValue' not in lemmas


def test_separated_collision_allows_adjacent_receipts_after_old_matched_step_expires():
    codes = {0: '12345678', 1: '87654321', 2: '12345678'}
    verifier = TotpVerifier(past_steps=1, otp_function=lambda _, step, *__: codes[step])
    verifier.provision(TotpCredential('alice', 'alice-device', b'12345678901234567890',
                                      t0=0, step_seconds=30, digest_name='sha1', digits=8))
    first = verifier.verify('alice-device', codes[0], 30)
    second = verifier.verify('alice-device', codes[2], 60)
    assert first.accepted and first.matched_step == 0
    assert second.accepted and second.matched_step == 2

    report = json.loads(REPORT.read_text(encoding='utf8'))
    lemmas = report['cases']['separated_collision']['lemmas']
    assert report['cases']['separated_collision']['codes'] == [codes[step] for step in range(3)]
    assert lemmas['AdjacentReceiptAfterMatchedStepExpiryReachable']['result'] == 'verified'
    assert lemmas['NoReplayWhileMatchedStepEligible']['result'] == 'verified'
    assert 'NoReplayWithinAdjacentSteps' not in lemmas
