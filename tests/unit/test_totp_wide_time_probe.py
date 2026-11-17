"""The v6 wide-time source duty needs an executable numeric boundary witness."""
import importlib.util
import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]


def api():
    path = ROOT / 'tools/evaluation/run_totp_wide_time_probe.py'
    spec = importlib.util.spec_from_file_location('run_totp_wide_time_probe', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_wide_time_probe_binds_v6_and_exercises_actual_hotp_and_acceptance():
    from sylph_tr.hashing import canonical_sha256

    report = api().build_report(ROOT)
    readiness = json.loads((ROOT / 'artifacts/layer1-handoff-20260923/rfc-task-readiness-v6.json')
                           .read_text(encoding='utf8'))
    assert report['schema_version'] == 'sylph-tr.totp-wide-time-probe/2.0'
    assert report['task_readiness_report_sha256'] == readiness['report_sha256']
    assert report['source_statement_id'] == 'time_range_after_2038'
    assert report['source_obligation_id'] == 'wide_time_step_support'
    assert report['after_2038']['unix_seconds'] == 2**31
    assert report['above_32_bit_counter']['time_step'] == 2**32 + 1
    assert report['above_32_bit_counter']['code'] != report['above_32_bit_counter']['wrapped_32_bit_code']
    assert report['above_32_bit_counter']['first_acceptance'] is True
    assert report['above_32_bit_counter']['second_acceptance'] is False
    assert report['formal_model_verified'] is False
    assert report['semantic_fidelity_verified'] is False
    assert report['evidence_sha256'] == canonical_sha256({
        key: value for key, value in report.items() if key != 'evidence_sha256'})


def test_hotp_rejects_counter_outside_its_eight_byte_domain():
    from sylph_tr.verification.totp_t2_acceptance import hotp

    with pytest.raises(ValueError, match='parameters'):
        hotp(b'12345678901234567890', 2**64, 'sha1', 8)
