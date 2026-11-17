"""The wide-time obligation needs a real, source-bound arithmetic proof."""
import importlib.util
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'tools/evaluation/run_totp_wide_time_formal.py'
REPORT = ROOT / 'artifacts/layer1-handoff-20260923/totp-wide-time-formal-v2.json'
THEORY = ROOT / 'formal/experimental/TotpWideTime.lean'


def api():
    assert SCRIPT.exists(), 'wide-time Lean proof runner is missing'
    spec = importlib.util.spec_from_file_location('totp_wide_time_formal', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_wide_time_arithmetic_is_kernel_checked_and_bound_to_current_source():
    assert THEORY.exists(), 'wide-time arithmetic theory is missing'
    assert REPORT.exists(), 'saved wide-time formal evidence is missing'
    source = THEORY.read_text(encoding='utf8')
    assert 'sorry' not in source and 'axiom' not in source and 'native_decide' not in source
    saved = json.loads(REPORT.read_text(encoding='utf8'))
    rebuilt = api().build_report(ROOT)
    assert saved == rebuilt
    assert saved['schema_version'] == 'sylph-tr.totp-wide-time-formal/2.0'
    assert saved['arithmetic_theorems_kernel_checked'] is True
    assert {'aligned_step_preserves_wide_counter', 'wide_counter_not_equal_wrapped',
            'wide_example_not_wrapped', 'counter_below_64_bits_not_truncated',
            'wide_counter_fits_hotp_encoding'} <= set(saved['theorems'])
    assert saved['python_implementation_refinement_proved'] is False
    assert saved['tamarin_trace_integration_proved'] is False
    assert saved['security_verified_for_full_rfc'] is False
    assert saved['evidence_sha256'] == canonical_sha256({
        key: value for key, value in saved.items() if key != 'evidence_sha256'})


@pytest.mark.parametrize('change', ['source', 'scope', 'lean_version'])
def test_rehashed_source_or_theory_claim_cannot_relabel_saved_proof(change):
    assert REPORT.exists()
    report = json.loads(REPORT.read_text(encoding='utf8'))
    if change == 'source':
        report['proposal_sha256'] = '0' * 64
    elif change == 'scope':
        report['scope'] = 'full_RFC_6238_conformance'
    else:
        report['lean_version'] = 'unverified-version'
    report['evidence_sha256'] = canonical_sha256({
        key: value for key, value in report.items() if key != 'evidence_sha256'})
    with pytest.raises(ValueError, match='source|proof|report'):
        api().validate_report(report, ROOT)
