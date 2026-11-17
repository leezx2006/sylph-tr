"""Exercise RFC 6238 wide-time arithmetic and OTP acceptance in the numeric adapter.

This development probe binds the v6 task duty and concrete implementation. It
does not connect Layer 1 to the formal compiler or prove unbounded behavior.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.totp_t2_acceptance import (
    TotpCredential, TotpVerifier, hotp, time_step,
)
from build_rfc_task_readiness_v6 import build_report as build_readiness_v6


BASE = Path('artifacts/layer1-handoff-20260923')
ADAPTER = Path('src/sylph_tr/verification/totp_t2_acceptance.py')
KEY = b'12345678901234567890'  # Public RFC 6238 SHA-1 test key.


def _read(path):
    return json.loads(path.read_text(encoding='utf8'))


def build_report(root=ROOT):
    root = Path(root)
    readiness = _read(root / BASE / 'rfc-task-readiness-v6.json')
    if readiness != build_readiness_v6(root):
        raise ValueError('stale or changed v6 task readiness report')
    task = readiness['tasks']['totp_validation_core_shared_secret']
    obligation = next((row for row in task['source_obligations']
                       if row['id'] == 'wide_time_step_support'), None)
    proposal = _read(root / BASE / 'real-source-review-v11/rfc6238_fragment-proposal.json')
    if (obligation is None or obligation['statement_id'] != 'time_range_after_2038'
            or obligation['source_status'] != 'unsupported'
            or task['source_candidate']['proposal_sha256'] != canonical_sha256(proposal)):
        raise ValueError('wide-time source duty is missing or stale')
    statement = next((row for row in proposal['structure']['statements']
                      if row['id'] == obligation['statement_id']), None)
    if statement is None or statement['source'] != obligation['source']:
        raise ValueError('wide-time source citation differs')

    before, after = 2**31 - 1, 2**31
    before_step, after_step = time_step(before, 0, 30), time_step(after, 0, 30)
    if before_step != 71582788 or after_step != 71582788:
        raise ValueError('2038 Unix time boundary wrapped or shifted')
    after_code = hotp(KEY, after_step, 'sha1', 8)

    wide_step = 2**32 + 1
    wide_seconds = wide_step * 30
    if time_step(wide_seconds, 0, 30) != wide_step:
        raise ValueError('32-bit T boundary wrapped')
    wide_code = hotp(KEY, wide_step, 'sha1', 8)
    wrapped_code = hotp(KEY, wide_step % 2**32, 'sha1', 8)
    if wide_code == wrapped_code:
        raise ValueError('fixed public key does not distinguish wide and wrapped counters')
    verifier = TotpVerifier(past_steps=1)
    verifier.provision(TotpCredential('public-test-prover', 'public-test-credential',
                                     KEY, 0, 30, 'sha1', 8))
    if verifier.generate('public-test-credential', wide_seconds) != wide_code:
        raise ValueError('wide-time prover output differs from HOTP calculation')
    first = verifier.verify('public-test-credential', wide_code, wide_seconds)
    second = verifier.verify('public-test-credential', wide_code, wide_seconds)
    if (not first.accepted or first.matched_step != wide_step
            or second.accepted or second.reason != 'reused'):
        raise ValueError('wide-time acceptance and single-use behavior differs')

    body = {
        'schema_version': 'sylph-tr.totp-wide-time-probe/2.0',
        'source_statement_id': statement['id'],
        'source_obligation_id': obligation['id'],
        'source': statement['source'],
        'proposal_sha256': task['source_candidate']['proposal_sha256'],
        'task_readiness_report_sha256': readiness['report_sha256'],
        'numeric_adapter_sha256': hashlib.sha256((root / ADAPTER).read_bytes()).hexdigest(),
        'parameters': {'t0': 0, 'step_seconds': 30, 'digest': 'sha1', 'digits': 8,
                       'key_origin': 'RFC_6238_public_test_key'},
        'before_2038': {'unix_seconds': before, 'time_step': before_step,
                        'code': hotp(KEY, before_step, 'sha1', 8)},
        'after_2038': {'unix_seconds': after, 'time_step': after_step, 'code': after_code},
        'above_32_bit_counter': {
            'unix_seconds': wide_seconds, 'time_step': wide_step,
            'code': wide_code, 'wrapped_32_bit_code': wrapped_code,
            'first_acceptance': first.accepted,
            'first_matched_step': first.matched_step,
            'second_acceptance': second.accepted,
            'second_reason': second.reason,
        },
        'numeric_boundary_exercised': True,
        'formal_model_verified': False,
        'semantic_fidelity_verified': False,
        'runtime_admission_granted': False,
        'scope': 'finite_numeric_adapter_boundary_and_single_use_only',
        'excluded_scope': ['full_RFC_6238_conformance', 'unbounded_time',
                           'cryptographic_HOTP_security', 'Layer1_to_formal_compiler_connection'],
        'model_calls': 0, 'prover_calls': 0,
    }
    return {**body, 'evidence_sha256': canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        default=ROOT / BASE / 'totp-wide-time-probe-v2.json')
    args = parser.parse_args()
    report = build_report()
    content = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
    if args.output.exists() and args.output.read_text(encoding='utf8') != content:
        raise ValueError('existing wide-time probe differs; choose a new versioned output')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists():
        args.output.write_text(content, encoding='utf8')
    print(json.dumps({
        'time_step': report['above_32_bit_counter']['time_step'],
        'first_acceptance': report['above_32_bit_counter']['first_acceptance'],
        'second_acceptance': report['above_32_bit_counter']['second_acceptance'],
        'formal_model_verified': False,
        'output': str(args.output),
    }, ensure_ascii=False))


if __name__ == '__main__':
    main()
