"""Kernel-check the TOTP wide-counter arithmetic projection against v6 source.

This proves statements about a Nat time-step model. The real Python adapter is
exercised separately; no Python-to-Lean refinement or full RFC model is claimed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sylph_tr.hashing import canonical_sha256
from run_totp_wide_time_probe import build_report as build_numeric_report


BASE = Path('artifacts/layer1-handoff-20260923')
THEORY = Path('formal/experimental/TotpWideTime.lean')
THEOREMS = (
    'aligned_step', 'after_2038_unix_time',
    'aligned_step_preserves_wide_counter',
    'wide_counter_not_equal_wrapped',
    'wide_example_not_wrapped',
    'counter_below_64_bits_not_truncated',
    'wide_counter_fits_hotp_encoding',
)


def _file_sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _lean(root):
    lake = shutil.which('lake')
    if not lake:
        raise ValueError('real Lean lake executable is unavailable')
    version = subprocess.run([lake, 'env', 'lean', '--version'], cwd=root / 'formal',
                             capture_output=True, text=True, encoding='utf8',
                             errors='replace', timeout=60)
    if version.returncode or not version.stdout.startswith('Lean (version '):
        raise ValueError('real Lean version is unavailable')
    check = subprocess.run([lake, 'env', 'lean', 'experimental/TotpWideTime.lean'],
                           cwd=root / 'formal', capture_output=True, text=True,
                           encoding='utf8', errors='replace', timeout=180)
    if check.returncode or check.stdout.strip() or check.stderr.strip():
        raise ValueError('real Lean did not check the wide-time theory cleanly: '
                         + (check.stdout + check.stderr)[-1000:])
    return version.stdout.strip()


def build_report(root=ROOT):
    root = Path(root)
    numeric = build_numeric_report(root)
    stored_numeric = json.loads((root / BASE / 'totp-wide-time-probe-v2.json').read_text(encoding='utf8'))
    if numeric != stored_numeric:
        raise ValueError('wide-time numeric source or adapter differs from saved probe')
    theory_path = root / THEORY
    source = theory_path.read_text(encoding='utf8')
    if any(re.search(r'\b' + token + r'\b', source) for token in ('sorry', 'axiom', 'native_decide')):
        raise ValueError('wide-time proof contains an unsupported proof bypass')
    if any(not re.search(r'\btheorem\s+' + name + r'\b', source) for name in THEOREMS):
        raise ValueError('wide-time arithmetic theorem is missing')
    lean_version = _lean(root)
    readiness = json.loads((root / BASE / 'rfc-task-readiness-v6.json').read_text(encoding='utf8'))
    task = readiness['tasks']['totp_validation_core_shared_secret']
    body = {
        'schema_version': 'sylph-tr.totp-wide-time-formal/2.0',
        'status': 'kernel_checked_arithmetic_projection',
        'source_statement_id': numeric['source_statement_id'],
        'source_obligation_id': numeric['source_obligation_id'],
        'source_sha256': task['source_candidate']['source_sha256'],
        'proposal_sha256': numeric['proposal_sha256'],
        'task_readiness_report_sha256': numeric['task_readiness_report_sha256'],
        'numeric_probe_evidence_sha256': numeric['evidence_sha256'],
        'numeric_adapter_sha256': numeric['numeric_adapter_sha256'],
        'theory_sha256': _file_sha256(theory_path),
        'lean_version': lean_version,
        'theorems': list(THEOREMS),
        'arithmetic_theorems_kernel_checked': True,
        'python_implementation_refinement_proved': False,
        'tamarin_trace_integration_proved': False,
        'source_to_model_mapping_reviewed': False,
        'security_verified_for_full_rfc': False,
        'runtime_admission_granted': False,
        'model_calls': 0,
        'lean_checks': 1,
        'scope': 'natural_number_time_step_arithmetic_and_one_wide_64_bit_encodable_counter',
        'excluded_scope': ['Python_to_Lean_refinement', 'HOTP_cryptographic_security',
                           'verifier_state_and_replay', 'Tamarin_trace_integration',
                           'independent_source_review', 'full_RFC_6238_conformance'],
    }
    return {**body, 'evidence_sha256': canonical_sha256(body)}


def validate_report(report, root=ROOT):
    if (not isinstance(report, dict)
            or report.get('evidence_sha256') != canonical_sha256({
                key: value for key, value in report.items() if key != 'evidence_sha256'})):
        raise ValueError('wide-time proof report hash differs')
    if report != build_report(root):
        raise ValueError('wide-time proof report differs from current source, theory or scope')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        default=ROOT / BASE / 'totp-wide-time-formal-v2.json')
    args = parser.parse_args()
    report = build_report()
    content = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
    if args.output.exists() and args.output.read_text(encoding='utf8') != content:
        raise ValueError('existing wide-time formal report differs; choose a new versioned output')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists():
        args.output.write_text(content, encoding='utf8')
    print(json.dumps({'lean_checks': report['lean_checks'],
                      'arithmetic_theorems_kernel_checked': True,
                      'python_implementation_refinement_proved': False,
                      'output': str(args.output)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
