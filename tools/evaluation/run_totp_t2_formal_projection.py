"""Prove a bounded value-level projection of the numeric TOTP verifier.

This is a three-step development experiment. HOTP values are computed by the
numeric adapter before Tamarin runs; Tamarin checks only state consumption and
window behavior. It does not prove HOTP cryptography, time synchronization,
online-guessing resistance, or full RFC 6238 conformance.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.totp_t2_acceptance import hotp


FOLDER = Path('artifacts/layer1-handoff-20260923')
KEY = b'12345678901234567890'  # Public development key; never use a deployed secret.
NAMES = {
    'standard': ('TotpT2NumericStandardV3', 'totp-t2-numeric-standard-v3.spthy'),
    'collision': ('TotpT2NumericCollisionV3', 'totp-t2-numeric-collision-v3.spthy'),
    'separated_collision': ('TotpT2SeparatedCollisionV3',
                            'totp-t2-separated-collision-v3.spthy'),
    'skip_used_value_check': ('TotpT2SkipUsedValueCheckV3',
                              'totp-t2-skip-used-value-check-v3.spthy'),
}
RESULT = re.compile(r'^  ([A-Za-z][A-Za-z0-9_]*) \((exists-trace|all-traces)\): '
                    r'(verified|falsified - found trace|analysis incomplete) \((\d+) steps\)$', re.M)
COMMON_LEMMAS = {'S0AcceptReachable', 'AtMostOncePerReceiveStep',
                 'NoReplayWhileMatchedStepEligible', 'StepS0ExpiredAtS2'}
POLICY = {'t0': 0, 'step_seconds': 30, 'past_steps': 1,
          'digest_name': 'sha1', 'digits': 8, 'start_step': 0,
          'modeled_steps': 3, 'credential_count_per_instance': 1,
          'value_resource': 'one_atomic_state_fact_with_value_and_expiry_ledger'}
V4_EXCLUDED_SCOPE = ['unbounded_time', 'HOTP_cryptographic_security',
                     'other_numeric_collision_patterns', 'clock_accuracy_or_synchronization',
                     'online_guessing', 'key_compromise', 'provisioning_protocol',
                     'independent_source_review', 'full_RFC_6238_conformance']
EXCLUDED_SCOPE = [*V4_EXCLUDED_SCOPE, 'wide_time_step_counter']


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _codes():
    return {
        'standard': [hotp(KEY, step, 'sha1', 8) for step in range(3)],
        'collision': ['12345678'] * 3,
        'separated_collision': ['12345678', '87654321', '12345678'],
    }


def _theory(name, codes, *, skip_used_value_check=False):
    if (len(codes) != 3 or any(not isinstance(code, str) or not re.fullmatch(r'[0-9]{8}', code)
                               for code in codes)):
        raise ValueError('bounded T2 projection requires three eight-digit OTP values')
    values = list(dict.fromkeys(codes))
    initial = (0, (None,) * len(values))
    states = {initial: 'q0'}
    queue = [initial]
    rules = []
    position = 0
    while position < len(queue):
        step, ledger = queue[position]
        state_name = states[(step, ledger)]
        position += 1

        def register(new_state):
            if new_state not in states:
                states[new_state] = 'q' + str(len(states))
                queue.append(new_state)
            return states[new_state]

        if step < 2:
            next_step = step + 1
            next_ledger = tuple(None if used_step is not None and used_step + 1 < next_step
                                else used_step for used_step in ledger)
            next_name = register((next_step, next_ledger))
            rules += [
                f'rule Advance{state_name}To{next_name}:',
                f"  [ VState(c, '{state_name}') ]",
                f"  --[ Advanced(c, 's{next_step}') ]->",
                f"  [ VState(c, '{next_name}') ]", '',
            ]
        window = range(max(0, step - 1), step + 1)
        for code in dict.fromkeys(codes[index] for index in window):
            value_index = values.index(code)
            if ledger[value_index] is not None and not skip_used_value_check:
                continue
            matched = max(index for index in window if codes[index] == code)
            next_ledger = list(ledger)
            next_ledger[value_index] = matched
            next_name = register((step, tuple(next_ledger)))
            rules += [
                f'rule Accept{state_name}V{value_index}:',
                f"  [ VState(c, '{state_name}'), In('{code}') ]",
                f"  --[ AcceptOTP(c, 's{step}', 's{matched}', '{code}') ]->",
                f"  [ VState(c, '{next_name}') ]", '',
            ]
    lines = [
        '/* Three-step numeric ledger automaton; source and limits are in its proof report. */',
        f'theory {name}', 'begin', '',
        'rule Provision:',
        '  [ Fr(~cred) ]',
        '  --[ Provisioned(~cred) ]->',
        "  [ VState(~cred, 'q0') ]", '',
    ]
    lines += rules
    lines += [
        'lemma S0AcceptReachable:', '  exists-trace',
        f'  "Ex c #i. AcceptOTP(c, \'s0\', \'s0\', \'{codes[0]}\') @ #i"', '',
        'lemma AtMostOncePerReceiveStep:',
        '  "All c r m1 m2 value #i #j. AcceptOTP(c, r, m1, value) @ #i & '
        'AcceptOTP(c, r, m2, value) @ #j ==> #i = #j"', '',
        'lemma NoReplayWhileMatchedStepEligible:',
        '  "All c r1 r2 m1 m2 value #i #j. '
        'AcceptOTP(c, r1, m1, value) @ #i & AcceptOTP(c, r2, m2, value) @ #j & '
        '#i < #j & '
        "((m1 = 's0' & (r2 = 's0' | r2 = 's1')) | "
        "(m1 = 's1' & (r2 = 's1' | r2 = 's2')) | "
        "(m1 = 's2' & r2 = 's2')) ==> F\"", '',
        'lemma StepS0ExpiredAtS2:',
        '  "All c value #i. AcceptOTP(c, \'s2\', \'s0\', value) @ #i ==> F"', '',
    ]
    if len(set(codes)) == 3:
        lines += [
            'lemma PreviousS0Reachable:', '  exists-trace',
            f'  "Ex c #i. AcceptOTP(c, \'s1\', \'s0\', \'{codes[0]}\') @ #i"', '',
            'lemma FreshNextValueAfterSuccessReachable:', '  exists-trace',
            f'  "Ex c #i #j. AcceptOTP(c, \'s0\', \'s0\', \'{codes[0]}\') @ #i & '
            f'AcceptOTP(c, \'s1\', \'s1\', \'{codes[1]}\') @ #j & #i < #j"', '',
            'lemma AtMostOneAcceptancePerValue:',
            '  "All c r1 r2 m1 m2 value #i #j. '
            'AcceptOTP(c, r1, m1, value) @ #i & '
            'AcceptOTP(c, r2, m2, value) @ #j ==> #i = #j"', '',
        ]
    if len(set(codes)) == 1:
        lines += [
            'lemma CurrentStepCollisionPriorityReachable:', '  exists-trace',
            f'  "Ex c #i. AcceptOTP(c, \'s1\', \'s1\', \'{codes[1]}\') @ #i"', '',
            'lemma NoStaleStepChoiceOnCollision:',
            '  "All c value #i. AcceptOTP(c, \'s1\', \'s0\', value) @ #i ==> F"', '',
            'lemma ReacceptAfterExpiryReachable:', '  exists-trace',
            f'  "Ex c #i #j. AcceptOTP(c, \'s0\', \'s0\', \'{codes[0]}\') @ #i & '
            f'AcceptOTP(c, \'s2\', \'s2\', \'{codes[2]}\') @ #j & #i < #j"', '',
        ]
    if codes[0] == codes[2] != codes[1]:
        lines += [
            'lemma PreviousS0Reachable:', '  exists-trace',
            f'  "Ex c #i. AcceptOTP(c, \'s1\', \'s0\', \'{codes[0]}\') @ #i"', '',
            'lemma FreshNextValueAfterSuccessReachable:', '  exists-trace',
            f'  "Ex c #i #j. AcceptOTP(c, \'s0\', \'s0\', \'{codes[0]}\') @ #i & '
            f'AcceptOTP(c, \'s1\', \'s1\', \'{codes[1]}\') @ #j & #i < #j"', '',
            'lemma AdjacentReceiptAfterMatchedStepExpiryReachable:', '  exists-trace',
            f'  "Ex c #i #j. AcceptOTP(c, \'s1\', \'s0\', \'{codes[0]}\') @ #i & '
            f'AcceptOTP(c, \'s2\', \'s2\', \'{codes[2]}\') @ #j & #i < #j"', '',
        ]
    lines += ['end', '']
    return '\n'.join(lines)


def _models(root, *, create=False):
    codes = _codes()
    cases = {
        'standard': _theory(NAMES['standard'][0], codes['standard']),
        'collision': _theory(NAMES['collision'][0], codes['collision']),
        'separated_collision': _theory(NAMES['separated_collision'][0],
                                       codes['separated_collision']),
        'skip_used_value_check': _theory(NAMES['skip_used_value_check'][0],
                                        codes['collision'], skip_used_value_check=True),
    }
    for case, model in cases.items():
        path = root / FOLDER / NAMES[case][1]
        if create and not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(model, encoding='utf8')
        if not path.exists() or path.read_text(encoding='utf8') != model:
            raise ValueError(case + ' T2 projection differs from its numeric adapter and model generator')
    return codes


def _tamarin(executable=None):
    if executable:
        return str(executable)
    if os.environ.get('TAMARIN_PROVER'):
        return os.environ['TAMARIN_PROVER']
    bridge = ROOT / 'tools/environment/tamarin-wsl.cmd'
    if sys.platform == 'win32' and bridge.is_file() and shutil.which('wsl.exe'):
        return str(bridge)
    found = shutil.which('tamarin-prover')
    if not found:
        raise ValueError('real tamarin-prover is unavailable')
    return found


def _invoke(tool, args, root):
    result = subprocess.run([tool, *args], cwd=root, capture_output=True,
                            text=True, encoding='utf8', errors='replace', timeout=180)
    if result.returncode:
        raise ValueError(f'real Tamarin exited {result.returncode}: {result.stderr[-1000:]}')
    return result.stdout


def _summary(output, expected):
    section = output.rsplit('summary of summaries:', 1)
    if len(section) != 2:
        raise ValueError('real Tamarin did not emit a proof summary')
    rows = {name: {'quantifier': quantifier, 'result': result, 'steps': int(steps)}
            for name, quantifier, result, steps in RESULT.findall(section[1])}
    if set(rows) != set(expected):
        raise ValueError('Tamarin result omitted or added a declared lemma')
    return rows


def _source(root, *, readiness_version=6):
    if readiness_version not in {5, 6}:
        raise ValueError('unsupported T2 task readiness revision')
    folder = root / FOLDER
    source_report = json.loads((folder / 'rfc-v11-source-verification-v1.json').read_text(encoding='utf8'))
    audit = json.loads((folder / 'real-source-review-v11/rfc6238_fragment-audit.json').read_text(encoding='utf8'))
    readiness = json.loads((folder / f'rfc-task-readiness-v{readiness_version}.json').read_text(encoding='utf8'))
    task = readiness.get('tasks', {}).get('totp_validation_core_shared_secret', {})
    obligations = task.get('source_obligations', [])
    if (source_report['report_sha256'] != canonical_sha256({
            k: v for k, v in source_report.items() if k != 'report_sha256'})
            or source_report['cases']['rfc6238_fragment']['proposal_sha256'] != audit['proposal_sha256']
            or source_report['cases']['rfc6238_fragment']['source_sha256'] != audit['source_sha256']
            or source_report.get('independent_semantic_review') is not False
            or source_report.get('runtime_admission_granted') is not False
            or readiness['report_sha256'] != canonical_sha256({
                k: v for k, v in readiness.items() if k != 'report_sha256'})
            or readiness.get('schema_version') != f'sylph-tr.rfc-task-readiness/{readiness_version}.0'
            or readiness.get('candidate_revision') != 'v11'
            or task.get('source_candidate', {}).get('proposal_sha256') != audit['proposal_sha256']
            or task.get('status') != 'incomplete'
            or (readiness_version == 6 and not any(
                row.get('id') == 'wide_time_step_support' for row in obligations))
            or readiness.get('runtime_admission_granted') is not False):
        raise ValueError('v11 TOTP source or task readiness differs from frozen candidate')
    return source_report, audit, readiness


def run_probe(root=ROOT, *, executable=None):
    codes = _models(root, create=True)
    source_report, audit, readiness = _source(root)
    tool = _tamarin(executable)
    version = next((line for line in _invoke(tool, ['--version'], root).splitlines()
                    if line.startswith('tamarin-prover ')), None)
    if not version:
        raise ValueError('real Tamarin version is unavailable')
    cases = {}
    for case in ('standard', 'collision', 'separated_collision'):
        expected = COMMON_LEMMAS | (
            {'PreviousS0Reachable', 'FreshNextValueAfterSuccessReachable',
             'AtMostOneAcceptancePerValue'} if case == 'standard' else
            {'PreviousS0Reachable', 'FreshNextValueAfterSuccessReachable',
             'AdjacentReceiptAfterMatchedStepExpiryReachable'}
            if case == 'separated_collision' else
            {'CurrentStepCollisionPriorityReachable', 'NoStaleStepChoiceOnCollision',
             'ReacceptAfterExpiryReachable'})
        output = _invoke(tool, [str(FOLDER / NAMES[case][1]).replace('\\', '/'),
                                '--prove', '--quit-on-warning'], root)
        lemmas = _summary(output, expected)
        if any(row['result'] != 'verified' for row in lemmas.values()):
            raise ValueError(case + ' T2 projection has an unproved lemma')
        cases[case] = {'codes': codes[case], 'theory_sha256': _sha256(root / FOLDER / NAMES[case][1]),
                       'lemmas': lemmas}
    mutant = 'skip_used_value_check'
    output = _invoke(tool, [str(FOLDER / NAMES[mutant][1]).replace('\\', '/'),
                            '--prove=AtMostOncePerReceiveStep', '--quit-on-warning'], root)
    negative = _summary(output, COMMON_LEMMAS | {
        'CurrentStepCollisionPriorityReachable', 'NoStaleStepChoiceOnCollision',
        'ReacceptAfterExpiryReachable'})['AtMostOncePerReceiveStep']
    if negative['result'] != 'falsified - found trace':
        raise ValueError('missing-used-check negative control did not find a replay trace')
    body = {
        'schema_version': 'sylph-tr.totp-t2-formal-projection/6.0',
        'status': 'bounded_numeric_value_projection_development_probe',
        'source_candidate_revision': 'v11',
        'source_verification_sha256': source_report['report_sha256'],
        'source_sha256': audit['source_sha256'],
        'proposal_sha256': audit['proposal_sha256'],
        'task_readiness_sha256': readiness['report_sha256'],
        'task_readiness_status': 'incomplete',
        'source_to_model_mapping_reviewed': False,
        'numeric_adapter_sha256': _sha256(root / 'src/sylph_tr/verification/totp_t2_acceptance.py'),
        'tamarin_version': version,
        'experiment_policy': dict(POLICY),
        'cases': cases,
        'negative_control': {**negative, 'theory_sha256': _sha256(root / FOLDER / NAMES[mutant][1]),
                             'mutation': 'skip_used_value_check'},
        'excluded_scope': list(EXCLUDED_SCOPE),
        'runtime_admission_granted': False,
        'semantic_fidelity_verified': False,
        'security_verified_for_full_rfc': False,
        'model_calls': 0,
        'prover_calls': 4,
    }
    return {**body, 'evidence_sha256': canonical_sha256(body)}


def validate_report(report, root=ROOT):
    codes = _models(root)
    schema_version = report.get('schema_version') if isinstance(report, dict) else None
    if schema_version not in {'sylph-tr.totp-t2-formal-projection/4.0',
                              'sylph-tr.totp-t2-formal-projection/5.0',
                              'sylph-tr.totp-t2-formal-projection/6.0'}:
        raise ValueError('unsupported T2 projection report version')
    historical = schema_version.endswith('/4.0')
    source_report, audit, readiness = _source(root, readiness_version=5 if historical else 6)
    expected_excluded = V4_EXCLUDED_SCOPE if historical else EXCLUDED_SCOPE
    expected_lemmas = {
        'standard': COMMON_LEMMAS | {'PreviousS0Reachable', 'FreshNextValueAfterSuccessReachable',
                                    'AtMostOneAcceptancePerValue'},
        'collision': COMMON_LEMMAS | {'CurrentStepCollisionPriorityReachable',
                                     'NoStaleStepChoiceOnCollision',
                                     'ReacceptAfterExpiryReachable'},
        'separated_collision': COMMON_LEMMAS | {'PreviousS0Reachable',
                                               'FreshNextValueAfterSuccessReachable',
                                               'AdjacentReceiptAfterMatchedStepExpiryReachable'},
    }
    if (not isinstance(report, dict)
            or report.get('evidence_sha256') != canonical_sha256({
                k: v for k, v in report.items() if k != 'evidence_sha256'})
            or report.get('schema_version') != schema_version
            or report.get('source_verification_sha256') != source_report['report_sha256']
            or report.get('source_sha256') != audit['source_sha256']
            or report.get('proposal_sha256') != audit['proposal_sha256']
            or report.get('task_readiness_sha256') != readiness['report_sha256']
            or report.get('task_readiness_status') != 'incomplete'
            or report.get('source_to_model_mapping_reviewed') is not False
            or report.get('numeric_adapter_sha256') != _sha256(
                root / 'src/sylph_tr/verification/totp_t2_acceptance.py')
            or report.get('status') != 'bounded_numeric_value_projection_development_probe'
            or report.get('source_candidate_revision') != 'v11'
            or report.get('experiment_policy') != POLICY
            or report.get('excluded_scope') != expected_excluded
            or report.get('runtime_admission_granted') is not False
            or report.get('semantic_fidelity_verified') is not False
            or report.get('security_verified_for_full_rfc') is not False
            or report.get('model_calls') != 0
            or report.get('prover_calls') != 4
            or set(report.get('cases', {})) != set(expected_lemmas)):
        raise ValueError('T2 projection report checksum, source or authority differs')
    for case, names in expected_lemmas.items():
        row = report['cases'][case]
        if (row.get('codes') != codes[case]
                or row.get('theory_sha256') != _sha256(root / FOLDER / NAMES[case][1])
                or set(row.get('lemmas', {})) != names
                or any(lemma.get('result') != 'verified' for lemma in row['lemmas'].values())):
            raise ValueError('T2 projection case differs from its theory or proof')
    negative = report.get('negative_control', {})
    if (negative.get('result') != 'falsified - found trace'
            or negative.get('mutation') != 'skip_used_value_check'
            or negative.get('theory_sha256') != _sha256(
                root / FOLDER / NAMES['skip_used_value_check'][1])):
        raise ValueError('T2 projection negative control is missing or changed')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tamarin', default=None)
    parser.add_argument('--output', type=Path,
                        default=ROOT / FOLDER / 'totp-t2-formal-projection-v6.json')
    args = parser.parse_args()
    report = validate_report(run_probe(executable=args.tamarin))
    content = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
    if args.output.exists() and args.output.read_text(encoding='utf8') != content:
        raise ValueError('existing T2 report differs; choose a new versioned output')
    if not args.output.exists():
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(content, encoding='utf8')
    print(json.dumps({'verified_lemmas': {k: len(v['lemmas']) for k, v in report['cases'].items()},
                      'negative_control': report['negative_control']['result'],
                      'prover_calls': report['prover_calls'], 'output': str(args.output)},
                     ensure_ascii=False))


if __name__ == '__main__':
    main()
