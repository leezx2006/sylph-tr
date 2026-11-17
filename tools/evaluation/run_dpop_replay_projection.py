"""Run real Tamarin on bounded D0-D4 replay states, not RFC 9449 parsing.

Every Grant assumes the separate Python resource gate has already accepted
the request. The theories prove only the stated local replay-state behavior.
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
from sylph_tr.verification.dpop_resource_gate import DpopResourceGate


FOLDER = Path('artifacts/layer1-handoff-20260923')
PROFILES = ('D0', 'D1', 'D2', 'D3', 'D4')
FRESHNESS_POLICY = {'D0': 'iat', 'D1': 'iat', 'D2': 'server_issued_nonce',
                    'D3': 'server_issued_nonce', 'D4': 'iat'}
NAMES = {profile: f'dpop-{profile.lower()}-replay-v1.spthy' for profile in PROFILES}
NAMES['D1_without_seen'] = 'dpop-d1-without-seen-v1.spthy'
EXPECTED = {
    'D0': {'GrantReachable', 'SameProofReplayReachable'},
    'D1': {'GrantReachable', 'NoSameJtiTwice'},
    'D2': {'GrantReachable', 'NoSameJtiTwice', 'SameNonceDistinctJtiReachable'},
    'D3': {'GrantReachable', 'SameProofReplayReachable'},
    'D4': {'GrantReachable', 'NoSameJtiTwicePerNode', 'CrossNodeReplayReachable'},
}
RESULT = re.compile(r'^  ([A-Za-z][A-Za-z0-9_]*) \((exists-trace|all-traces)\): '
                    r'(verified|falsified - found trace|analysis incomplete) \((\d+) steps\)$', re.M)
EXCLUDED = ['http_and_jwt_parsing', 'signature_crypto', 'token_issuance_or_validation',
            'all_13_gate_conditions', 'nonce_time_validation', 'distributed_atomic_ledger',
            'unbounded_uris_jtis_and_clients', 'independent_source_semantic_review',
            'full_RFC_9449_conformance']


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _check_freshness_policy():
    actual = {profile: ('server_issued_nonce' if DpopResourceGate(profile).freshness_mode
                        == 'nonce' else DpopResourceGate(profile).freshness_mode)
              for profile in PROFILES}
    if actual != FRESHNESS_POLICY:
        raise ValueError('DPoP freshness policy differs from the current gate adapter')


def _theory(profile, *, skip_seen=False):
    lines = [f'theory DPoPReplay{profile}{"WithoutSeen" if skip_seen else ""}V1',
             'begin', '', '/* Bounded replay projection; Grant presupposes a valid request. */', '']
    if profile in {'D0', 'D3'} or skip_seen:
        lines += ['rule Setup:', '  [ Fr(~ctx) ]', '  -->', '  [ !Context(~ctx) ]', '']
        if profile == 'D3':
            lines += ['rule Grant:', "  [ !Context(ctx), In('p1') ]",
                      "  --[ Grant(ctx, 'node', 'p1', 'j1', 'n') ]->", '  [ ]', '']
        else:
            lines += ['rule Grant:', "  [ !Context(ctx), In('p1') ]",
                      "  --[ Grant(ctx, 'node', 'p1', 'j1', 'none') ]->", '  [ ]', '']
    elif profile == 'D1':
        lines += ['rule Setup:', '  [ Fr(~ctx) ]', '  -->', '  [ Available(~ctx) ]', '',
                  'rule Grant:', "  [ Available(ctx), In('p1') ]",
                  "  --[ Grant(ctx, 'node', 'p1', 'j1', 'none') ]->", '  [ ]', '']
    elif profile == 'D2':
        lines += ['rule Setup:', '  [ Fr(~ctx) ]', '  -->',
                  '  [ Available1(~ctx), Available2(~ctx), !IssuedNonce(~ctx) ]', '',
                  'rule GrantFirst:', "  [ Available1(ctx), !IssuedNonce(ctx), In('p1') ]",
                  "  --[ Grant(ctx, 'node', 'p1', 'j1', 'n') ]->", '  [ ]', '',
                  'rule GrantSecond:', "  [ Available2(ctx), !IssuedNonce(ctx), In('p2') ]",
                  "  --[ Grant(ctx, 'node', 'p2', 'j2', 'n') ]->", '  [ ]', '']
    elif profile == 'D4':
        lines += ['rule Setup:', '  [ Fr(~ctx) ]', '  -->',
                  '  [ AvailableA(~ctx), AvailableB(~ctx) ]', '',
                  'rule GrantNodeA:', "  [ AvailableA(ctx), In('p1') ]",
                  "  --[ Grant(ctx, 'A', 'p1', 'j1', 'none') ]->", '  [ ]', '',
                  'rule GrantNodeB:', "  [ AvailableB(ctx), In('p1') ]",
                  "  --[ Grant(ctx, 'B', 'p1', 'j1', 'none') ]->", '  [ ]', '']
    else:
        raise ValueError('unknown replay profile')
    lines += ['lemma GrantReachable:', '  exists-trace',
              '  "Ex ctx node proof jti nonce #i. Grant(ctx,node,proof,jti,nonce) @ #i"', '']
    if profile in {'D0', 'D3'}:
        nonce = 'n' if profile == 'D3' else 'none'
        lines += ['lemma SameProofReplayReachable:', '  exists-trace',
                  f'  "Ex ctx #i #j. Grant(ctx, \'node\', \'p1\', \'j1\', \'{nonce}\') @ #i & '
                  f'Grant(ctx, \'node\', \'p1\', \'j1\', \'{nonce}\') @ #j & #i < #j"', '']
    if profile in {'D1', 'D2'}:
        lines += ['lemma NoSameJtiTwice:',
                  '  "All ctx n1 n2 p1 p2 j nonce1 nonce2 #i #j. '
                  'Grant(ctx,n1,p1,j,nonce1) @ #i & Grant(ctx,n2,p2,j,nonce2) @ #j '
                  '==> #i = #j"', '']
    if profile == 'D2':
        lines += ['lemma SameNonceDistinctJtiReachable:', '  exists-trace',
                  "  \"Ex ctx #i #j. Grant(ctx, 'node', 'p1', 'j1', 'n') @ #i & "
                  "Grant(ctx, 'node', 'p2', 'j2', 'n') @ #j & #i < #j\"", '']
    if profile == 'D4':
        lines += ['lemma NoSameJtiTwicePerNode:',
                  '  "All ctx node p1 p2 j nonce1 nonce2 #i #j. '
                  'Grant(ctx,node,p1,j,nonce1) @ #i & Grant(ctx,node,p2,j,nonce2) @ #j '
                  '==> #i = #j"', '',
                  'lemma CrossNodeReplayReachable:', '  exists-trace',
                  "  \"Ex ctx #i #j. Grant(ctx, 'A', 'p1', 'j1', 'none') @ #i & "
                  "Grant(ctx, 'B', 'p1', 'j1', 'none') @ #j & #i < #j\"", '']
    lines += ['end', '']
    return '\n'.join(lines)


def _models(root, *, create=False):
    for name in (*PROFILES, 'D1_without_seen'):
        model = _theory('D1', skip_seen=True) if name == 'D1_without_seen' else _theory(name)
        path = root / FOLDER / NAMES[name]
        if create and not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(model, encoding='utf8')
        if not path.exists() or path.read_text(encoding='utf8') != model:
            raise ValueError(name + ' replay projection differs from its generator')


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
        raise ValueError('real Tamarin result omitted or added a declared lemma')
    return rows


def _source(root):
    folder = root / FOLDER
    report = json.loads((folder / 'rfc-v11-source-verification-v1.json').read_text(encoding='utf8'))
    audit = json.loads((folder / 'real-source-review-v11/rfc9449_fragment-audit.json').read_text(encoding='utf8'))
    readiness = json.loads((folder / 'rfc-task-readiness-v6.json').read_text(encoding='utf8'))
    task = readiness.get('tasks', {}).get('dpop_bound_resource_access', {})
    if (report['report_sha256'] != canonical_sha256({
            key: value for key, value in report.items() if key != 'report_sha256'})
            or report['cases']['rfc9449_fragment']['proposal_sha256'] != audit['proposal_sha256']
            or report['cases']['rfc9449_fragment']['source_sha256'] != audit['source_sha256']
            or report.get('independent_semantic_review') is not False
            or report.get('runtime_admission_granted') is not False
            or readiness['report_sha256'] != canonical_sha256({
                key: value for key, value in readiness.items() if key != 'report_sha256'})
            or readiness.get('candidate_revision') != 'v11'
            or task.get('source_candidate', {}).get('proposal_sha256') != audit['proposal_sha256']
            or task.get('status') != 'incomplete'
            or readiness.get('runtime_admission_granted') is not False):
        raise ValueError('DPoP v11 source or task readiness differs from frozen candidate')
    return report, audit, readiness


def run_probe(root=ROOT, *, executable=None):
    _check_freshness_policy()
    _models(root, create=True)
    source, audit, readiness = _source(root)
    tool = _tamarin(executable)
    version = next((line for line in _invoke(tool, ['--version'], root).splitlines()
                    if line.startswith('tamarin-prover ')), None)
    if not version:
        raise ValueError('real Tamarin version is unavailable')
    profiles = {}
    for profile in PROFILES:
        output = _invoke(tool, [str(FOLDER / NAMES[profile]).replace('\\', '/'),
                                '--prove', '--quit-on-warning'], root)
        lemmas = _summary(output, EXPECTED[profile])
        if any(item['result'] != 'verified' for item in lemmas.values()):
            raise ValueError(profile + ' replay projection has an unproved lemma')
        profiles[profile] = {'theory_sha256': _sha(root / FOLDER / NAMES[profile]),
                             'lemmas': lemmas}
    mutant = 'D1_without_seen'
    output = _invoke(tool, [str(FOLDER / NAMES[mutant]).replace('\\', '/'),
                            '--prove=NoSameJtiTwice', '--quit-on-warning'], root)
    negative = _summary(output, EXPECTED['D1'])['NoSameJtiTwice']
    if negative['result'] != 'falsified - found trace':
        raise ValueError('D1 without Seen did not expose a replay trace')
    body = {
        'schema_version': 'sylph-tr.dpop-replay-projection/4.0',
        'status': 'bounded_replay_state_development_probe',
        'source_candidate_revision': 'v11',
        'source_verification_sha256': source['report_sha256'],
        'source_sha256': audit['source_sha256'],
        'proposal_sha256': audit['proposal_sha256'],
        'task_readiness_sha256': readiness['report_sha256'],
        'task_readiness_status': 'incomplete',
        'source_to_model_mapping_reviewed': False,
        'gate_adapter_sha256': _sha(root / 'src/sylph_tr/verification/dpop_resource_gate.py'),
        'freshness_policy': dict(FRESHNESS_POLICY),
        'tamarin_version': version,
        'profiles': profiles,
        'negative_control': {**negative, 'mutation': 'D1_without_seen',
                             'theory_sha256': _sha(root / FOLDER / NAMES[mutant])},
        'excluded_scope': list(EXCLUDED),
        'runtime_admission_granted': False,
        'semantic_fidelity_verified': False,
        'full_rfc_9449_conformance_proved': False,
        'model_calls': 0,
        'prover_calls': 6,
    }
    return {**body, 'evidence_sha256': canonical_sha256(body)}


def validate_report(report, root=ROOT):
    _check_freshness_policy()
    _models(root)
    source, audit, readiness = _source(root)
    if (not isinstance(report, dict)
            or report.get('evidence_sha256') != canonical_sha256({
                key: value for key, value in report.items() if key != 'evidence_sha256'})
            or report.get('schema_version') != 'sylph-tr.dpop-replay-projection/4.0'
            or report.get('status') != 'bounded_replay_state_development_probe'
            or report.get('source_candidate_revision') != 'v11'
            or report.get('source_verification_sha256') != source['report_sha256']
            or report.get('source_sha256') != audit['source_sha256']
            or report.get('proposal_sha256') != audit['proposal_sha256']
            or report.get('task_readiness_sha256') != readiness['report_sha256']
            or report.get('task_readiness_status') != 'incomplete'
            or report.get('source_to_model_mapping_reviewed') is not False
            or report.get('gate_adapter_sha256') != _sha(
                root / 'src/sylph_tr/verification/dpop_resource_gate.py')
            or report.get('freshness_policy') != FRESHNESS_POLICY
            or report.get('excluded_scope') != EXCLUDED
            or report.get('runtime_admission_granted') is not False
            or report.get('semantic_fidelity_verified') is not False
            or report.get('full_rfc_9449_conformance_proved') is not False
            or report.get('model_calls') != 0 or report.get('prover_calls') != 6
            or set(report.get('profiles', {})) != set(PROFILES)):
        raise ValueError('DPoP projection report checksum, source or authority differs')
    for profile in PROFILES:
        row = report['profiles'][profile]
        if (row.get('theory_sha256') != _sha(root / FOLDER / NAMES[profile])
                or set(row.get('lemmas', {})) != EXPECTED[profile]
                or any(lemma.get('result') != 'verified' for lemma in row['lemmas'].values())):
            raise ValueError(profile + ' proof result differs from generated theory')
    negative = report.get('negative_control', {})
    if (negative.get('result') != 'falsified - found trace'
            or negative.get('mutation') != 'D1_without_seen'
            or negative.get('theory_sha256') != _sha(root / FOLDER / NAMES['D1_without_seen'])):
        raise ValueError('DPoP negative control differs from its theory')
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        default=ROOT / FOLDER / 'dpop-resource-replay-projection-v4.json')
    args = parser.parse_args()
    report = run_probe()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.output.exists() and json.loads(args.output.read_text(encoding='utf8')) != report:
        raise ValueError('refusing to overwrite a different versioned proof report')
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf8')
    validate_report(report)
    print(json.dumps({'verified_lemmas': {k: len(v['lemmas']) for k, v in report['profiles'].items()},
                      'negative_control': report['negative_control']['result'],
                      'prover_calls': report['prover_calls'], 'output': str(args.output)},
                     ensure_ascii=False))


if __name__ == '__main__':
    main()
