"""Independent real-prover counterexamples for local equality and DH identity.

Fresh directory only; no LLM, historical cache, catalog or certification. The
four hand-written models isolate the two disputed inference rules. They are
not evidence that arbitrary compiled plans faithfully implement requirements.
"""
from __future__ import annotations
import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from sylph_tr.verification.checker import CheckConfig, check_file
from sylph_tr.verification.proofs import ProofConfig, run_proof
from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint


def sha(data):
    return hashlib.sha256(data).hexdigest()


EQUALITY = '''theory Equality_SCOPE
begin
builtins: signing
rule Setup:
 [ Fr(~sk) ] --> [ !Ltk('Alice', ~sk), !Pk('Alice', pk(~sk)), Out(pk(~sk)) ]
rule Sender:
 [ !Ltk('Alice', sk), Fr(~n) ]
 --[ Running(~n), Eq(~n, ~n) ]-> [ Out(<~n, ~n, sign(~n, sk)>) ]
rule Receiver:
 [ !Pk('Alice', pub), In(<x, y, sig>) ]
 --[ Eq(verify(sig, y, pub), true), Commit(x) LOCAL_CHECK ]-> []
// This restriction implements the explicit comparisons, not an attack filter.
restriction Equality:
 "All x y #i. Eq(x,y) @i ==> x = y"
lemma Reach: exists-trace
 "Ex n #i. Commit(n) @i"
lemma Agreement:
 "All n #i. Commit(n) @i ==> Ex #j. Running(n) @j & j < i"
end
'''

DH = '''theory Dh_SUBJECT
begin
builtins: signing, diffie-hellman
rule Setup:
 [ Fr(~a), Fr(~b) ] --> [ !Ltk('Alice', ~a), !Ltk('Bob', ~b),
 !Pk('Alice', pk(~a)), !Pk('Bob', pk(~b)), Out(<pk(~a),pk(~b)>) ]
rule BobOffer:
 [ !Ltk('Bob', sk), Fr(~b) ]
 --[ Offered('g'^~b) ]-> [ Out(<'g'^~b, sign(<'Bob','Alice','g'^~b>,sk)>) ]
rule AliceAccept:
 let own = sign(<'Bob','Alice',X>,ska)
 in
 [ !Ltk('Alice', ska), !Pk('Bob', pkb), Fr(~a), In(<X,sig>) ]
 --[ Eq(VERIFY_TERM,true), Secret(X^~a), Done('g'^~a,X) ]-> [ Out('g'^~a) ]
restriction Equality:
 "All x y #i. Eq(x,y) @i ==> x = y"
lemma Reach: exists-trace
 "Ex k #i. Secret(k) @i"
lemma Secrecy:
 "All k #i. Secret(k) @i ==> not (Ex #j. K(k) @j)"
end
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    tamarin = str(ROOT / 'tools/environment/tamarin-wsl.cmd')
    report = {'llm_calls': 0, 'cache_hits': 0, 'old_output_reparses': 0, 'new_proof_calls': 0,
        'cases': [], 'scope': 'independent hand-written models, not full compiler refinement',
        'strict_acceptance': False, 'timeout_seconds': 60,
        'toolchain_before': collect_proof_toolchain_fingerprint(tamarin)}
    head = subprocess.run(['git', 'rev-parse', '--verify', 'HEAD'], cwd=ROOT, capture_output=True, text=True)
    report['git_head'] = head.stdout.strip() if head.returncode == 0 else None
    report['git_status'] = subprocess.check_output(['git', 'status', '--short'], cwd=ROOT, text=True, encoding='utf-8')
    files = [Path(__file__), ROOT/'src/sylph_tr/compiler/semantic_action_elaboration.py',
        ROOT/'src/sylph_tr/compiler/semantic_evidence.py', ROOT/'src/sylph_tr/verification/proofs.py']
    report['source_sha256'] = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files}
    def save():
        (out/'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    save()
    runtime = report['toolchain_before'].get('runtime', {})
    if runtime.get('tamarin_version') != '1.12.0' or runtime.get('maude_version') != '3.2.1':
        raise RuntimeError('Requested existing toolchain could not be authenticated; see report')
    for name, source, goal, expected in [
        ('equality_bad', EQUALITY.replace('SCOPE','Bad').replace('LOCAL_CHECK',''), 'Agreement', 'falsified'),
        ('equality_good', EQUALITY.replace('SCOPE','Good').replace('LOCAL_CHECK',', Eq(x,y)'), 'Agreement','verified'),
        ('dh_bad', DH.replace('SUBJECT','SelfSigned').replace('VERIFY_TERM', "verify(own,<'Bob','Alice',X>,pk(ska))"), 'Secrecy','falsified'),
        ('dh_good', DH.replace('SUBJECT','PeerSigned').replace('VERIFY_TERM', "verify(sig,<'Bob','Alice',X>,pkb)"), 'Secrecy','verified'),
    ]:
        model = out/(name+'.spthy')
        model.write_bytes(source.encode('utf-8'))
        row = {'name': name, 'model_sha256': sha(model.read_bytes()), 'proofs': []}
        report['cases'].append(row)
        row['static'] = asdict(check_file(model, CheckConfig(tamarin=tamarin, timeout_seconds=60, max_output_chars=1_000_000)))
        save()
        for lemma, quantifier, want in [('Reach','exists-trace','verified'), (goal,'all-traces',expected)]:
            result = asdict(run_proof(model, lemma, quantifier,
                ProofConfig(tamarin=tamarin, timeout_seconds=60, max_output_chars=1_000_000)))
            report['new_proof_calls'] += 1
            result.update(expected=want, stdout_sha256=sha(result['stdout'].encode()),
                          stderr_sha256=sha(result['stderr'].encode()))
            result['expectation_met'] = result['status'] == want and result['return_code'] == 0
            row['proofs'].append(result)
            save()
            print(json.dumps({'case':name, 'lemma':lemma, 'status':result['status'], 'expected':want}), flush=True)
    report['toolchain_after'] = collect_proof_toolchain_fingerprint(tamarin)
    report['all_expectations_met'] = all(r['static']['status'] == 'passed' and r['static']['return_code'] == 0
        and all(p['expectation_met'] for p in r['proofs']) for r in report['cases'])
    save()
    return 0 if report['all_expectations_met'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
