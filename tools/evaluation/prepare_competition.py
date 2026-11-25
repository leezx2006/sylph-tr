"""Public offline preparation, integrity verification and descriptive accounting.

No execute option: real model/prover trials require separate authorization and
the normal user-confirmed workflow. --lean runs installed Lean only.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'src'))
from sylph_tr.evaluation.competition_readiness import prepare, write_bundle, verify_bundle, source_identity


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest='command',required=True)
    prep=commands.add_parser('prepare')
    prep.add_argument('--output',type=Path,required=True)
    prep.add_argument('--lean',action='store_true',help='Actual installed Lean finite checks and closed instances; no Tamarin/model')
    verify=commands.add_parser('verify')
    verify.add_argument('--bundle',type=Path,required=True)
    summary=commands.add_parser('summarize')
    summary.add_argument('--plan',type=Path,required=True)
    summary.add_argument('--records',type=Path,required=True)
    args=parser.parse_args()
    if args.command=='verify':
        print(json.dumps(verify_bundle(args.bundle,ROOT)))
        return 0
    if args.command=='summarize':
        from sylph_tr.evaluation.competition_records import summarize
        print(json.dumps(summarize(json.loads(args.plan.read_text(encoding='utf-8')),
            json.loads(args.records.read_text(encoding='utf-8'))),ensure_ascii=False))
        return 0
    if args.output.exists(): parser.error('Choose a new output directory')
    report=prepare(ROOT)
    write_bundle(report,args.output)
    if args.lean:
        from sylph_tr.evaluation.competition_lean import check_public_instances
        checks=check_public_instances(report,args.output/'lean')
        (args.output/'lean-result.json').write_text(json.dumps(checks,ensure_ascii=False,indent=2),encoding='utf-8')
        # Lean files are a separate evidence directory. Rebuild the bundle index
        # only after all actual results exist, including failure logs.
        import hashlib
        index=json.loads((args.output/'bundle-index.json').read_text())
        index['files']={p.relative_to(args.output).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(args.output.rglob('*')) if p.is_file() and p.name!='bundle-index.json'}
        (args.output/'bundle-index.json').write_text(json.dumps(index,indent=2),encoding='utf-8')
        if not checks['all_checks_passed']:
            print(json.dumps({'status':'lean_incomplete','accepted':False,'details':'lean-result.json'}))
            return 1
    if source_identity(ROOT)!=report['source_identity']:
        raise ValueError('competition.source_changed_during_execution')
    print(json.dumps({'output':str(args.output),'all_offline_expectations_met':report['all_offline_expectations_met'],
        'model_calls':0,'tamarin_calls':0,'accepted':False,'user_confirmed':False}))
    return 0 if report['all_offline_expectations_met'] else 1


if __name__=='__main__':
    raise SystemExit(main())
