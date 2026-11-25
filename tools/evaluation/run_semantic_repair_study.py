"""Prepare or execute bounded local semantic/repair controls; no model/Tamarin."""
import argparse
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'src'))
from sylph_tr.evaluation.semantic_repair_study import prepare, run_offline


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=['prepare','offline'])
    parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--prepared',type=Path)
    parser.add_argument('--lean',action='store_true',help='Use existing local Lean only; no download')
    args=parser.parse_args()
    if args.mode=='prepare':
        if args.lean or args.prepared: parser.error('prepare performs zero external calls')
        result=prepare(ROOT,args.output)
        print('PREPARED',result['manifest_sha256'],args.output)
    else:
        if args.prepared is None: parser.error('--prepared required')
        output_existed=args.output.exists()
        try:
            result=run_offline(ROOT,args.prepared,args.output,lean=args.lean)
        except (ValueError,RuntimeError,OSError,KeyboardInterrupt) as error:
            if not output_existed and args.output.is_dir():
                from sylph_tr.evaluation.semantic_repair_study import dump
                dump(args.output/'run-failure.json',dict(status='cancelled' if isinstance(error,KeyboardInterrupt) else 'failed',
                    error_type=type(error).__name__,detail=str(error),accepted=False,
                    registered_matrix='see prepared manifest; partial files are not a completed run',
                    actual_model_calls=0,actual_tamarin_calls=0))
            raise
        print('RECORDED',args.output,'model_calls',result['real_model_calls'],'tamarin_calls',result['real_tamarin_calls'])


if __name__=='__main__': main()
