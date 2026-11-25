"""Run a fresh registered paired architecture-utility experiment."""
import argparse
import os
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'src'))
from sylph_tr.evaluation.structure_utility import register, UtilityExperiment, report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--authorize-model-calls', action='store_true',
        help='Explicit authorization for this invocation: at most eight real model calls under the recorded budget')
    args=parser.parse_args(); output=args.output.resolve()
    # Opt-in is supplied in this command's environment. No machine settings change.
    proxy=os.environ.get('HTTPS_PROXY')
    manifest,cases=register(ROOT,output,proxy,authorize_model_calls=args.authorize_model_calls)
    if not args.authorize_model_calls:
        print('PREPARED ONLY: real execution requires --authorize-model-calls',output,flush=True)
        return
    experiment=UtilityExperiment(ROOT,output,manifest,cases)
    results=experiment.execute(); report(output,manifest,results)
    print('RECORDED',output,flush=True)


if __name__=='__main__': main()
