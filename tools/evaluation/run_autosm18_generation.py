"""Run a new pinned AutoSM 18-task generation-only component pilot."""
import argparse
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'src'))
from sylph_tr.evaluation.autosm18_generation import register, Runner, report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    manifest,cases=register(ROOT,args.inputs.resolve(),args.output.resolve())
    runner=Runner(ROOT,args.output.resolve(),manifest,cases)
    results=runner.execute(); report(args.output.resolve(),results)
    print('RECORDED',args.output.resolve(),flush=True)


if __name__=='__main__': main()
