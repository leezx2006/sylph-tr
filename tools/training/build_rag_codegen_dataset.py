"""Collect/check RAG code-generation data; never train or call a remote model."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'src'))
from sylph_tr.training.code_dataset import collect,verify,evaluate,recheck


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='command',required=True)
    b=sub.add_parser('build');b.add_argument('--output',type=Path,required=True)
    b.add_argument('--count',type=int,default=300);b.add_argument('--snapshot',type=Path)
    b.add_argument('--tokenizer',type=Path);b.add_argument('--tamarin')
    b.add_argument('--lean-limit',type=int,default=300);b.add_argument('--output-budget',type=int,default=4096)
    b.add_argument('--wall-seconds',type=int,default=3600)
    b.add_argument('--check-workers',type=int,default=1)
    b.add_argument('--cohort',choices=['pilot','composition'],default='pilot')
    v=sub.add_parser('verify');v.add_argument('--dataset',type=Path,required=True)
    e=sub.add_parser('evaluate');e.add_argument('--dataset',type=Path,required=True)
    e.add_argument('--predictions',type=Path,required=True);e.add_argument('--output',type=Path,required=True)
    e.add_argument('--tamarin');e.add_argument('--lean-limit',type=int,default=0)
    r=sub.add_parser('recheck');r.add_argument('--dataset',type=Path,required=True)
    r.add_argument('--output',type=Path,required=True);r.add_argument('--tamarin',required=True)
    r.add_argument('--reviews',type=Path)
    a=p.parse_args()
    if a.command=='build':r=collect(ROOT,a.output,count=a.count,snapshot=a.snapshot,tokenizer_path=a.tokenizer,
        tamarin=a.tamarin,lean_limit=a.lean_limit,output_budget=a.output_budget,wall_seconds=a.wall_seconds,check_workers=a.check_workers,cohort=a.cohort)
    elif a.command=='verify':r=verify(a.dataset)
    elif a.command=='evaluate':r=evaluate(ROOT,a.dataset,a.predictions,a.output,tamarin=a.tamarin,lean_limit=a.lean_limit)
    else:r=recheck(ROOT,a.dataset,a.output,tamarin=a.tamarin,reviews=a.reviews)
    print(json.dumps(r,ensure_ascii=False,indent=2))


if __name__=='__main__':main()
