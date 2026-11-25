"""Export an uncompiled V6 source/registry/formula request without dispatch."""
import argparse
import json
from pathlib import Path

from sylph_tr.verification.source_stateful_v6 import export
from sylph_tr.verification.proof_input_json import (
    load_proof_inputs, require_new_input_artifacts, write_input_artifacts)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    document=load_proof_inputs(args.inputs)
    value=document.value
    require_new_input_artifacts(args.output)
    result=export(args.output,value['environment'],value['plan'],value['projection'])
    receipt_path=write_input_artifacts(args.output,document)
    print(json.dumps({**{key:result[key] for key in ('lean_path','request_path','proof_status','proof_authority')},
        'input_receipt_path':receipt_path},ensure_ascii=False))
    return 0


if __name__=='__main__': raise SystemExit(main())
