"""Export an offline, uncompiled source-operation proof request; never dispatch a model."""
import argparse
import json
from pathlib import Path

from sylph_tr.verification.source_atomic_instance import export_source_atomic_instance
from sylph_tr.verification.proof_input_json import (
    load_proof_inputs, require_new_input_artifacts, write_input_artifacts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', type=Path, help='JSON object containing environment, plan and actual projection')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    document = load_proof_inputs(args.inputs)
    value = document.value
    require_new_input_artifacts(args.output)
    result = export_source_atomic_instance(args.output, value['environment'], value['plan'], value['projection'])
    receipt_path = write_input_artifacts(args.output, document)
    print(json.dumps({**{key: result[key] for key in ('lean_path', 'request_path', 'proof_status', 'proof_authority')},
        'input_receipt_path': receipt_path}, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
