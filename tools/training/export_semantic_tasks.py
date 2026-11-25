"""Validate/export semantic-task records without training or loading weights."""
import argparse
import json
from pathlib import Path

from sylph_tr.training import validate_dataset, export_sft_rows, build_manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--records', required=True, type=Path, help='JSON array or JSONL dataset')
    parser.add_argument('--output', required=True, type=Path, help='New output directory; existing paths are refused')
    args = parser.parse_args()
    text = args.records.read_text(encoding='utf-8-sig')
    rows = json.loads(text) if text.lstrip().startswith('[') else [json.loads(line) for line in text.splitlines() if line.strip()]
    report = validate_dataset(rows)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output/'validation.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    if not report['passed']:
        raise SystemExit('Dataset rejected; inspect validation.json. No training file was produced.')
    exported = export_sft_rows(rows)
    (args.output/'train.jsonl').write_text(''.join(json.dumps(r,ensure_ascii=False)+'\n' for r in exported),encoding='utf-8')
    (args.output/'manifest.json').write_text(json.dumps(build_manifest(rows,report),ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({'samples':len(rows),'training_rows':len(exported),'model_weights_loaded':False,
                      'semantic_quality_evaluated':False,'output':str(args.output.resolve())}))


if __name__ == '__main__':
    main()
