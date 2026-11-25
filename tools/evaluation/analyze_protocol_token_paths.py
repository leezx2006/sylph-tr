"""Read existing model-call evidence and replay repair projection, without APIs."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'src'))
from sylph_tr.evaluation.token_paths import analyze_token_paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--calls', required=True, type=Path)
    parser.add_argument('--parents', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--max-bytes', type=int, default=100000)
    args = parser.parse_args()
    if not args.calls.is_dir() or (args.parents is not None and not args.parents.is_dir()):
        parser.error('calls and parents must be existing directories')
    if args.output.exists():
        parser.error('output must be a new file; existing evidence is never overwritten')
    report = analyze_token_paths(args.calls, parent_root=args.parents, max_bytes=args.max_bytes)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf-8') as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    print(json.dumps(dict(unique_calls=report['unique_calls'], accounting_errors=report['accounting_errors'],
                         replay_summary=report['replay_summary']), ensure_ascii=False, indent=2))
    return int(bool(report['accounting_errors']) or any(r['status'] == 'replay_error' for r in report['repair_replays']))


if __name__ == '__main__':
    raise SystemExit(main())
