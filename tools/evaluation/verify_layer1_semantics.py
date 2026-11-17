"""Run read-only English statement checks, using optional pinned expectations.

Exit 0 means no rule difference or source hint was found, not semantic approval.
Exit 1 means review is needed. Exit 2 means malformed input, stale binding or an
existing output. No model/prover requests or historical writes are performed.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from sylph_tr.requirements.statement_semantics import check_statement_semantics


def load_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def main():
    sys.stdout.reconfigure(encoding='utf8')
    sys.stderr.reconfigure(encoding='utf8')
    parser = argparse.ArgumentParser(description=__doc__)
    sources = parser.add_mutually_exclusive_group(required=True)
    sources.add_argument('--case-file', type=Path, help='JSON containing source_text and candidate')
    sources.add_argument('--source', type=Path, help='Exact English text; .json selects a source-version manifest')
    parser.add_argument('--candidate', type=Path, help='Candidate JSON, required with --source')
    parser.add_argument('--contract', type=Path, help='Optional exact, source/candidate/checker-bound expectations')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.case_file is not None:
            if args.candidate is not None:
                raise ValueError('semantic.cli.input: case-file already supplies the candidate')
            data = load_json(args.case_file)
            source, candidate = data['source_text'], data['candidate']
        else:
            if args.candidate is None:
                raise ValueError('semantic.cli.input: --source requires --candidate')
            source = (load_json(args.source) if args.source.suffix.lower() == '.json'
                      else args.source.read_text(encoding='utf-8-sig'))
            candidate = load_json(args.candidate)
        expectations = load_json(args.contract) if args.contract else None
        report = check_statement_semantics(candidate, source_text=source, contract=expectations)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x', encoding='utf8') as stream:
            stream.write(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
        print(json.dumps({'status':report['status'], 'output':str(args.output),
            'statements':len(report['statement_results']), 'diagnostics':len(report['diagnostics']),
            'report_sha256':report['report_sha256'], 'semantic_fidelity_passed':False,
            'model_calls':0}, ensure_ascii=False))
        if report['status'] == 'invalid_input':
            return 2
        return int(bool(report['diagnostics'] or report['coverage']['unclassified_source_segments']))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        print(json.dumps({'status':'input_error', 'message':str(exc),
                          'semantic_fidelity_passed':False}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
