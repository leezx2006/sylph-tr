"""Offline source-first relation proposals and read-only six-module alignment.

Exit 0 means no proposal or mapping gap was found, never semantic approval.
Exit 1 means independent source review is required. Exit 2 means invalid or
stale input, or an existing output. This command never calls a model.
"""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
from sylph_tr.requirements.layer1_language_relations import (
    build_language_relation_record, validate_language_relation_record,
)


def _read_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def _publish(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write('\n')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path,
                        help='Exact English text, or a source-version JSON manifest')
    parser.add_argument('--candidate', type=Path, help='Optional six-module candidate JSON')
    parser.add_argument('--relation-record', type=Path,
                        help='Validate an existing immutable source record')
    parser.add_argument('--record-output', type=Path,
                        help='Create a new immutable source record')
    parser.add_argument('--output', type=Path, help='Create a new alignment report')
    args = parser.parse_args(argv)
    try:
        if (args.relation_record is None and args.record_output is None
                or args.candidate is None and args.output is not None
                or args.candidate is not None and args.output is None
                or args.relation_record is not None and args.record_output is not None):
            raise ValueError('language_relation.cli.input: choose a record source and matching candidate/output')
        outputs = [path for path in (args.record_output, args.output) if path is not None]
        if len({path.resolve() for path in outputs}) != len(outputs) or any(path.exists() for path in outputs):
            raise ValueError('language_relation.cli.output: output already exists or paths overlap')
        source = (_read_json(args.source) if args.source.suffix.lower() == '.json'
                  else args.source.read_text(encoding='utf-8-sig'))
        if args.relation_record is not None:
            record = _read_json(args.relation_record)
            validate_language_relation_record(record, source)
        else:
            record = build_language_relation_record(source)
        report = None
        if args.candidate is not None:
            report = check_language_alignment(record, _read_json(args.candidate), source=source)
        if args.record_output is not None:
            _publish(args.record_output, record)
        if args.output is not None:
            _publish(args.output, report)
        print(json.dumps({'status': 'needs_review' if record['relations'] or record['requirements']
                          or record['unresolved_cues']
                          or report and report['diagnostics'] else 'unassessed',
            'record_sha256': record['record_sha256'],
            'report_sha256': report['report_sha256'] if report else None,
            'source_statements': len(record['statements']),
            'relation_proposals': len(record['relations']),
            'unresolved_cues': len(record['unresolved_cues']),
            'diagnostics': len(report['diagnostics']) if report else None,
            'semantic_fidelity_passed': False, 'handoff_authorized': False,
            'model_calls': 0}, ensure_ascii=False))
        return int(bool(record['relations'] or record['requirements'] or record['unresolved_cues']
                        or report and report['diagnostics']))
    except (ValueError, KeyError, TypeError, OSError, json.JSONDecodeError) as exc:
        print(json.dumps({'status': 'input_error', 'message': str(exc),
                          'semantic_fidelity_passed': False}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
