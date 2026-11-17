"""Version the v11 task checklist with RFC 6238's mandatory wide-T support.

The frozen v5 report is checked and retained. This analyst checklist still
cannot approve source semantics, task sufficiency, or generation admission.
"""

import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sylph_tr.hashing import canonical_sha256
from build_rfc_task_readiness import FOLDER, _obligation, build_report as build_v5


def _read(path):
    return json.loads(path.read_text(encoding='utf8'))


def build_report(root=ROOT):
    root = Path(root)
    path = root / FOLDER / 'rfc-task-readiness-v5.json'
    previous = _read(path)
    if previous != build_v5(root, candidate_revision='v11'):
        raise ValueError('stale or changed v5 task readiness report')
    proposal = _read(root / FOLDER / 'real-source-review-v11/rfc6238_fragment-proposal.json')
    task = previous['tasks']['totp_validation_core_shared_secret']
    if task['source_candidate']['proposal_sha256'] != canonical_sha256(proposal):
        raise ValueError('stale or changed TOTP candidate')
    statements = {row['id']: row for row in proposal['structure']['statements']}
    statement = statements['time_range_after_2038']
    quote = ' '.join(span['quote'] for span in statement['source']['spans'])
    if (statement['status'] != 'unsupported' or statement['fact_ids']
            or 'MUST support a time value T' not in quote):
        raise ValueError('wide-T source obligation changed; review a new candidate')
    obligation = _obligation(
        identity='wide_time_step_support', kind='source_requirement', fact_ids=[],
        statement_id='time_range_after_2038', facts={}, statements=statements,
        machine_enforced=False, condition='algorithm_supports_wide_time_step')
    obligation['independent_interpretation_review_needed'] = True

    body = deepcopy(previous)
    body.pop('report_sha256')
    body['schema_version'] = 'sylph-tr.rfc-task-readiness/6.0'
    body['previous_report_sha256'] = previous['report_sha256']
    current = body['tasks']['totp_validation_core_shared_secret']
    current['source_obligations'].append(obligation)
    for field in ('blocking_source_obligation_ids', 'blocking_model_obligation_ids',
                  'blocking_interpretation_review_obligation_ids'):
        current[field].append(obligation['id'])
    return {**body, 'report_sha256': canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        default=ROOT / FOLDER / 'rfc-task-readiness-v6.json')
    args = parser.parse_args()
    report = build_report()
    content = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
    if args.output.exists() and args.output.read_text(encoding='utf8') != content:
        raise ValueError('existing v6 report differs; choose a new versioned output')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists():
        args.output.write_text(content, encoding='utf8')
    print(json.dumps({'tasks': len(report['tasks']),
                      'totp_core_obligations': len(report['tasks'][
                          'totp_validation_core_shared_secret']['source_obligations']),
                      'runtime_admission_granted': False,
                      'output': str(args.output)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
