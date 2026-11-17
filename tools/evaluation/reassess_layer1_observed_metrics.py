"""Reassess frozen Layer 1 live reports without contacting a provider.

Historical report bytes remain immutable. The new record binds each old report,
request and call ledger, then distinguishes an unobserved result from failure.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.acceptance.host_contracts import HostContractStore
from sylph_tr.hashing import canonical_sha256, text_sha256
from tools.evaluation.run_rfc_v21_observed_extraction import (
    classify_failure_status, structure_observation_metrics,
)


CASES = {
    'recorded_20260926': {
        'totp': ROOT / 'artifacts/layer1-backend-repair-20260925/live-totp-post-english-20260926',
        'dpop': ROOT / 'artifacts/layer1-backend-repair-20260925/live-dpop-post-english-20260926',
    },
    'recorded_20260927': {
        'totp': ROOT / 'artifacts/layer1-backend-audit-20260925/live-totp-post-fix-20260927',
        'dpop': ROOT / 'artifacts/layer1-backend-audit-20260925/live-dpop-current-20260927',
    },
}


def read(path):
    return json.loads(path.read_text(encoding='utf8'))


def verify_durable_attempts(directory, report):
    root = directory / 'runtime/host-trust-v1'
    store = HostContractStore(root, {
        'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {},
    })
    durable = {}
    for folder in (root / 'clarifications').iterdir():
        for round_index in (0, 1, 2):
            attempt = store.load_extraction_attempt(folder.name, round_index)
            if attempt is not None:
                durable[(folder.name, round_index)] = attempt
    reported = {(row['clarification_id'], row['round_index']): row
                for row in report['attempts']}
    if durable.keys() != reported.keys() or len(reported) != len(report['attempts']):
        raise ValueError('frozen report attempt inventory differs from durable records')
    for key, attempt in durable.items():
        row = reported[key]
        if (row.get('attempt_sha256') != attempt.get('attempt_sha256')
                or row.get('original_response_sha256') !=
                    attempt.get('original_response_sha256')
                or row.get('candidate_sha256') != attempt.get('candidate_sha256')):
            raise ValueError('frozen report attempt differs from durable record')


def reassess():
    cohorts = {}
    for cohort, cases in CASES.items():
        rows = []
        for name, directory in cases.items():
            old = read(directory / 'report.json')
            request = read(directory / 'request.json')
            ledger = read(directory / 'call-ledger.json')
            if (old.get('request_sha256') != canonical_sha256(request)
                    or old.get('source_sha256') != text_sha256(request['natural_language'])
                    or not isinstance(old.get('attempts'), list)
                    or not isinstance(ledger, dict)):
                raise ValueError(f'{cohort}/{name}: frozen report binding changed')
            verify_durable_attempts(directory, old)
            if old.get('model_calls') != sum(
                    row.get('provider_called') is True
                    for rows in ledger.values() for row in rows):
                raise ValueError(f'{cohort}/{name}: frozen call ledger changed')
            metrics = structure_observation_metrics(old['attempts'])
            rows.append({
                'case': name,
                'artifact': directory.relative_to(ROOT).as_posix(),
                'historical_report_sha256': canonical_sha256(old),
                'request_sha256': canonical_sha256(request),
                'call_ledger_sha256': canonical_sha256(ledger),
                'source_sha256': old['source_sha256'],
                'historical_status': old['status'],
                'reclassified_status': classify_failure_status(
                    old['status'], old['attempts'], ledger),
                'historical_first_pass_structure_passed': old['first_pass_structure_passed'],
                'historical_repair_after_structure_passed': old['repair_after_structure_passed'],
                'observation_metrics': metrics,
                'provider_calls': old['model_calls'],
                'elapsed_seconds': old['elapsed_seconds'],
                'semantic_fidelity_passed': False,
                'security_verified': False,
            })
        cohorts[cohort] = {
            'cases': rows,
            'first_pass_observed': sum(row['observation_metrics']['first_pass_observed']
                                       for row in rows),
            'first_pass_structure_passed': sum(
                row['observation_metrics']['first_pass_structure_passed'] is True
                for row in rows),
            'automatic_repair_attempted': sum(
                row['observation_metrics']['automatic_repair_attempted'] for row in rows),
            'repair_response_observed': sum(
                row['observation_metrics']['repair_response_observed'] for row in rows),
            'repair_after_structure_passed': sum(
                row['observation_metrics']['repair_after_structure_passed'] is True
                for row in rows),
            'provider_calls': sum(row['provider_calls'] for row in rows),
        }
    body = {
        'schema_version': 'sylph-tr.layer1-observed-metric-reassessment/1.0',
        'cohorts': cohorts,
        'model_calls_in_reassessment': 0,
        'historical_reports_modified': False,
        'correct_layer1_label_issued': False,
        'security_verified': False,
    }
    return {**body, 'content_sha256': canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-path', type=Path, required=True)
    args = parser.parse_args()
    if args.output_path.exists():
        raise ValueError('reassessment output already exists; historical evidence is append-only')
    result = reassess()
    args.output_path.parent.mkdir(parents=True, exist_ok=True)
    args.output_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n',
                                encoding='utf8')
    print(json.dumps({'output': str(args.output_path), 'cohorts': {
        key: {name: value[name] for name in ('first_pass_observed',
            'first_pass_structure_passed', 'automatic_repair_attempted',
            'repair_response_observed', 'repair_after_structure_passed')}
        for key, value in result['cohorts'].items()}}, ensure_ascii=False))


if __name__ == '__main__':
    main()
