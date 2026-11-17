"""Summarize two immutable bounded Layer 1 live runs without another model call."""

from collections import Counter
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.hashing import canonical_sha256, text_sha256
from tools.evaluation.run_rfc_v21_observed_extraction import (
    classify_failure_status, structure_observation_metrics,
)


RUNS = {
    'totp': ('rfc6238_fragment', 'fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b'),
    'dpop': ('rfc9449_fragment', 'a714302c737c9c227574404d732fd226849995750ec36c8a07ef2cd1c2edcfae'),
}
STAGES = {
    'requirement_objects': 'object_registry',
    'requirement_object_repair': 'object_registry',
    'requirement_outline': 'first_extraction',
    'requirement_source_agreement': 'source_screen',
    'requirement_source_repair': 'content_repair',
}


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def summarize(root):
    cases = []
    for case, (case_id, source_hash) in RUNS.items():
        directory = root / f'live-{case}-post-english-20260926'
        report = read(directory / 'report.json')
        request = read(directory / 'request.json')
        ledger = read(directory / 'call-ledger.json')
        rows = [row for group in ledger.values() for row in group if row.get('provider_called')]
        if (report['case_id'] != case_id or report['source_sha256'] != source_hash
                or text_sha256(request['natural_language']) != source_hash
                or report['request_sha256'] != canonical_sha256(request)
                or report['call_limit'] != 7 or report['model_calls'] != len(rows)
                or len(rows) > 7):
            raise ValueError(f'{case}: frozen input or bounded call accounting changed')
        first = report['attempts'][0] if report['attempts'] else None
        metrics = structure_observation_metrics(report['attempts'])
        counts = Counter(STAGES.get(row.get('node', row.get('langgraph_node')), 'other')
                         for row in rows)
        cases.append({'case': case, 'case_id': case_id,
            'source_sha256': source_hash,
            'request_sha256': report['request_sha256'],
            'source_code_sha256': report['source_code_sha256'],
            'first_original_response_sha256': first['original_response_sha256'] if first else None,
            'first_json_valid': first['json_passed'] if metrics['first_pass_observed'] else None,
            'first_schema_valid': first['schema_passed'] if metrics['first_pass_observed'] else None,
            'first_structural_conflicts': (first['structural_conflicts']
                                           if metrics['first_pass_observed'] else None),
            'first_pass_observed': metrics['first_pass_observed'],
            'first_structure_passed': metrics['first_pass_structure_passed'],
            'automatic_repair_attempted': metrics['automatic_repair_attempted'],
            'repair_response_observed': metrics['repair_response_observed'],
            'repair_after_structure_passed': metrics['repair_after_structure_passed'],
            'unmapped_source_statements': report['unmapped_source_statements'],
            'over_scope_patches': report['over_scope_patches'],
            'rejected_patches': report['rejected_patches'],
            'human_interventions': 0,
            'provider_call_limit': report['call_limit'],
            'provider_calls': report['model_calls'],
            'provider_calls_by_stage': dict(sorted(counts.items())),
            'observed_transport_retry_attempts': sum(
                int(row.get('provider_attempt', 1) > 1) for row in rows),
            'elapsed_seconds': report['elapsed_seconds'],
            'outcome': classify_failure_status(report['status'], report['attempts'], ledger),
            'error': report.get('diagnostic'),
            'semantic_fidelity_passed': False, 'security_verified': False,
            'report_sha256': canonical_sha256(report)})
    body = {'schema_version': 'sylph-tr.layer1-bounded-live-comparison/1.1',
        'scope': 'current English-source first-layer live runs; no automatic rerun or manual correction',
        'cases': cases,
        'first_structure_observed_count': sum(row['first_pass_observed'] for row in cases),
        'first_structure_passed_count': sum(row['first_structure_passed'] is True for row in cases),
        'repair_attempted_count': sum(row['automatic_repair_attempted'] for row in cases),
        'repair_response_observed_count': sum(row['repair_response_observed']
                                              for row in cases),
        'repair_after_structure_passed_count': sum(
            row['repair_after_structure_passed'] is True for row in cases),
        'provider_calls_total': sum(row['provider_calls'] for row in cases),
        'elapsed_seconds_total': sum(row['elapsed_seconds'] for row in cases),
        'correct_layer1_label_issued': False, 'security_verified': False}
    return {**body, 'comparison_sha256': canonical_sha256(body)}


if __name__ == '__main__':
    root = ROOT / 'artifacts/layer1-backend-repair-20260925'
    output = root / 'live-post-english-comparison-observed-20260927-v2.json'
    if output.exists():
        raise ValueError('comparison already exists; do not overwrite an acceptance record')
    output.write_text(json.dumps(summarize(root), indent=2, ensure_ascii=False) + '\n',
        encoding='utf-8')
    print(output)
