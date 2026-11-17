"""Replay frozen development stages; diagnostics are not semantic accuracy.

No provider calls, no old patch application, no production candidate writes.
Stage roles and applied edges come from the audited inventory, not filenames.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_checks import structure_checker_sha256
from sylph_tr.requirements.layer1_source_repair import inspect_candidate
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_language_alignment import check_language_alignment


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def compact(report):
    return {(d['code'], d.get('path', d.get('candidate_path', '$')))
            for d in report.get('diagnostics', [])}


def replay(audit, baseline, output):
    inventory = read(audit / 'inventory.json')
    prior = read(baseline)
    before = {Path(r['file']).stem: r for r in prior['rows']}
    output.mkdir(parents=True, exist_ok=False)
    rows = []
    for stage in inventory['stages']:
        identity = stage['stage_id']
        row = before[identity]
        parent = read(ROOT / row['file'])
        source = read(audit / 'evidence/cases' / stage['case_id'] / 'request.json')['natural_language']
        if (canonical_sha256(parent) != row['candidate_sha256']
                or text_sha256(source) != row['source_sha256']
                or text_sha256(source) != stage['source_sha256']
                or (stage['candidate_available'] and canonical_sha256(parent) != stage['candidate_sha256'])):
            raise ValueError('replay.binding: frozen candidate or source changed: ' + identity)
        after = inspect_candidate(parent, source_text=source)
        alignment = after.get('language_alignment')
        if alignment is None and isinstance(parent, dict):
            try:
                alignment = check_language_alignment(build_language_relation_record(source), parent, source=source)
            except (ValueError, KeyError, TypeError) as exc:
                alignment = {'unavailable': str(exc)}
        first_keys, last_keys = compact(row['inspection']), compact(after)
        rows.append({'stage_id': identity, 'case_id': stage['case_id'], 'role': stage['role'],
            'round_index_from_record': stage['round_index_from_record'],
            'candidate_available': stage['candidate_available'],
            'attempt_sha256': stage['attempt_sha256'], 'parent_attempt_sha256': stage['parent_attempt_sha256'],
            'parent_candidate_sha256': stage['parent_candidate_sha256'],
            'source_sha256': stage['source_sha256'], 'candidate_sha256': canonical_sha256(parent),
            'before_inspection': row['inspection'], 'after_inspection': after,
            'alignment': alignment, 'new_deterministic_diagnostics': sorted(last_keys-first_keys),
            'removed_deterministic_diagnostics': sorted(first_keys-last_keys),
            'independent_semantic_review': None, 'new_model_calls': 0})
    summary = []
    for family in sorted({r['case_id'].split('_')[0] for r in rows}):
        first = [r for r in rows if r['case_id'].startswith(family+'_') and r['role'] == 'first_pass']
        def passed(r, key):
            i = r[key]
            return bool(i.get('schema_passed') and not i.get('diagnostics')
                        and i.get('consistency_status') != 'uninspectable')
        summary.append({'family': family, 'planned_first_stages': len(first),
            'candidate_available': sum(r['candidate_available'] for r in first),
            'before_mechanical_passed': sum(passed(r, 'before_inspection') for r in first),
            'after_mechanical_passed': sum(passed(r, 'after_inspection') for r in first),
            'new_diagnostic_instances': sum(len(r['new_deterministic_diagnostics']) for r in first),
            'review_suspicion_instances': sum(len((r.get('alignment') or {}).get('diagnostics', [])) for r in first)})
    body = {'schema_version': 'sylph-tr.layer1-constraint-replay/1.0',
        'authority': 'offline_development_replay_not_semantic_accuracy', 'model_calls': 0,
        'checker_sha256': structure_checker_sha256(),
        'baseline_file_sha256': hashlib.sha256(baseline.read_bytes()).hexdigest(),
        'inventory_file_sha256': hashlib.sha256((audit/'inventory.json').read_bytes()).hexdigest(),
        'stages': rows, 'family_summary': summary, 'verified_historical_edges': inventory['verified_applied_edges'],
        'independent_semantic_reviews': 0, 'new_model_semantic_effect': 'not_executed',
        'counting_note': 'Diagnostic instances overlap; they are not counts of independently confirmed errors.'}
    with (output / 'replay.json').open('x', encoding='utf-8') as stream:
        json.dump(body, stream, ensure_ascii=False, indent=2)
    with (output / 'summary.json').open('x', encoding='utf-8') as stream:
        json.dump({k:v for k,v in body.items() if k != 'stages'}, stream, ensure_ascii=False, indent=2)
    print(json.dumps({'stage_count': len(rows), 'model_calls': 0, 'family_summary': summary}, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit-dir', type=Path, default=ROOT/'artifacts/layer1-semantic-audit-20261002')
    parser.add_argument('--baseline', type=Path, default=ROOT/'artifacts/layer1-semantic-constraints-20261002-v1/before-replay-v2.json')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    replay(args.audit_dir, args.baseline, args.output)


if __name__ == '__main__':
    main()
