"""Compare old and current checks over identical frozen Layer 1 first outputs."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from sylph_tr.hashing import canonical_sha256


def read(path):
    return json.loads(path.read_text(encoding='utf8'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--after-tag', default='current',
                        help='suffix of frozen-replay-{case}-{tag} directories')
    parser.add_argument('--output', type=Path, default=ROOT /
                        'artifacts/layer1-backend-repair-20260925/frozen-comparison.json')
    args = parser.parse_args()
    cases = []
    for case in ('totp', 'dpop'):
        before = read(ROOT / f'artifacts/layer1-source-repair-20260925/offline-{case}-v2/report.json')
        after = read(ROOT / f'artifacts/layer1-backend-repair-20260925/frozen-replay-{case}-{args.after_tag}/report.json')
        if any(before[key] != after[key] for key in
               ('source_sha256', 'original_response_sha256', 'candidate_sha256')):
            raise ValueError(f'{case}: frozen source or first response changed')
        fields = ('schema_passed', 'first_pass_structure_passed', 'structural_conflicts',
                  'unmapped_source_statements', 'unclassified_source_segments')
        cases.append({'case': case,
            'source_sha256': after['source_sha256'],
            'original_response_sha256': after['original_response_sha256'],
            'before': {key: before[key] for key in fields},
            'after': {key: after[key] for key in fields},
            'new_provider_calls': 0, 'automatic_patch_tested': False,
            'independent_semantic_review_passed': False})
    body = {'schema_version': 'sylph-tr.layer1-frozen-comparison/1.0',
        'scope': 'same frozen first responses, host checks only',
        'cases': cases, 'correct_layer1_label_issued': False, 'security_verified': False}
    output = args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({**body, 'report_sha256': canonical_sha256(body)},
                                 indent=2, ensure_ascii=False) + '\n', encoding='utf8')
    print(json.dumps({'output': str(output), 'cases': len(cases),
                      'first_pass_passed': sum(row['after']['first_pass_structure_passed'] for row in cases)},
                     ensure_ascii=False))


if __name__ == '__main__':
    main()
