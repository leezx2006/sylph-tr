"""Verify v12 preserves the exact v11 RFC citations while relocating a fact.

The pinned RFC parents were checked by the frozen v11 report. This verifier
checks exact lineage from that report; it does not refetch parent documents or
approve any source interpretation, task scope, or model.
"""
import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_schema import iter_facts
from prepare_rfc_source_candidates_v11 import prepare_revision as prepare_v11
from prepare_rfc_source_candidates_v12 import BASE, KINDS, prepare_revision as prepare_v12


def _read(path):
    return json.loads(path.read_text(encoding='utf8'))


def _source_rows(case):
    structure = case['proposal']['structure']
    rows = [*structure['objects'], *(fact for _, _, fact in iter_facts(structure)),
            *structure['statements'], *structure['relations']]
    return {row['id']: row['source'] for row in rows}


def build_report(root=ROOT):
    root = Path(root)
    previous_report = _read(root / BASE / 'rfc-v11-source-verification-v1.json')
    if (previous_report['schema_version'] != 'sylph-tr.rfc-v11-source-verification/1.0'
            or canonical_sha256({k: v for k, v in previous_report.items() if k != 'report_sha256'})
            != previous_report['report_sha256']
            or previous_report['independent_semantic_review'] is not False):
        raise ValueError('v12 requires the exact unapproved v11 source report')
    previous = prepare_v11(root)
    current = prepare_v12(root)
    folder = root / BASE / 'real-source-review-v12'
    cases = {}
    for identity, case in current.items():
        if any(case[kind] != _read(folder / f'{identity}-{kind}.json') for kind in KINDS):
            raise ValueError(f'{identity} v12 candidate differs from frozen files')
        old = previous[identity]
        before, after = _source_rows(old), _source_rows(case)
        if (before != after or case['request'] != old['request']
                or case['audit']['parent_spans'] != old['audit']['parent_spans']
                or case['audit']['source_sha256'] != old['audit']['source_sha256']
                or text_sha256(case['request']['natural_language']) != case['audit']['source_sha256']):
            raise ValueError(f'{identity} source citation or frozen excerpt changed')
        count = sum(len(source['spans']) for source in after.values())
        old_row = previous_report['cases'][identity]
        if (count != old_row['verified_source_span_count']
                or old_row['source_sha256'] != case['audit']['source_sha256']
                or old_row['proposal_sha256'] != old['audit']['proposal_sha256']
                or old_row['draft_sha256'] != old['audit']['draft_sha256']):
            raise ValueError(f'{identity} previous source report does not bind candidate')
        cases[identity] = {
            'rfc': old_row['rfc'], 'source_url': old_row['source_url'],
            'parent_sha256': old_row['parent_sha256'],
            'source_sha256': case['audit']['source_sha256'],
            'proposal_sha256': case['audit']['proposal_sha256'],
            'draft_sha256': case['audit']['draft_sha256'],
            'previous_proposal_sha256': old['audit']['proposal_sha256'],
            'statement_count': len(case['proposal']['structure']['statements']),
            'interpreted_relation_count': len(case['proposal']['structure']['relations']),
            'verified_source_span_count': count,
            'citations_identical_to_v11': True,
            'semantic_interpretation_approved': False,
            'runtime_admission_granted': False,
        }
    body = {
        'schema_version': 'sylph-tr.rfc-v12-source-verification/1.0',
        'candidate_revision': 'v12',
        'previous_report_sha256': previous_report['report_sha256'],
        'authority': 'exact citation and candidate lineage inherited from v11 pinned-parent verification',
        'scope': 'v12 network-key module migration with unchanged RFC excerpts and source citations',
        'parent_rechecked_now': False,
        'cases': cases,
        'independent_semantic_review': False,
        'task_sufficiency_approved': False,
        'runtime_admission_granted': False,
        'model_calls': 0, 'prover_calls': 0,
    }
    return {**body, 'report_sha256': canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        default=ROOT / BASE / 'rfc-v12-source-verification-v1.json')
    args = parser.parse_args()
    report = build_report()
    content = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
    if args.output.exists() and args.output.read_text(encoding='utf8') != content:
        raise ValueError('existing v12 report differs; choose a new versioned output')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists():
        args.output.write_text(content, encoding='utf8')
    print(json.dumps({'cases': len(report['cases']),
                      'verified_source_spans': sum(row['verified_source_span_count']
                                                   for row in report['cases'].values()),
                      'parent_rechecked_now': False,
                      'runtime_admission_granted': False,
                      'output': str(args.output)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
