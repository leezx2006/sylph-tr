"""Version RFC candidates with inferred relation provenance kept distinct.

This changes only relation source categories. It neither adjudicates their
meaning nor grants semantic review, training labels, or runtime admission.
"""

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import _relation_cites_statement
from sylph_tr.requirements.requirement_outline import build_legacy_outline as build_outline
from prepare_rfc_source_candidates_v10 import prepare_revision as prepare_v10


BASE = Path('artifacts/layer1-handoff-20260923')
KINDS = ('request', 'proposal', 'draft', 'audit')


def _read(path):
    return json.loads(path.read_text(encoding='utf8'))


def prepare_revision(root=ROOT):
    previous = prepare_v10(root)
    folder = root / BASE / 'real-source-review-v10'
    for identity, case in previous.items():
        if any(case[kind] != _read(folder / f'{identity}-{kind}.json')
               for kind in KINDS):
            raise ValueError('v11 requires the exact frozen v10 candidate')
    cases = deepcopy(previous)
    for identity, case in cases.items():
        structure = case['proposal']['structure']
        statements = structure['statements']
        if not structure['relations']:
            raise ValueError(f'{identity} has no relation candidates')
        for relation in structure['relations']:
            if relation['kind'] != 'depends_on' or relation['source']['kind'] != 'original_explicit':
                raise ValueError(f'{identity} relation differs from v10 interpretation scope')
            relation['source']['kind'] = 'model_interpretation'
            if not any(_relation_cites_statement(relation, statement)
                       for statement in statements):
                raise ValueError(f'{identity} relation lost its cited source statement')

        request, proposal, audit = case['request'], case['proposal'], case['audit']
        draft = build_outline(request, proposal)
        if (draft['accepted'] is not False or draft['semantic_fidelity_passed'] is not False
                or any(row['status'] == 'conflict' for row in draft['consistency']['diagnostics'])):
            raise ValueError(f'{identity} v11 candidate cannot enter reviewed generation')
        case['draft'] = draft
        audit.update({
            'revision': 11,
            'previous_files_sha256': {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                                      for path in sorted(folder.glob(f'{identity}-*.json'))},
            'proposal_sha256': canonical_sha256(proposal),
            'draft_sha256': draft['draft_sha256'],
            'relation_provenance_revision': 'analyst_interpretation_of_cited_explicit_statements',
            'human_confirmation': False,
            'independent_semantic_review': False,
            'runtime_admission_granted': False,
            'normal_generation_eligible': False,
            'reviewed_correct_label_issued': False,
            'machine_enforced': False,
            'model_calls': 0,
            'prover_calls': 0,
            'workflow_submissions': 0,
        })
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path,
                        default=ROOT / BASE / 'real-source-review-v11')
    args = parser.parse_args()
    cases = prepare_revision()
    files = {f'{identity}-{kind}.json': json.dumps(value, ensure_ascii=False, indent=2) + '\n'
             for identity, case in cases.items() for kind, value in case.items()}
    for name, content in files.items():
        path = args.output_dir / name
        if path.exists() and path.read_text(encoding='utf8') != content:
            raise ValueError('existing v11 candidate differs; choose a new versioned directory: ' + name)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = args.output_dir / name
        if not path.exists():
            path.write_text(content, encoding='utf8')
    print(json.dumps({'cases': len(cases), 'revision': 11,
                      'relations_reclassified': sum(len(case['proposal']['structure']['relations'])
                                                    for case in cases.values()),
                      'runtime_admission_granted': False,
                      'reviewed_correct_real_cases': 0,
                      'output': str(args.output_dir)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
