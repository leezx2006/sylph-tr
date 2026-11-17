"""Verify frozen v11 relation provenance against pinned RFC Editor text.

This proves source-byte and version lineage. It cannot approve an interpreted
relation, task sufficiency, a correct-input label, or runtime admission.
"""

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_bundle import _relation_cites_statement
from sylph_tr.requirements.layer1_schema import iter_facts
from prepare_rfc_source_candidates_v11 import BASE, KINDS, prepare_revision
from verify_rfc_v10_sources import (
    RFC_PARENTS, _check_parent_span, _check_sources, _fetch_parent,
)


def _read(path):
    return json.loads(path.read_text(encoding='utf8'))


def verify_case(root, identity, case, parent=None, *, expected=None):
    relations = case['proposal']['structure']['relations']
    if not relations or any(row['source']['kind'] != 'model_interpretation'
                            for row in relations):
        raise ValueError(f'{identity} relation provenance must remain interpreted')
    expected = expected or prepare_revision(root)[identity]
    if case != expected:
        raise ValueError(f'{identity} v11 candidate differs from deterministic v10 revision')
    number, pinned_hash = RFC_PARENTS[identity]
    parent = _fetch_parent(number) if parent is None else parent
    if text_sha256(parent) != pinned_hash:
        raise ValueError(f'{identity} RFC Editor parent bytes differ from pinned hash')
    audit = case['audit']
    for span in audit['parent_spans']:
        _check_parent_span(parent, span, identity)
    structure = case['proposal']['structure']
    statements = structure['statements']
    if any(not any(_relation_cites_statement(relation, statement)
                   for statement in statements) for relation in relations):
        raise ValueError(f'{identity} relation has no exact cited statement')
    facts = [fact for _, _, fact in iter_facts(structure)]
    rows = structure['objects'] + facts + statements + relations
    count = _check_sources(rows, case['request']['natural_language'], parent,
                           identity, selected_parent_spans=audit['parent_spans'])
    return {
        'rfc': number,
        'source_url': f'https://www.rfc-editor.org/rfc/rfc{number}.txt',
        'parent_sha256': pinned_hash,
        'source_sha256': audit['source_sha256'],
        'proposal_sha256': audit['proposal_sha256'],
        'draft_sha256': audit['draft_sha256'],
        'previous_files_sha256': audit['previous_files_sha256'],
        'statement_count': len(statements),
        'interpreted_relation_count': len(relations),
        'verified_source_span_count': count,
        'byte_provenance_verified': True,
        'semantic_interpretation_approved': False,
        'runtime_admission_granted': False,
    }


def build_report(root=ROOT, *, parents=None):
    expected = prepare_revision(root)
    if parents is None:
        parents = {identity: _fetch_parent(number)
                   for identity, (number, _) in RFC_PARENTS.items()}
    folder = root / BASE / 'real-source-review-v11'
    cases = {}
    for identity in RFC_PARENTS:
        candidate = {kind: _read(folder / f'{identity}-{kind}.json')
                     for kind in KINDS}
        cases[identity] = verify_case(root, identity, candidate, parents[identity],
                                      expected=expected[identity])
    body = {
        'schema_version': 'sylph-tr.rfc-v11-source-verification/1.0',
        'authority': 'RFC Editor raw text; pinned SHA-256 and exact v10 file lineage',
        'scope': 'v11 candidate hashes, selected RFC spans, and interpreted relation citations',
        'cases': cases,
        'independent_semantic_review': False,
        'task_sufficiency_approved': False,
        'runtime_admission_granted': False,
        'model_calls': 0,
        'prover_calls': 0,
    }
    return {**body, 'report_sha256': canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        default=ROOT / BASE / 'rfc-v11-source-verification-v1.json')
    args = parser.parse_args()
    report = build_report()
    content = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
    if args.output.exists() and args.output.read_text(encoding='utf8') != content:
        raise ValueError('existing v11 report differs; choose a new versioned output')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists():
        args.output.write_text(content, encoding='utf8')
    print(json.dumps({
        'cases': len(report['cases']),
        'verified_source_spans': sum(row['verified_source_span_count']
                                     for row in report['cases'].values()),
        'interpreted_relations': sum(row['interpreted_relation_count']
                                     for row in report['cases'].values()),
        'runtime_admission_granted': False,
        'output': str(args.output),
    }, ensure_ascii=False))


if __name__ == '__main__':
    main()
