"""Move the DPoP proof JWK fact to the network-interaction module.

This is a versioned analyst candidate, not a semantic review or admission.
The v11 files remain exact frozen predecessors.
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
from sylph_tr.requirements.requirement_outline import build_legacy_outline
from prepare_rfc_source_candidates_v11 import BASE, KINDS, prepare_revision as prepare_v11


def _read(path):
    return json.loads(path.read_text(encoding='utf8'))


def prepare_revision(root=ROOT):
    root = Path(root)
    previous = prepare_v11(root)
    folder = root / BASE / 'real-source-review-v11'
    for identity, case in previous.items():
        if any(case[kind] != _read(folder / f'{identity}-{kind}.json') for kind in KINDS):
            raise ValueError('v12 requires the exact frozen v11 candidate')
    cases = deepcopy(previous)
    structure = cases['rfc9449_fragment']['proposal']['structure']
    trust_facts = structure['modules']['initial_trust']['facts']
    found = [row for row in trust_facts if row['id'] == 'proof_public_key']
    if (len(found) != 1 or found[0]['kind'] != 'key'
            or found[0]['fields']['acquisition'] != {'status': 'specified', 'value': 'network', 'question': ''}
            or found[0]['fields']['trust_basis']['status'] != 'not_applicable'):
        raise ValueError('v12 proof JWK source or network provenance changed')
    structure['schema_version'] = 'sylph-tr.layer1-structure/1.1'
    trust_facts.remove(found[0])
    structure['modules']['interaction']['facts'].append(found[0])
    modules = {fact['id']: module for module, buckets in structure['modules'].items()
               for members in buckets.values() for fact in members}
    relations = {row['id']: row for row in structure['relations']}
    for row in cases['rfc9449_fragment']['audit']['relation_source_matrix']:
        relation = relations[row['relation_id']]
        row['cross_module'] = modules[relation['from_id']] != modules[relation['to_id']]
    for identity, case in cases.items():
        request, proposal, audit = case['request'], case['proposal'], case['audit']
        draft = build_legacy_outline(request, proposal)
        if draft['accepted'] is not False or draft['semantic_fidelity_passed'] is not False:
            raise ValueError(f'{identity} v12 candidate cannot enter reviewed generation')
        case['draft'] = draft
        audit.update({
            'revision': 12,
            'previous_files_sha256': {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                                      for path in sorted(folder.glob(f'{identity}-*.json'))},
            'proposal_sha256': canonical_sha256(proposal),
            'draft_sha256': draft['draft_sha256'],
            'structure_revision': proposal['structure']['schema_version'],
            'network_key_module_revision': ('proof_public_key:initial_trust_to_interaction'
                                            if identity == 'rfc9449_fragment' else 'unchanged'),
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
                        default=ROOT / BASE / 'real-source-review-v12')
    args = parser.parse_args()
    cases = prepare_revision()
    files = {f'{identity}-{kind}.json': json.dumps(value, ensure_ascii=False, indent=2) + '\n'
             for identity, case in cases.items() for kind, value in case.items()}
    for name, content in files.items():
        path = args.output_dir / name
        if path.exists() and path.read_text(encoding='utf8') != content:
            raise ValueError('existing v12 candidate differs; choose a new versioned directory: ' + name)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = args.output_dir / name
        if not path.exists():
            path.write_text(content, encoding='utf8')
    print(json.dumps({'cases': len(cases), 'revision': 12,
                      'network_key_migrations': 1,
                      'runtime_admission_granted': False,
                      'reviewed_correct_real_cases': 0,
                      'output': str(args.output_dir)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
