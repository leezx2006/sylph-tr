"""Offline finite correspondence and lossless reconstruction evidence.

No model calls, semantic approvals or modifications of historical records.
Each run requires a new output directory. Default mode also checks Lean.
"""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'tests'))
sys.path.insert(0, str(REPO / 'src'))

from layer1_cases import evidence, known, structure
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_checks import check_structure
from sylph_tr.requirements.layer1_interpretation_contract import (
    project_interpretation, reconstruct_interpretation,
)


def reference_cases():
    # Expectations are literal contract cases, not derived from the checker or
    # its FIELDS/REFERENCE_KINDS tables. Other consistency diagnostics are outside
    # this one-reference projection and are not called structurally passing.
    allowed = {'actor': ['role'], 'key': ['key'],
               'inputs': ['data', 'key', 'role', 'message', 'session'],
               'scope': ['session']}
    targets = [('alice', 'role'), ('sk', 'key'), ('m', 'data'), ('msg', 'message'),
               ('s1', 'session'), ('st', 'state'), ('sign_m', 'fact'), ('missing', None)]
    base = structure()
    base['objects'].append({'id': 'st', 'kind': 'state', 'name': 'Synthetic state',
                            'aliases': [], 'scope': known('s1'), 'source': evidence()})
    symbols = [(o['id'], o['kind']) for o in base['objects']]
    symbols += [(f['id'], 'fact') for m in base['modules'].values() for rows in m.values() for f in rows]
    numbers = {identity: i for i, (identity, _) in enumerate(symbols)}
    numbers['missing'] = len(symbols) + 1
    rows = []
    for field, kinds in allowed.items():
        for identity, kind in targets:
            candidate = deepcopy(base)
            candidate['modules']['cryptography']['facts'][0]['fields'][field] = known(
                [identity] if field == 'inputs' else identity)
            report = check_structure(candidate)
            path = f'/modules/cryptography/facts/0/fields/{field}'
            errors = [d['code'] for d in report['diagnostics'] if d['path'] == path
                      and d['code'] in {'reference.missing', 'reference.kind'}]
            rows.append({'field': field, 'target': identity, 'target_kind': kind,
                'allowed_kinds': kinds, 'expected': kind in kinds,
                'python_valid': not errors, 'diagnostic_codes': errors,
                'numeric_target': numbers[identity]})
    return symbols, rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', required=True, type=Path)
    parser.add_argument('--python-only', action='store_true',
                        help='Explicitly omit Lean; output then makes no Lean correspondence claim.')
    args = parser.parse_args(argv)
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    symbols, rows = reference_cases()
    lean = ['import SylphTRFormal.Layer1Interpretation',
            'open SylphTRFormal.Layer1Interpretation', 'def caseRegistry : Registry']
    lean += [f'  | {i} => some .{kind}' for i, (_, kind) in enumerate(symbols)]
    lean += ['  | _ => none', '']
    for row in rows:
        kinds = ', '.join('.' + kind for kind in row['allowed_kinds'])
        expected = str(row['expected']).lower()
        lean.append(f"example : checkReferences caseRegistry [{{ target := {row['numeric_target']}, "
                    f'allowed := [{kinds}] }}] = {expected} := by decide')
    for theorem in ['accepted_references_exist_and_have_allowed_kind',
                    'checkReferences_rename', 'wellFormedReferences_rename',
                    'admitted_patch_changes_only_allowed_locations']:
        lean.append('#print axioms ' + theorem)
    witness = output / 'ReferenceCorrespondence.lean'
    witness.write_text('\n'.join(lean) + '\n', encoding='utf-8')
    reconstructions = []
    for case in ('totp', 'dpop'):
        fixtures = REPO / 'tests/fixtures/layer1_repair_v23'
        candidate = json.loads((fixtures / f'{case}_original_proposal.json').read_text(encoding='utf-8'))
        request = json.loads((fixtures / f'{case}_request.json').read_text(encoding='utf-8'))
        source = request['natural_language']
        before = canonical_sha256(candidate)
        packet = project_interpretation(candidate, source=source)
        rebuilt = reconstruct_interpretation(packet, source=source, expected_candidate_sha256=before)
        if rebuilt != candidate:
            raise ValueError('frozen candidate reconstruction changed content')
        (output / f'{case}-views.json').write_text(json.dumps(packet, indent=2) + '\n', encoding='utf-8')
        reconstructions.append({'case': case, 'candidate_sha256': before,
            'source_sha256': packet['source_sha256'], 'packet_sha256': packet['packet_sha256'],
            'unchanged': True, 'purpose': 'historical_invalid_candidate_reconstruction_not_semantic_gold'})
    runs = []
    if not args.python_only:
        commands = [['lake', 'build', 'SylphTRFormal.Layer1Interpretation'],
                    ['lake', 'env', 'lean', str(witness)]]
        for index, command in enumerate(commands):
            result = subprocess.run(command, cwd=REPO / 'formal', capture_output=True, text=True,
                                    encoding='utf-8', errors='replace', timeout=180)
            log = result.stdout + result.stderr
            (output / f'lean-{index + 1}.log').write_text(log, encoding='utf-8')
            runs.append({'command': command, 'exit_code': result.returncode,
                         'log_sha256': hashlib.sha256(log.encode('utf-8')).hexdigest()})
            if result.returncode:
                break
    files = ['src/sylph_tr/requirements/layer1_checks.py',
             'src/sylph_tr/requirements/layer1_schema.py',
             'src/sylph_tr/requirements/layer1_interpretation_contract.py',
             'formal/SylphTRFormal/Layer1Interpretation.lean', 'formal/SylphTRFormal/Core.lean',
             'tools/evaluation/verify_layer1_theory_contract.py']
    passed = all(row['expected'] == row['python_valid'] for row in rows)
    lean_checked = len(runs) == 2 and all(run['exit_code'] == 0 for run in runs)
    summary = {'schema_version': 'sylph-tr.layer1-theory-verification/1.0',
        'reference_cases': rows, 'python_reference_cases_passed': passed,
        'lean_checked': lean_checked, 'lean_runs': runs, 'reconstructions': reconstructions,
        'source_hashes': {p: hashlib.sha256((REPO / p).read_bytes()).hexdigest() for p in files},
        'model_calls': 0, 'semantic_fidelity_passed': False, 'handoff_authorized': False,
        'scope': '32_single_reference_cases_and_two_frozen_reconstructions_not_universal_python_refinement'}
    (output / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'reference_cases': len(rows), 'python_passed': passed,
                      'lean_checked': lean_checked, 'model_calls': 0}))
    return 0 if passed and (args.python_only or lean_checked) else 1


if __name__ == '__main__':
    raise SystemExit(main())
