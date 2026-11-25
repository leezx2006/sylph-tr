"""Post-hoc, zero-generation sensitivity check of two whitespace conventions.

Preserves parent results. Registers the fixed transformations and all direct
samples before evaluating any normalized model; never repairs semantic tokens.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import html
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from sylph_tr.evaluation.compiler_v4_experiment import Experiment, dump, _error, _status_receipt
from sylph_tr.evaluation.structure_utility import bind_actual_projection, replay_oracle, schedules
from sylph_tr.execution.budget import execution_budget_scope
from sylph_tr.hashing import canonical_sha256, text_sha256


def tokens(model):
    return re.findall(r"'(?:[^'\\]|\\.)*'|[A-Za-z_][A-Za-z_0-9]*|[^\s]", model)


def normalize(model):
    # Only join formula lines and move an inline first let binding to its own line.
    model2 = re.sub(r'"(?:[^"\\]|\\.)*"', lambda m: re.sub(r'\r?\n[ \t]*', ' ', m[0]), model)
    model2 = re.sub(r'(?m)^([ \t]*)let[ \t]+(?=[A-Za-z_][A-Za-z_0-9]*[ \t]*=)',
                    lambda m: m[1] + 'let\n' + m[1] + '  ', model2)
    if tokens(model) != tokens(model2):
        raise ValueError('Formatting transform changed lexical tokens')
    return model2


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--parent', type=Path, required=True)
    args = ap.parse_args(); parent = args.parent.resolve()
    parent_result = json.loads((parent / 'results.json').read_text(encoding='utf-8'))
    if not parent_result.get('finished_utc'):
        raise RuntimeError('Parent experiment must finish before supplemental execution')
    original = json.loads((parent / 'frozen-manifest.json').read_text(encoding='utf-8'))
    output = parent / 'supplemental-formatting'; output.mkdir(exist_ok=False)
    trials = [t for t in original['model_trials'] if t['representation'] == 'direct_spthy']
    source_manifest = dict(original['source_manifest'])
    source_manifest[Path(__file__).relative_to(ROOT).as_posix()] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    manifest = {'schema_version': 'sylph-tr.structure-formatting-sensitivity/1.0',
        'registered_utc': datetime.now(timezone.utc).isoformat(), 'post_hoc': True,
        'parent_manifest_sha256': original['manifest_sha256'],
        'parent_results_sha256': hashlib.sha256((parent / 'results.json').read_bytes()).hexdigest(),
        'transforms': ['join multiline double-quoted formulas', 'split inline first let binding'],
        'invariant': 'identical lexical token sequence, preserving single-quoted atoms',
        'no_semantic_repair': True, 'all_direct_trials': trials, 'source_manifest': source_manifest,
        'budgets': {'max_wall_seconds': 300, 'max_model_calls': 0, 'max_tamarin_calls': 0,
                    'max_observed_tokens': 0, 'max_lean_process_reservations': 8}}
    manifest['response_sha256'] = {t['trial_id']: hashlib.sha256(p.read_bytes()).hexdigest()
        for t in trials if (p := parent / 'model-pilot' / t['trial_id'] / 'response.json').exists()}
    manifest['manifest_sha256'] = canonical_sha256(manifest)
    dump(output / 'frozen-manifest.json', manifest)
    (output / 'runner.py').write_bytes(Path(__file__).read_bytes())
    experiment = Experiment(ROOT, output, manifest, [])
    with execution_budget_scope(experiment.budget):
        for trial in trials:
            tid, cid = trial['trial_id'], trial['case_id']
            row = {**trial, 'kernel_checked': False, 'post_hoc': True}
            try:
                response_path = parent / 'model-pilot' / tid / 'response.json'
                if not response_path.exists():
                    row['status'] = 'generation_unavailable'
                else:
                    response = json.loads(response_path.read_text(encoding='utf-8'))
                    case = json.loads((parent / 'inputs' / (cid + '.json')).read_text(encoding='utf-8'))
                    reference = json.loads((parent / 'references' / (cid + '.json')).read_text(encoding='utf-8'))
                    model = normalize(response['model_spthy'])
                    directory = output / tid; directory.mkdir()
                    (directory / 'normalized.spthy').write_text(model, encoding='utf-8')
                    row.update(tokens_preserved=True, original_sha256=text_sha256(response['model_spthy']),
                               normalized_sha256=text_sha256(model), changed=model != response['model_spthy'])
                    candidate = bind_actual_projection(reference, case['environment'], model)
                    row['surface_available'] = True
                    oracle = replay_oracle(case, model, schedules(case, reference['compiled_protocol']['model_spthy']))
                    dump(directory / 'oracle.json', oracle); row['oracle'] = oracle['status']
                    dump(directory / 'projection.json', candidate)
                    row.update(_status_receipt(experiment.gate(case, candidate, directory)))
            except (RuntimeError, ValueError, KeyError, TypeError, OSError) as exc:
                row.update(status='rejected', error=_error(exc))
            experiment.record('formatting-sensitivity', row)
    experiment.result.update(finished_utc=datetime.now(timezone.utc).isoformat(), execution_budget=experiment.budget.report(),
        lean_process_calls_observed=experiment.lean_processes,
        source_snapshot_unchanged=all(hashlib.sha256((ROOT / p).read_bytes()).hexdigest() == h for p,h in source_manifest.items()),
        parent_results_unchanged=hashlib.sha256((parent / 'results.json').read_bytes()).hexdigest() == manifest['parent_results_sha256'])
    dump(output / 'results.json', experiment.result)
    print(json.dumps(experiment.result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
