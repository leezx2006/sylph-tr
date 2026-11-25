"""Register and run an exploratory follow-up without changing parent results."""
from datetime import datetime, timezone
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.compiler.tamarin_ast import TamarinAstError
from sylph_tr.evaluation.compiler_v4_experiment import Experiment, dump
from sylph_tr.evaluation.compiler_v4_cases import public_seed, with_width
from sylph_tr.execution.budget import execution_budget_scope
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.canonical_kernel_bridge import checker_identity


def run(parent):
    parent = Path(parent).resolve()
    parent_manifest = json.loads((parent / 'frozen-manifest.json').read_text(encoding='utf-8'))
    parent_result = json.loads((parent / 'results.json').read_text(encoding='utf-8'))
    if not parent_result.get('finished_utc'):
        raise ValueError('parent must finish before this post-observation follow-up')
    output = parent / 'supplemental/boundaries'
    output.mkdir(parents=True, exist_ok=False)
    source = dict(checker_identity()['files'])
    for path in [*ROOT.glob('src/sylph_tr/evaluation/compiler_v4_*.py'), Path(__file__),
                 ROOT / 'tools/evaluation/render_compiler_v4_report.py',
                 ROOT / 'tests/unit/test_compiler_v4_experiment.py']:
        source[path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    for name in source:
        target = output / 'source-snapshot' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes())
    key_case = json.loads((parent / 'inputs/two-registered-keys.json').read_text(encoding='utf-8'))
    projection = json.loads((parent / 'E1-coverage/two-registered-keys/compiler-projection.json').read_text(encoding='utf-8'))
    base, plan = public_seed(ROOT)
    cases = [key_case] + [{'case_id': f'width-{width}', 'environment': env, 'plan': actions,
        'expected_profile_supported': width == 31} for width in (31, 32)
        for env, actions in [with_width(base, plan, width)]]
    for case in cases: dump(output / 'inputs' / (case['case_id'] + '.json'), case)
    manifest = {'schema_version': 'sylph-tr.compiler-v4-boundary-followup/1.0',
        'registered_utc': datetime.now(timezone.utc).isoformat(),
        'parent_manifest_sha256': parent_manifest['manifest_sha256'],
        'parent_results_sha256': hashlib.sha256((parent / 'results.json').read_bytes()).hexdigest(),
        'scope': 'exploratory post-observation instrumentation correction and arity boundary; not an independent holdout',
        'registered_trials': [
            {'trial_id': 'missing_end', 'expected': 'syntax_rejected'},
            {'trial_id': 'width-31', 'expected': 'kernel_checked'},
            {'trial_id': 'width-32', 'expected': 'AST arity rejection'}],
        'source_manifest': source, 'inputs_sha256': canonical_sha256(cases),
        'budgets': {'max_wall_seconds': 300, 'max_model_calls': 0, 'max_tamarin_calls': 0,
                    'max_observed_tokens': 0, 'max_lean_process_reservations': 4}}
    manifest['manifest_sha256'] = canonical_sha256(manifest)
    dump(output / 'frozen-manifest.json', manifest)
    experiment = Experiment(ROOT, output, manifest, cases)
    experiment.projections['two-registered-keys'] = projection
    with execution_budget_scope(experiment.budget):
        experiment.faults(['missing_end'])
        for case in cases[1:]:
            directory = output / case['case_id']
            row = {'trial_id': case['case_id'], 'case_id': case['case_id']}
            try:
                candidate = compile_semantic_action_plan(case['plan'], case['environment'])
                dump(directory / 'compiler-projection.json', candidate)
                report = experiment.gate(case, candidate, directory)
                row.update(status=report['status'], kernel_checked=report.get('bidirectional_refinement', {}).get('kernel_checked'),
                    matches_expectation=case['expected_profile_supported'] and report.get('bidirectional_refinement', {}).get('kernel_checked') is True)
            except TamarinAstError as exc:
                row.update(status='arity_rejected', diagnostic=str(exc), kernel_checked=False,
                    matches_expectation=not case['expected_profile_supported'] and 'at most 32 terms' in str(exc))
            experiment.record('boundary-followup', row)
    experiment.result.update(finished_utc=datetime.now(timezone.utc).isoformat(),
        source_snapshot_unchanged=all(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest for name, digest in source.items()),
        execution_budget=experiment.budget.report(), lean_process_reservations=experiment.lean_reservations,
        lean_process_calls_observed=experiment.lean_processes)
    dump(output / 'results.json', experiment.result)
    print('FOLLOWUP_RECORDED', output, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('parent_results', type=Path)
    run(parser.parse_args().parent_results)
