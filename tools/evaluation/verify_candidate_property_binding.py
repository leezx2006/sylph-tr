"""Fresh real Tamarin regression for label binding, never an LLM experiment.

Run with a NEW short output directory. Historical preflight inputs are read as
test fixtures only; no historical queues, models, or certificates are changed.
"""
from copy import deepcopy
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'src')]
sys.dont_write_bytecode = True
from tools.evaluation.run_sketch_guidance_checks import forbid_oracle
sys.addaudithook(forbid_oracle)
from tools.evaluation.verify_bounded_signature_profile import (
    _locked_toolchain, _save_tool_records, validation_expectations_met,
)
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.benchmark.semantic_action_pipeline import (
    SemanticActionPipelineConfig, run_semantic_action_pipeline, _verifier_configuration,
)
from sylph_tr.benchmark.candidate_property_binding import bind_property_documents
from sylph_tr.benchmark.host_contracts import required_targets
from sylph_tr.benchmark.strict_verdict import evaluate_strict_verdict
from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint
from sylph_tr.verification.resumable_proofs import ResumableProofConfig, ResumableProofQueue
from sylph_tr.hashing import canonical_sha256

FIXTURE = ROOT / 'artifacts/signature-guidance-paired-20260908-preflight/test_frozen_step_identity.py'


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)


def source_identity():
    paths = [*sorted((ROOT / 'src/sylph_tr').rglob('*.py')), Path(__file__), FIXTURE,
             ROOT / 'tools/evaluation/run_live_device_authorization.py',
             ROOT / 'tools/evaluation/run_sketch_guidance_checks.py',
             ROOT / 'tools/evaluation/verify_bounded_signature_profile.py']
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    before = source_identity()
    write(out / 'source-before.json', before)
    write(out / 'git.json', {k: subprocess.check_output(['git', *v], cwd=ROOT, text=True, encoding='utf-8')
          for k, v in {'head': ['rev-parse', 'HEAD'], 'status': ['status', '--porcelain']}.items()})
    launcher = str(ROOT / 'tools/environment/tamarin-wsl.cmd')
    identity = collect_proof_toolchain_fingerprint(launcher)
    _locked_toolchain(identity)
    write(out / 'toolchain-before.json', identity)
    source, environment, original, renamed = runpy.run_path(str(FIXTURE))['independent_inputs']()
    frozen = compile_semantic_action_plan(original, environment)['compiled_protocol']['property_ast']
    write(out / 'inputs.json', {'requirement': environment, 'natural_language': source,
          'original': original, 'renamed': renamed, 'frozen_property_document': frozen})
    results, cases = {}, {}
    # Shared NEW test cache tests that a new model cannot inherit old proofs.
    config = SemanticActionPipelineConfig(tamarin=launcher, artifact_dir=out / 'models',
        proof_store_dir=out / 'store', rule_seal_timeout_seconds=60,
        static_timeout_seconds=60, proof_timeout_seconds=60, max_attempts_per_lemma=1)
    for name, plan in [('original', original), ('renamed', renamed)]:
        print(json.dumps({'case': name, 'phase': 'started'}), flush=True)
        result = run_semantic_action_pipeline(run_id=name, requirement_environment=deepcopy(environment),
            semantic_action_plan=deepcopy(plan), frozen_properties=deepcopy(frozen['properties']),
            source_text=source, config=config)
        results[name] = result
        write(out / name / 'canonical.json', result)
        calls = _save_tool_records(out / name / 'calls', result)
        current = result.get('property_ast')
        binding = bind_property_documents(frozen, current) if current else None
        queue = result.get('proof_queue', {})
        counts = result.get('proof_execution_counts', {})
        cases[name] = {'status': result['status'], 'accepted': result['accepted'],
            'fixed_model_validation_passed': validation_expectations_met(result, 'verified'),
            'model_sha256': result.get('model_sha256'), 'binding': binding,
            'queue_uses_candidate_properties': queue.get('properties') == current.get('properties') if current else False,
            'counts': counts, 'analysis_calls': len(calls),
            'certification_blockers': result.get('certification_blockers', []),
            'proofs': [{k: row.get(k) for k in ('lemma', 'status', 'return_code', 'trace_quantifier')}
                       for row in result.get('proofs', [])]}
        print(json.dumps({'case': name, **cases[name]}, ensure_ascii=False), flush=True)
    # This is explicitly a unit authority assumption, not a production receipt
    # or host registration. Proofs and checker outputs here are REAL and fresh.
    # No fidelity signature/trust root is created; blockers stay in force.
    queue = ResumableProofQueue(ResumableProofConfig(tamarin=launcher, store_dir=out / 'store',
        timeout_seconds=60, max_attempts_per_lemma=1,
        extra_args=_verifier_configuration(config)[0], max_output_chars=config.max_output_chars))
    contract = {'schema_version': 'sylph-tr.frozen-task-contract/1.0',
        'acceptance_policy_version': 'sylph-tr.strict-verdict/1.0',
        'property_ast': frozen, 'required_lemmas': required_targets(frozen['properties']),
        'property_ast_sha256': canonical_sha256(frozen['properties']),
        'requirement_environment': environment, 'benchmark_mode': False}
    context = dict(contract=contract, receipt_valid=True, queue=queue, model_root=out / 'models')
    current = evaluate_strict_verdict(results['renamed'], **context)
    stale = deepcopy(results['renamed'])
    stale['proof_queue'] = deepcopy(results['original'].get('proof_queue'))
    stale['result_sha256'] = canonical_sha256({k: v for k, v in stale.items() if k != 'result_sha256'})
    rejected = evaluate_strict_verdict(stale, **context)
    write(out / 'strict-boundary.json', {'scope': 'assumed receipt authority, real proof queue; no certification',
        'current': current, 'stale_original_queue_on_renamed_model': rejected})
    after = source_identity()
    end_identity = collect_proof_toolchain_fingerprint(launcher)
    _locked_toolchain(end_identity)
    write(out / 'source-after.json', after)
    write(out / 'toolchain-after.json', end_identity)
    passed = (all(row['fixed_model_validation_passed'] and not row['accepted']
                  and row['queue_uses_candidate_properties']
                  and row['counts'].get('new_proof_calls') == 2
                  and row['counts'].get('cache_reuses') == 0 for row in cases.values())
        and cases['original']['model_sha256'] != cases['renamed']['model_sha256']
        and current['executability_proved'] and current['security_goal_proved']
        and not current['accepted'] and not rejected['accepted']
        and not rejected['executability_proved'] and not rejected['security_goal_proved']
        and before == after and identity == end_identity)
    summary = {'scope': 'bounded_step_label_fix_not_structural_equivalence_or_LLM_experiment',
        'validation_passed': passed, 'cases': cases, 'LLM_calls': 0,
        'Tamarin_analysis_calls': sum(c['analysis_calls'] for c in cases.values()),
        'source_stable': before == after, 'toolchain_stable': identity == end_identity,
        'strict_success_count': 0, 'reviewer_created': False, 'host_registry_created': False}
    write(out / 'summary.json', summary)
    print(json.dumps({'validation_passed': passed, 'LLM_calls': 0,
                      'Tamarin_analysis_calls': summary['Tamarin_analysis_calls']}), flush=True)
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
