"""Collect current evidence without running models, changing caches or scoring tasks.

Reads only explicit fresh evidence directories, source files and public examples.
Output must be new. This report is not a certification or an LLM experiment.
"""
import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT)]
sys.dont_write_bytecode = True
from tools.evaluation.run_sketch_guidance_checks import forbid_oracle
sys.addaudithook(forbid_oracle)
from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.generation.semantic_action_context import dependency_context
from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider
from sylph_tr.benchmark.paired_generation_entry import formal_readiness


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def counts(report):
    return dict(Counter(row['outcome'] for row in report['results']))


def failed(report):
    return {row['nodeid'] for row in report['results'] if row['outcome'] == 'failed'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--codex-cli', type=Path, required=True)
    args = parser.parse_args()
    evidence, output = args.evidence.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    regression = read(evidence / 'final-regression/report.json')
    delivery = read(evidence / 'delivery-final/report.json')
    previous = [read(evidence / name / 'report.json') for name in
                ('baseline-adapter', 'baseline-crypto-acceptance')]
    old_failures = set.union(*(failed(r) for r in previous))
    current_sources = {str(p.relative_to(ROOT)): sha(p) for p in sorted((ROOT / 'src/sylph_tr').rglob('*.py'))}
    # This enumerates only source, never the knowledge base or experiment inputs.
    assert current_sources == regression['source_after'] == delivery['source_after'], 'source drift after tests'
    assert not delivery['exit_code'] and not delivery['source_changed_during_run']
    assert failed(regression) == old_failures, 'unclassified regression failures'
    fixture_summaries = []
    for index, path in enumerate(sorted((evidence / 'delivery-final/tmp').rglob('transport-fixture.json'))):
        fixture = read(path)
        assert fixture['origin'] == 'fixed_transport_fixture_not_llm'
        # Public synthetic task, messages only; no headers, tokens or local credentials.
        sample = {'origin': fixture['origin'], 'source_sha256': sha(path), 'requests': []}
        for request in fixture['requests']:
            body = json.loads(request['messages'][-1]['content'])
            guide = body['atomic_guidance']
            assert guide['delivered_sha256'] == canonical_sha256(guide['operators'])
            sample['requests'].append({'messages': request['messages'],
                'request_sha256': canonical_sha256(request), 'model': request['model'],
                'boundary': 'actual encoded provider request intercepted before network dispatch'})
            fixture_summaries.append({'fixture': index, 'rag_enabled': guide['enabled'],
                'candidate_status': body['dependency_context']['candidate_status'],
                'user_message_characters': len(request['messages'][-1]['content']),
                'operator_ids': [row['operator_id'] for row in guide['operators']],
                'omitted_operator_ids': guide['omitted_operator_ids'],
                'tokens': None, 'token_measurement': 'not measured; fixture zero usage is not tokenizer output'})
        write(output / f'provider-request-fixture-{index}.json', sample)
    proofs = []
    for name in ('normal', 'unbound-challenge'):
        folder = ROOT / 'examples/bounded-signature-v1' / name
        env, plan = read(folder / 'requirement.json'), read(folder / 'plan.json')
        compiled = compile_semantic_action_plan(plan, env)
        result = read(evidence / ('tamarin-' + name) / 'canonical-result.json')
        report = read(evidence / ('tamarin-' + name) / 'report.json')
        tools = read(evidence / ('tamarin-' + name) / 'tool-evidence/index.json')
        assert compiled['compiled_protocol']['model_sha256'] == result['model_sha256']
        assert compiled['projection_sha256'] == result['projection_sha256']
        assert canonical_sha256(compiled['compiled_protocol']['property_ast']) == canonical_sha256(result['property_ast'])
        assert all(row['return_code'] == 0 for row in tools)
        assert report['source_stable'] and report['toolchain_stable'] and report['inputs_unchanged']
        proofs.append({'example': name, 'current_model_matches_fresh_proof': True,
            'model_sha256': result['model_sha256'], 'projection_sha256': result['projection_sha256'],
            'property_ast_sha256': canonical_sha256(result['property_ast']),
            'artifact_report_sha256': sha(evidence / ('tamarin-' + name) / 'report.json'),
            'rule_seal_status': result['rule_seal_report']['status'],
            'static_check_status': result['static_check']['status'],
            'tool_calls': len(tools), 'tool_call_purposes': dict(Counter(row['source_location'].split('/')[1] for row in tools)),
            'proof_execution_counts': report['proof_execution_counts'],
            'proofs': [{k: row[k] for k in ('lemma', 'status', 'return_code', 'trace_quantifier')} for row in result['proofs']],
            'accepted': result['accepted'], 'strict_status': result['status']})
        if name == 'normal':
            bad = deepcopy(plan)
            step = next(s for s in bad['steps'] if any(op['kind'] == 'sign_registered' for op in s['operations']))
            next(op for op in step['operations'] if op['kind'] == 'sign_registered')['key_ref'] = 'alice_pk'
            write(output / 'dependency-context-example.json', dependency_context(env, plan=bad,
                candidate_id='public-example-invalid-signing-key', failed_step_id=step['step_id'], max_chars=8000))
    provider = CodexCliProvider(args.codex_cli, output / 'unused-provider-artifacts', isolated_generation=True)
    gate = formal_readiness(provider)  # metadata inspection only; no call_once/call_json
    write(output / 'llm-readiness.json', {'cli_path': str(provider.cli_path), 'cli_sha256': sha(provider.cli_path),
        'model': provider.model, 'reasoning': provider.reasoning_effort, 'gate': gate,
        'real_llm_calls': 0, 'interpretation': 'binary exists; current adapter cannot attest required fair paired budgets/isolation'})
    services = {}
    for port in (3000, 8788):
        with socket.socket() as probe:
            probe.settimeout(1)
            services[str(port)] = {'accepts_loopback_connection': probe.connect_ex(('127.0.0.1', port)) == 0}
    report = {'schema_version': 'sylph-tr.sketch-guidance-delivery-report/1.0',
        'created_at': datetime.now(timezone.utc).isoformat(),
        'git_head': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        'git_status': subprocess.check_output(['git', 'status', '--short'], cwd=ROOT, text=True),
        'source_sha256': current_sources,
        'verification_source_sha256': {str(p.relative_to(ROOT)): sha(p) for p in
            [ROOT / 'tests' / name for name in ('test_sketch_guidance.py', 'test_sketch_guidance_delivery.py', 'test_sketch_guidance_schema.py')]
            + [ROOT / 'tools/evaluation' / name for name in ('run_sketch_guidance_checks.py', 'collect_sketch_guidance_evidence.py', 'verify_bounded_signature_profile.py')]},
        'baseline_source_sha256': {str(p.relative_to(evidence / 'baseline-source')): sha(p)
            for p in sorted((evidence / 'baseline-source/src').rglob('*.py'))},
        'evidence_report_sha256': {name: sha(evidence / name / 'report.json') for name in
            ('final-regression', 'delivery-final', 'baseline-adapter', 'baseline-crypto-acceptance',
             'baseline-static-guidance', 'red-role-schema', 'red-adversarial', 'red-hidden-query', 'red-codex-delivery')},
        'regression': {'counts': counts(regression), 'seconds': regression['duration'],
            'baseline_overlay_counts': [counts(r) for r in previous],
            'preexisting_failures': sorted(old_failures), 'new_observed_failures': [],
            'scope': 'selected tests; six saved pre-change modules overlaid, not clean standalone baseline'},
        'latest_delivery_checks': {'counts': counts(delivery), 'seconds': delivery['duration'], 'exit_code': delivery['exit_code']},
        'transport_fixtures': fixture_summaries, 'tamarin': proofs, 'llm': gate,
        'real_llm_calls': 0, 'llm_generation_improvement': 'not_measured', 'services': services,
        'service_reload_performed': False, 'strict_certificates_issued': 0,
        'oracle_reads': 'blocked_by_process_audit_hook'}
    write(output / 'summary.json', report)
    manifest = {str(p.relative_to(output)): sha(p) for p in sorted(output.glob('*.json'))}
    write(output / 'manifest.json', manifest)
    print(json.dumps({'output': str(output), 'regression': report['regression']['counts'],
        'latest': report['latest_delivery_checks']['counts'], 'llm_ready': gate['ready'],
        'tamarin_calls': sum(r['tool_calls'] for r in proofs)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
