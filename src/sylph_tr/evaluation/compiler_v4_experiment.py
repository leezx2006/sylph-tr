"""Frozen, bounded compiler experiments with real Lean and optional model calls.

No test transport, reference-answer lookup, production acceptance bypass, or
unbounded Tamarin fallback is used. Unsupported runtime groups remain recorded
as not executed. All examples are public synthetic development cases.
"""
from copy import deepcopy
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import time
import tracemalloc

from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.evaluation.compiler_v4_cases import coverage_cases, public_seed, extra_keys, with_width, target_variant, CONTROLS, FAULTS
from sylph_tr.evaluation.compiler_v4_semantics import build_schedule, compare_schedule, TRACE_SCENARIOS, normal
from sylph_tr.execution.budget import ExecutionBudget, ExecutionBudgetExceeded, execution_budget_scope
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, semantic_action_plan_contract
from sylph_tr.generation.repair.semantic_action_repairs import enforce_requirement_transcript_components_repair
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.canonical_bisimulation import export_bisimulation_instance
from sylph_tr.verification.canonical_kernel_bridge import (
    lower_candidate, check_canonical_kernel, discover_canonical_kernel, verify_report_binding,
    checker_identity, _declarations, _EXPRESSION)
from sylph_tr.verification.canonical_kernel_bridge import BridgeRejected
from sylph_tr.verification.lean_development import LeanDevelopmentTool


VERSION = 'sylph-tr.compiler-v4-experiment/1.2'
ARMS = ('direct_spthy', 'action_plan', 'action_plan_transcript_correction')


def dump(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')


def _error(exc):
    return {'type': type(exc).__name__, 'code': getattr(exc, 'code', None),
            'message': str(exc)[:3000]}


def _status_receipt(report):
    return {'status': report['status'], 'passed': report['passed'],
        'kernel_checked': report.get('bidirectional_refinement', {}).get('kernel_checked', False),
        'diagnostic': report.get('diagnostics', []), 'binding': report.get('binding', {})}


def freeze(root, output, *, model_calls=True):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    cases = coverage_cases(root)
    manifests = checker_identity()['files']
    for path in [*root.glob('src/sylph_tr/evaluation/compiler_v4_*.py'),
                 root / 'formal/CanonicalV4Audit.lean',
                 root / 'src/sylph_tr/verification/lean_development.py',
                 root / 'src/sylph_tr/evaluation/public_trace_pilot.py',
                 root / 'src/sylph_tr/runtime/providers/codex_cli_provider.py',
                 root / 'src/sylph_tr/generation/repair/semantic_action_repairs.py',
                 root / 'tools/environment/tamarin-wsl.cmd',
                 root / 'tools/environment/tamarin-wsl.ps1',
                 root / 'tests/unit/test_compiler_v4_experiment.py',
                 root / 'tools/testing/test-groups.json',
                 root / 'tools/evaluation/run_compiler_v4_experiments.py',
                 root / 'tools/evaluation/render_compiler_v4_report.py']:
        manifests[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    for path in (root / 'benchmarks/public-trace-pilot-v3').iterdir():
        if path.is_file():
            manifests[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    for relative in manifests:
        source, target = root / relative, output / 'source-snapshot' / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.read_bytes())
    for case in cases:
        dump(output / 'inputs' / (case['case_id'] + '.json'), case)
    models = [{'trial_id': f'{case}-{arm}-r{repeat}', 'case_id': case, 'arm': arm, 'repeat': repeat}
              for repeat in (1, 2) for case in ('challenge-base', 'nested-transcript') for arm in ARMS]
    manifest = {'schema_version': VERSION, 'registered_utc': datetime.now(timezone.utc).isoformat(),
        'authorization': None,
        'execution_permissions': {'preparation': 'local_only',
            'model': 'requires_explicit_current_run_authorization',
            'tamarin': 'not_authorized_by_freeze',
            'note': 'Budgets describe planned ceilings; preparing a manifest grants no external-call permission.'},
        'source_manifest': dict(sorted(manifests.items())), 'source_snapshot_sha256': canonical_sha256(manifests),
        'inputs': [{'case_id': c['case_id'], 'input_sha256': canonical_sha256(c),
                    'family': c['family'], 'expected_profile_supported': c['expected_profile_supported'],
                    'expectation': c['expectation']} for c in cases],
        'visibility': 'public_synthetic_development', 'hidden_benchmark': False,
        'scope': 'compiler conformance and concrete trace experiments; not natural-language fidelity or full compiler correctness',
        'fault_matrix': {'controls': list(CONTROLS), 'faults': list(FAULTS), 'source_cohorts': 1},
        'trace_scenarios': list(TRACE_SCENARIOS), 'trace_drivers': ['source', 'target'],
        'trace_expected_completion': {s: s in TRACE_SCENARIOS[:4] for s in TRACE_SCENARIOS},
        'trace_sessions_maximum': 3, 'trace_guarantee': 'concrete schedules only; no exhaustive/unbounded experimental claim',
        'model_trials': models, 'model_execution_requested': model_calls,
        'model_requested': os.environ.get('SYLPH_TR_CODEX_APP_MODEL', 'gpt-5.6-sol'),
        'reasoning_effort_requested': 'low', 'sampling_seed': None, 'temperature': None,
        'model_scope': 'candidate representation/conformance pilot; no RAG or full-system ablation claim',
        'budgets': {'max_wall_seconds': 3600, 'max_model_calls': 12 if model_calls else 0,
            'max_tamarin_calls': 16, 'max_observed_tokens': 120000, 'max_lean_process_reservations': 80,
            'lean_timeout_seconds': 60, 'model_timeout_seconds': 90, 'tamarin_timeout_seconds': 60,
            'hard_tamarin_memory_bytes': 4 * 1024 ** 3, 'host_retries': 0},
        'performance': {'repeats': 3, 'configurations': [[1, 1], [4, 1], [16, 1], [32, 1], [1, 2], [1, 4]],
            'python_memory_measure': 'tracemalloc peak Python allocations; not process RSS',
            'subprocess_peak_rss': None},
        'limitations': ['Source and target interpreters share the term representation/normalizer and finite target parser.',
            'A real Lean normalizer differential check covers the shared normalizer on registered concrete terms.',
            'Formal DSL/official-Tamarin/property-formula bridges remain open.',
            'No independent human fidelity adjudication; final strict acceptance remains false.',
            'CLI model identity is requested configuration; execution identity and exact internal retry count unavailable.']}
    manifest['manifest_sha256'] = canonical_sha256(manifest)
    dump(output / 'frozen-manifest.json', manifest)
    return manifest, cases


class Experiment:
    def __init__(self, root, output, manifest, cases):
        self.root, self.output, self.manifest, self.cases = root, output, manifest, cases
        self.kernel = discover_canonical_kernel()
        self.kernel = type(self.kernel)(self.kernel.formal_root, self.kernel.lake_path, 60)
        self.lean_reservations, self.lean_processes = 0, 0
        self.projections, self.materials = {}, {}
        self.result = {'schema_version': VERSION, 'manifest_sha256': manifest['manifest_sha256'],
            'started_utc': datetime.now(timezone.utc).isoformat(), 'groups': {}, 'rows': [],
            'strict_acceptance': False, 'full_compiler_correctness_proved': False,
            'protocol_security_proved': False, 'natural_language_fidelity_proved': False}
        self.budget = ExecutionBudget('compiler-v4', **{k: manifest['budgets'][k] for k in
            ('max_wall_seconds', 'max_model_calls', 'max_tamarin_calls', 'max_observed_tokens')})

    def reserve_lean(self):
        self.budget.remaining()
        if self.lean_reservations >= self.manifest['budgets']['max_lean_process_reservations']:
            raise ExecutionBudgetExceeded('Lean experiment reservation ceiling exhausted')
        self.lean_reservations += 1

    def record(self, group, row):
        row = {**row, 'group': group}
        self.result['rows'].append(row)
        dump(self.output / 'results.json', self.result)
        with (self.output / 'observations.jsonl').open('a', encoding='utf-8') as stream:
            stream.write(json.dumps(row, ensure_ascii=False) + '\n')
        print(json.dumps({'group': group, 'trial': row.get('trial_id', row.get('case_id')),
                          'status': row.get('status'), 'matches_expectation': row.get('matches_expectation')}, ensure_ascii=False), flush=True)

    def gate(self, case, projection, directory):
        self.reserve_lean()
        report = check_canonical_kernel(projection, case['environment'], case['plan'], kernel=self.kernel)
        self.lean_processes += report.get('kernel_execution', {}).get('execution', {}).get('kernel_process_calls', 0)
        dump(directory / 'kernel-report.json', report)
        verify_report_binding(report, projection, case['environment'], case['plan'])
        return report

    def preflight(self):
        from sylph_tr.evaluation.public_trace_pilot import _configuration, _wsl_inventory
        from sylph_tr.verification.bounded_process import execution_runtime_identity, LINUX_MEMORY_PROBE_CHILD, _require_memory_capability
        config = _configuration(self.root, os.environ)
        tamarin = config.get('TAMARIN_PROVER') or str(self.root / 'tools/environment/tamarin-wsl.cmd')
        preflight = {'python': platform.python_version(), 'platform': platform.platform(),
            'wsl_registration': _wsl_inventory(), 'tamarin': tamarin, 'model_cli': shutil.which('codex')}
        try:
            runtime = execution_runtime_identity(tamarin)
            _require_memory_capability(runtime)
            preflight['proof_runtime'] = {'ready': True, 'identity': runtime}
        except (RuntimeError, ValueError, OSError) as exc:
            preflight['proof_runtime'] = {'ready': False, 'reason': _error(exc), 'proof_calls': 0}
        if os.name == 'nt' and shutil.which('wsl.exe'):
            probe = ('import json,os,platform,subprocess,sys\nchild = ' + repr(LINUX_MEMORY_PROBE_CHILD) +
                '\np=subprocess.run([sys.executable,"-c",child],capture_output=True,timeout=5)\n' +
                'print(json.dumps({"kernel":platform.release(),"cgroup_v2":os.path.exists("/sys/fs/cgroup/cgroup.controllers"),'
                '"limit_bytes":67108864,"attempt_bytes":134217728,"probe_return_code":p.returncode,'
                '"probe_stdout":p.stdout.decode("utf-8",errors="replace"),'
                '"probe_stderr":p.stderr.decode("utf-8",errors="replace")}))')
            try:
                diagnostic = subprocess.run([shutil.which('wsl.exe'), '-d', 'Ubuntu-24.04', '--exec', '/usr/bin/python3', '-c', probe],
                    capture_output=True, timeout=15)
                preflight['guest_memory_diagnostic'] = json.loads(diagnostic.stdout.decode('utf-8'))
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                preflight['guest_memory_diagnostic'] = {'error': _error(exc)}
        if preflight['model_cli']:
            status = subprocess.run([preflight['model_cli'], 'login', 'status'], capture_output=True,
                                    text=True, errors='replace', timeout=15)
            preflight['model_account'] = {'ready': status.returncode == 0 and 'Logged in' in status.stdout + status.stderr,
                                         'return_code': status.returncode, 'account_details_recorded': False}
        else:
            preflight['model_account'] = {'ready': False}
        dump(self.output / 'preflight.json', preflight)
        self.result['preflight'] = preflight

    def coverage(self):
        for case in self.cases:
            directory = self.output / 'E1-coverage' / case['case_id']
            row = {'case_id': case['case_id'], 'family': case['family'],
                   'expected_profile_supported': case['expected_profile_supported'],
                   'expectation': deepcopy(case['expectation']), 'completed_stages': [],
                   'target_assertion_reached': False, 'witness_satisfied': False,
                   'matches_expectation': False}
            started = time.perf_counter()
            stage = 'compile'
            try:
                projection = compile_semantic_action_plan(case['plan'], case['environment'])
                row['completed_stages'].append(stage)
                row['compile_seconds'] = time.perf_counter() - started
                dump(directory / 'compiler-projection.json', projection)
                (directory / 'model.spthy').write_text(projection['compiled_protocol']['model_spthy'], encoding='utf-8', newline='\n')
                self.projections[case['case_id']] = projection
                stage = 'lowering'
                material = lower_candidate(case['environment'], case['plan'], projection=projection)
                row['completed_stages'].append(stage)
                self.materials[case['case_id']] = material
                stage = 'kernel'
                report = self.gate(case, projection, directory)
                row['completed_stages'].append(stage)
                row.update(_status_receipt(report), source_sha256=canonical_sha256([case['environment'], case['plan']]),
                           model_sha256=projection['compiled_protocol']['model_sha256'])
                expected = case['expectation']
                reached = (expected['stage'] == stage and expected['diagnostic_code'] is None
                    and all(p in row['completed_stages'] for p in expected['preconditions'])
                    and expected['obligation'] == 'actual_candidate_kernel_correspondence'
                    and expected['witness'] == 'bound_kernel_checked'
                    and report.get('kernel_execution', {}).get('status') == 'checked'
                    and type(report.get('kernel_execution', {}).get('value')) is bool)
                row['target_assertion_reached'] = reached
                row['witness_satisfied'] = reached and row['passed'] is True and row['kernel_checked'] is True
                row['matches_expectation'] = row['witness_satisfied']
            except (SemanticActionError, BridgeRejected) as exc:
                expected = case['expectation']
                reached = (stage == expected['stage'] and expected['diagnostic_code'] is not None
                    and exc.code == expected['diagnostic_code']
                    and expected['obligation'] == 'repeatable_signing_registration'
                    and all(p in row['completed_stages'] for p in expected['preconditions']))
                witnessed = reached and expected['witness'] == 'explicit_at_most_once_signing_key' and any(
                    k.get('kind') == 'signing_private' and k.get('initialization') == 'at_most_once'
                    for k in case['environment']['keys'])
                row.update(status='target_constraint_rejected' if witnessed else
                    'inconclusive_precondition_failure' if stage != expected['stage'] else 'unexpected_rejection',
                    passed=False, kernel_checked=False, error=_error(exc), failed_stage=stage,
                    target_assertion_reached=reached, witness_satisfied=witnessed,
                    matches_expectation=witnessed)
                dump(directory / 'rejection.json', row)
            except (RuntimeError, ValueError, OSError) as exc:
                failure = 'timeout' if isinstance(exc, TimeoutError) else 'execution_error'
                row.update(status=failure, passed=False, kernel_checked=False, error=_error(exc), failed_stage=stage,
                           matches_expectation=False)
                dump(directory / 'rejection.json', row)
            self.record('E1', row)

    def faults(self, interventions=None):
        case = next(c for c in self.cases if c['case_id'] == 'two-registered-keys')
        original = self.projections[case['case_id']]
        source_hash = canonical_sha256([case['environment'], case['plan'], original['typed_action_ir'], original['protocol_dsl']])
        for intervention in ((*CONTROLS, *FAULTS) if interventions is None else interventions):
            directory = self.output / 'E2-faults' / intervention
            candidate, metadata = target_variant(original, case['environment'], intervention)
            model = candidate['compiled_protocol']['model_spthy']
            directory.mkdir(parents=True, exist_ok=True)
            (directory / 'model.spthy').write_text(model, encoding='utf-8', newline='\n')
            row = {'trial_id': intervention, 'expected': 'passed' if intervention in CONTROLS else 'rejected',
                'source_sha256': source_hash, 'source_unchanged': source_hash == canonical_sha256([
                    case['environment'], case['plan'], candidate['typed_action_ir'], candidate['protocol_dsl']]),
                'model_sha256': text_sha256(model), **metadata}
            if metadata['parse_error'] is not None:
                # A malformed target has no bindable canonical report. Keep
                # this syntax control separate from semantic fault detection.
                row.update(status='syntax_rejected', passed=False, kernel_checked=False,
                    matches_expectation=intervention == 'missing_end' and row['source_unchanged'])
                dump(directory / 'parse-rejection.json', row)
                self.record('E2', row)
                continue
            try:
                report = self.gate(case, candidate, directory)
                row.update(_status_receipt(report))
                row['matches_expectation'] = (row['kernel_checked'] if intervention in CONTROLS
                    else row['status'] == 'rejected') and row['source_unchanged']
            except (RuntimeError, ValueError, OSError) as exc:
                row.update(status='execution_error', error=_error(exc), matches_expectation=False)
            self.record('E2', row)

    def audit(self):
        self.reserve_lean()
        tool = LeanDevelopmentTool()
        compiled = tool.run([self.root / 'formal/CanonicalV4Audit.lean'])
        self.lean_processes += compiled.execution.get('kernel_process_calls', 0)
        declarations = re.findall(r"^#print axioms (\S+)", (self.root / 'formal/CanonicalV4Audit.lean').read_text(encoding='utf-8'), re.M)
        output = compiled.stdout + compiled.stderr
        observed = re.findall(r"'([^']+)' (?:depends on axioms|does not depend on any axioms)", output)
        clean = all(name in {'propext', 'Quot.sound'} for names in re.findall(r'depends on axioms: \[([^\]]*)\]', output)
                    for name in names.replace('\n', '').replace(' ', '').split(',') if name)
        passed = compiled.returncode == 0 and sorted(observed) == sorted(declarations) and clean and 'sorryAx' not in output
        dump(self.output / 'formal-audit.json', {'return_code': compiled.returncode, 'stdout': compiled.stdout,
            'stderr': compiled.stderr, 'execution': compiled.execution, 'theorems': declarations, 'observed': observed})
        self.record('formal-audit', {'trial_id': 'all-v4-theorems', 'status': 'audited' if passed else 'failed',
            'theorems': len(declarations), 'matches_expectation': passed})

    def certificates(self):
        base = self.materials['challenge-base']
        for mutation in ('unchanged', 'event_arguments', 'guard', 'fresh_binder'):
            witness = deepcopy(base['witness'])
            rules = witness['bidirectional_refinement']['target_rules']
            if mutation == 'event_arguments':
                next(f for r in rules for f in r['events'] if len(f['arguments']) > 1)['arguments'].reverse()
            elif mutation == 'guard':
                next(r for r in rules if r['equalities'])['equalities'][0][1] = {'kind': 'atom', 'slot': 9999}
            elif mutation == 'fresh_binder':
                next(r for r in rules if r['fresh_binders'])['fresh_binders'][0] += 9999
            self.reserve_lean()
            receipt = self.kernel.evaluate_bool_checked(_declarations(base['state'], witness), _EXPRESSION)
            self.lean_processes += receipt['execution']['kernel_process_calls']
            dump(self.output / 'E2-certificates' / (mutation + '.json'), {'witness': witness, 'receipt': receipt})
            self.record('E2-certificate', {'trial_id': mutation, 'status': 'checked', 'value': receipt['value'],
                'matches_expectation': receipt['value'] is (mutation == 'unchanged')})

    def traces(self):
        for case in self.cases:
            cid = case['case_id']
            if not case['expected_profile_supported'] or cid not in self.materials:
                continue
            model = self.projections[cid]['compiled_protocol']['model_spthy']
            for driver in ('source', 'target'):
                for scenario in TRACE_SCENARIOS:
                    trial = cid + '-' + driver + '-' + scenario
                    row = {'trial_id': trial, 'case_id': cid, 'driver': driver, 'scenario': scenario}
                    expected = self.manifest['trace_expected_completion'][scenario]
                    try:
                        schedule = build_schedule(case['environment'], case['plan'], model, driver=driver, scenario=scenario)
                        replay = compare_schedule(case['environment'], case['plan'], model, schedule)
                        dump(self.output / 'E3-traces' / (trial + '.json'), replay)
                        at_expected_step = replay['completed'] or replay.get('failed_step') == len(schedule) - 1
                        row.update(status='matched' if replay['matched'] else 'mismatch', completed=replay['completed'],
                            concrete_prefixes=len(replay['prefixes']),
                            matches_expectation=replay['matched'] and replay['completed'] == expected and at_expected_step)
                    except (RuntimeError, ValueError, KeyError) as exc:
                        row.update(status='driver_error', error=_error(exc), matches_expectation=False)
                    self.record('E3', row)
        tool = LeanDevelopmentTool()
        for cid, material in self.materials.items():
            case = next(c for c in self.cases if c['case_id'] == cid)
            if not case['expected_profile_supported']:
                continue
            exported = export_bisimulation_instance(self.output / 'E3-closed' / cid, material['witness'])
            self.reserve_lean()
            compiled = tool.run([exported['lean_path']])
            self.lean_processes += compiled.execution.get('kernel_process_calls', 0)
            dump(self.output / 'E3-closed' / cid / 'compile-receipt.json', {
                'return_code': compiled.returncode, 'stdout': compiled.stdout, 'stderr': compiled.stderr,
                'execution': compiled.execution, 'export': exported})
            self.record('E3-closed', {'case_id': cid, 'status': 'compiled' if compiled.returncode == 0 else 'failed',
                'matches_expectation': compiled.returncode == 0 and 'sorryAx' not in compiled.stdout})

    def normalizers(self):
        from sylph_tr.evaluation.compiler_v4_semantics import normal
        atoms = [('pub', 0), ('pub', 1), ('fresh', 0), ('fresh', 1)]
        vectors = [*atoms, ('true',)]
        for a in atoms:
            for b in atoms:
                vectors.extend([('pair', a, b), ('fst', ('pair', a, b)), ('snd', ('pair', a, b)),
                    ('verify', ('sign', a, b), a, ('pk', b)),
                    ('verify', ('sign', a, b), ('pub', 9), ('pk', b)),
                    ('fst', ('pk', a))])
        vectors.extend(('sign', v, ('fresh', 8)) for v in list(vectors) if v[0] == 'verify')

        def render(t):
            if t[0] == 'true': return '.truth'
            if t[0] in {'pub', 'fresh'}: return ('.publicName ' if t[0] == 'pub' else '.freshName ') + str(t[1])
            return '.' + {'fst': 'first', 'snd': 'second'}.get(t[0], t[0]) + ' ' + ' '.join('(' + render(c) + ')' for c in t[1:])

        data = '[' + ', '.join('(' + render(t) + ', ' + render(normal(t)) + ')' for t in vectors) + ']'
        base = self.materials['challenge-base']
        declarations = _declarations(base['state'], base['witness']) + '\ndef experimentTerms : List (MessageTheoryV4.Term × MessageTheoryV4.Term) := ' + data
        expression = 'experimentTerms.all (fun p => decide (MessageTheoryV4.normalize p.1 = p.2))'
        self.reserve_lean()
        receipt = self.kernel.evaluate_bool_checked(declarations, expression)
        self.lean_processes += receipt['execution']['kernel_process_calls']
        dump(self.output / 'E3-normalization.json', {'vectors': vectors, 'expected': [normal(t) for t in vectors], 'receipt': receipt})
        self.record('E3-normalization', {'trial_id': 'python-vs-lean', 'status': 'checked',
            'vectors': len(vectors), 'matches_expectation': receipt['value'] is True})

    def official(self):
        from sylph_tr.verification.checker import CheckConfig, check_file
        from sylph_tr.verification.proofs import ProofConfig, run_proof
        preflight = self.result['preflight']
        for name in ('canonical', 'persistent-target-fault'):
            path = self.output / 'E4-tamarin' / (name + '.spthy')
            case = next(c for c in self.cases if c['case_id'] == 'two-registered-keys')
            projection = self.projections[case['case_id']]
            if name != 'canonical':
                projection, _ = target_variant(projection, case['environment'], 'state_persistent')
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(projection['compiled_protocol']['model_spthy'], encoding='utf-8', newline='\n')
            for lemma in ('HostDerivedExecutability', 'InjectiveAgreement'):
                row = {'trial_id': name + '-' + lemma, 'candidate': name, 'lemma': lemma,
                    'model_sha256': text_sha256(projection['compiled_protocol']['model_spthy']),
                    'lane': 'isolated diagnostic reference; rejected candidates never enter production proof queue'}
                if not preflight['proof_runtime']['ready']:
                    row.update(status='not_executed', reason=preflight['proof_runtime']['reason'])
                else:
                    proof = run_proof(path, lemma, 'exists-trace' if lemma == 'HostDerivedExecutability' else 'all-traces',
                                      ProofConfig(tamarin=preflight['tamarin'], timeout_seconds=60))
                    dump(path.with_name(row['trial_id'] + '.json'), asdict(proof))
                    row.update(status=proof.status, duration_seconds=proof.duration_seconds)
                self.record('E4', row)

    def performance(self):
        base, actions = public_seed(self.root)
        for width, keys in self.manifest['performance']['configurations']:
            env, plan = with_width(extra_keys(base, keys), actions, width)
            for repeat in range(1, 4):
                trial = f'width-{width}-keys-{keys}-r{repeat}'
                row = {'trial_id': trial, 'width': width, 'keys': keys, 'repeat': repeat}
                tracemalloc.start()
                start = time.perf_counter()
                try:
                    projection = compile_semantic_action_plan(plan, env)
                    row['compile_seconds'] = time.perf_counter() - start
                    start = time.perf_counter()
                    material = lower_candidate(env, plan, projection=projection)
                    row['lowering_seconds'] = time.perf_counter() - start
                    row['python_peak_allocations_bytes'] = tracemalloc.get_traced_memory()[1]
                    tracemalloc.stop()
                    row['rules'] = len(material['witness']['surface']['sealed_rules'])
                    row['model_bytes'] = len(projection['compiled_protocol']['model_spthy'].encode())
                    case = {'environment': env, 'plan': plan}
                    start = time.perf_counter()
                    report = self.gate(case, projection, self.output / 'E6-performance' / trial)
                    row.update(status=report['status'], lean_gate_seconds=time.perf_counter() - start,
                               matches_expectation=report.get('bidirectional_refinement', {}).get('kernel_checked') is True)
                except (RuntimeError, ValueError, OSError) as exc:
                    if tracemalloc.is_tracing(): tracemalloc.stop()
                    row.update(status='failed', error=_error(exc), matches_expectation=False)
                self.record('E6', row)

    def repairs(self):
        for cid in ('challenge-base', 'nested-transcript'):
            case = next(c for c in self.cases if c['case_id'] == cid)
            faulty = deepcopy(case['plan'])
            chosen = next(o for s in faulty['steps'] for o in s['operations']
                          if o['kind'] == 'build_transcript' and 'challenge' in o['components'])
            chosen['components'].remove('challenge')
            for enabled in (False, True):
                candidate, fixes = deepcopy(faulty), []
                row = {'trial_id': cid + ('-repair-on' if enabled else '-repair-off'), 'case_id': cid,
                       'correction_enabled': enabled, 'environment_sha256': canonical_sha256(case['environment']),
                       'faulty_plan_sha256': canonical_sha256(faulty)}
                try:
                    candidate, projection, fixes = self.compile_with_correction(candidate, case['environment'], enabled)
                    material = lower_candidate(case['environment'], candidate, projection=projection)
                    row.update(status='conformant', changed_plan_sha256=canonical_sha256(candidate), fixes=fixes,
                               matches_expectation=enabled)
                except (RuntimeError, ValueError) as exc:
                    row.update(status='rejected', error=_error(exc), matches_expectation=not enabled)
                dump(self.output / 'E5-repair-control' / (row['trial_id'] + '.json'),
                     {'row': row, 'candidate': candidate, 'frozen_faulty_plan': faulty, 'fixes': fixes})
                self.record('E5-repair', row)

    @staticmethod
    def compile_with_correction(plan, environment, enabled):
        fixes = []
        for _ in range(8):
            try:
                return plan, compile_semantic_action_plan(plan, environment), fixes
            except SemanticActionError as exc:
                if not enabled or exc.code != 'requirement.transcript_component_mismatch':
                    raise
                before = canonical_sha256(plan)
                plan = enforce_requirement_transcript_components_repair(plan, exc.to_data(), environment)
                fixes.append({'before': before, 'after': canonical_sha256(plan), 'diagnostic': exc.to_data()})
        raise ValueError('transcript correction iteration ceiling reached')

    def models(self):
        from sylph_tr.runtime.providers.codex_cli_provider import CodexCliProvider
        preflight = self.result['preflight']
        provider = None
        blocked = None
        if not self.manifest['model_execution_requested']:
            blocked = 'model execution disabled in this registered run'
        elif not preflight['model_account']['ready']:
            blocked = 'ChatGPT-authenticated model provider not ready'
        else:
            provider = CodexCliProvider(Path(preflight['model_cli']), self.output / 'model-calls',
                model=self.manifest['model_requested'], reasoning_effort='low', isolated_generation=True)
        for registered in self.manifest['model_trials']:
            row = {**registered, 'model_requested': self.manifest['model_requested'],
                'execution_model_identity': None, 'natural_language_fidelity': None, 'security_result': 'not_established',
                'sampling_seed': None, 'model_host_calls': 0}
            if blocked:
                row.update(status='not_executed', reason=blocked)
                self.record('E5-model', row); continue
            case = next(c for c in self.cases if c['case_id'] == row['case_id'])
            directory = self.output / 'E5-model' / row['trial_id']
            direct = row['arm'] == 'direct_spthy'
            schema = {'type': 'object', 'additionalProperties': False,
                'properties': {'model_spthy': {'type': 'string'}}, 'required': ['model_spthy']} if direct else semantic_action_plan_contract(case['environment'])
            context = provider._model_call_context
            context.workflow_id, context.model_call_budget = row['trial_id'], 1
            context.source_text, context.purpose = 'Public synthetic frozen compiler conformance task.', 'compiler-experiment'
            instruction = ('Generate a complete canonical Tamarin model as model_spthy.' if direct
                else 'Generate the complete semantic action plan JSON, not Tamarin code.')
            instruction += (' Preserve every frozen atomic group, ordered transcript, message, verification, state access and goal. '
                'Use one step per atomic group, with step_id equal to group_id without the Atomic suffix. '
                'Emit source Running/Commit events. Termination may occur only at the end of a step. '
                'Key setup and host instrumentation are compiler-owned in the action-plan format. '
                'For direct Tamarin use theory SylphTR_<protocol_id>, builtins: signing, '
                'SetupLtk_<private-key-id>, Step_<step_id>, State_<state-id>, Event_<event-id>, '
                'persistent Ltk_<private-key-id>(owner,key), Pk_<private-key-id>(owner,pk(key)); '
                'exact Equality restriction, named source goals and HostDerivedExecutability. '
                'The latter requires Event_HostStepReached_<step-id> observations for each atomic step, '
                'with shared nonpublic message/state interface fields in sorted reference order. '
                'This is a format-conformance task on public structured requirements, not a hidden protocol benchmark. '
                'Do not call tools, read files, or claim verification. Return only the requested JSON.')
            messages = [{'role': 'system', 'content': instruction}, {'role': 'user',
                'content': json.dumps({'requirement_environment': case['environment']}, ensure_ascii=False)}]
            dump(directory / 'registered-request.json', {'messages': messages, 'schema': schema,
                'reference_plan_or_target_supplied_to_model': False})
            start = time.perf_counter()
            try:
                response = provider.call_once(messages=messages, response_schema=schema, timeout_seconds=90)
                dump(directory / 'response.json', response)
                if direct:
                    projection = deepcopy(self.projections[row['case_id']])
                    from sylph_tr.verification.canonical_formula_surface import actual_units
                    from sylph_tr.verification.canonical_source_obligations import require
                    compiled = projection['compiled_protocol']
                    compiled.update(model_spthy=response['model_spthy'], model_sha256=text_sha256(response['model_spthy']))
                    units, _ = actual_units(compiled, case['environment']['protocol_id'])
                    compiled['codegen_units'] = units
                    # Source/property obligations remain frozen; the checker
                    # reads actual lemmas rather than trusting this metadata.
                    candidate_case = case
                else:
                    candidate, projection, fixes = self.compile_with_correction(
                        response, case['environment'], row['arm'] == 'action_plan_transcript_correction')
                    row['corrections'] = fixes
                    candidate_case = {**case, 'plan': candidate}
                dump(directory / 'candidate-projection.json', projection)
                report = self.gate(candidate_case, projection, directory)
                row.update(_status_receipt(report))
            except (RuntimeError, ValueError, OSError, KeyError, TimeoutError) as exc:
                row.update(status='generation_or_candidate_rejected', error=_error(exc))
                # Infrastructure/transport failure stops the rest, not repeated
                # spending on the same account/CLI failure. Candidate validation
                # errors retain the remaining frozen trials.
                if not isinstance(exc, (SemanticActionError, KeyError)) and ('Codex CLI exited' in str(exc)
                        or 'Codex CLI timed out' in str(exc) or isinstance(exc, ExecutionBudgetExceeded)):
                    blocked = 'provider infrastructure/budget failure; remaining registered trials not dispatched'
            ledger = provider._model_ledger_snapshot(row['trial_id'])
            row['model_host_calls'] = ledger['model_calls']
            row['duration_seconds'] = time.perf_counter() - start
            row['usage'] = ledger['model_usage_summary']
            dump(directory / 'model-ledger.json', ledger)
            self.record('E5-model', row)

    def run(self):
        with execution_budget_scope(self.budget):
            self.preflight()
            phases = (('audit', self.audit), ('coverage', self.coverage), ('faults', self.faults), ('certificates', self.certificates),
                ('traces', self.traces), ('normalizers', self.normalizers), ('official', self.official),
                ('performance', self.performance), ('repairs', self.repairs), ('models', self.models))
            for name, run in phases:
                start = time.perf_counter()
                try:
                    run()
                    self.result['groups'][name] = {'status': 'finished', 'duration_seconds': time.perf_counter() - start}
                except (RuntimeError, ValueError, OSError, KeyError) as exc:
                    self.result['groups'][name] = {'status': 'incomplete', 'error': _error(exc)}
                dump(self.output / 'results.json', self.result)
            actual = {p: hashlib.sha256((self.root / p).read_bytes()).hexdigest() for p in self.manifest['source_manifest']}
            self.result.update(source_snapshot_unchanged=actual == self.manifest['source_manifest'],
                finished_utc=datetime.now(timezone.utc).isoformat(), execution_budget=self.budget.report(),
                lean_process_reservations=self.lean_reservations, lean_process_calls_observed=self.lean_processes)
            dump(self.output / 'results.json', self.result)
        return self.result
