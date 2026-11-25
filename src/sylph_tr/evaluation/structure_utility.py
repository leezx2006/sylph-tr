"""Paired offline ablations and real generation pilot for architecture utility.

Counterfactual decisions are observations only: none enter production acceptance.
Mutation labels are predeclared, concrete replay is an additional independent
oracle, and correlated variants are never counted as independent protocols.
"""
from collections import Counter, defaultdict
from copy import deepcopy
from datetime import datetime, timezone
import csv
import hashlib
import html
import json
import os
from pathlib import Path
import random
import shutil
import time
from urllib.parse import urlsplit

from sylph_tr.evaluation.compiler_v4_cases import coverage_cases, extra_keys, target_variant, CONTROLS, FAULTS
from sylph_tr.evaluation.compiler_v4_experiment import Experiment, dump, _status_receipt, _error
from sylph_tr.evaluation.compiler_v4_semantics import build_schedule, compare_schedule, TRACE_SCENARIOS, unpack, pack
from sylph_tr.execution.budget import execution_budget_scope
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, semantic_action_plan_contract
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.runtime.providers.codex_cli_provider import CodexCliProvider
from sylph_tr.verification.canonical_formula_surface import actual_units
from sylph_tr.verification.canonical_source_obligations import check_source_obligations
from sylph_tr.verification.canonical_kernel_bridge import checker_identity, lower_candidate


VERSION = 'sylph-tr.structure-utility/1.0'
CASE_IDS = ('challenge-base', 'nested-transcript', 'two-registered-keys', 'state-width-16')
ARMS = ('syntax_only', 'source_semantics', 'full_kernel')
REPAIR_VARIANTS = ('clean', 'missing_component', 'swapped_components', 'missing_verification')
DYNAMIC_FAULTS = tuple(f for f in FAULTS if f not in {'goal_weakened', 'extra_restriction', 'missing_end'})


def cases_for_run(root):
    cases = [c for c in coverage_cases(root) if c['case_id'] in CASE_IDS]
    for case in cases:
        if sum(k['kind'] == 'signing_private' for k in case['environment']['keys']) == 1:
            case['environment'] = extra_keys(case['environment'], 2)
    return cases


def schedules(case, model):
    env, plan = case['environment'], case['plan']
    result = {name: build_schedule(env, plan, model, driver='source', scenario=name) for name in TRACE_SCENARIOS}
    forged = deepcopy(result['sequential-one'])
    message = next(m for m in env['messages'] if m['id'] == 'AuthenticationMessage')
    values = unpack(forged[-1]['inputs'][0], len(message['fields']))
    signature = next(o['output_ref'] for s in plan['steps'] for o in s['operations'] if o['kind'] == 'sign_registered')
    values[message['fields'].index(signature)] = ('pub', 'experiment_forged_signature')
    forged[-1]['inputs'][0] = pack(values)
    result['forged-signature'] = forged
    return result


def replay_oracle(case, model, choices):
    """No compiler/witness-derived expected outcome; replay the frozen source."""
    observations = []
    for scenario, schedule in choices.items():
        try:
            replay = compare_schedule(case['environment'], case['plan'], model, schedule)
            observations.append({'scenario': scenario, 'status': replay['status'], 'replay': replay})
        except (ValueError, KeyError, TypeError) as exc:
            observations.append({'scenario': scenario, 'status': 'harness_error', 'error': _error(exc)})
    failures = [r for r in observations if r['status'] in {'invalid_schedule', 'unsupported', 'harness_error'}]
    completed = sum(r['status'] == 'enabled' and r['replay']['nonempty_execution'] for r in observations)
    common = {'errors': failures, 'schedules': len(choices), 'observations': observations,
              'completed_protocol_schedules': completed, 'exhaustive': False}
    for status in ('harness_error', 'invalid_schedule', 'unsupported', 'divergence'):
        found = next((r for r in observations if r['status'] == status), None)
        if found:
            return {**common, **found}
    return {**common, 'status': 'no_divergence_observed' if completed else 'inconclusive_no_completed_execution'}


def repair_variant(plan, variant):
    changed = deepcopy(plan)
    if variant == 'missing_verification':
        step = next(s for s in changed['steps'] if any(o['kind'] == 'verify_registered_signature' for o in s['operations']))
        step['operations'] = [o for o in step['operations'] if o['kind'] != 'verify_registered_signature']
    elif variant != 'clean':
        op = next(o for s in changed['steps'] for o in s['operations'] if o['kind'] == 'build_transcript' and len(o['components']) >= 2)
        if variant == 'missing_component': op['components'].pop()
        elif variant == 'swapped_components': op['components'][0], op['components'][1] = op['components'][1], op['components'][0]
        else: raise ValueError('unknown repair variant')
    return changed


def bind_actual_projection(reference, env, model):
    candidate = deepcopy(reference)
    compiled = candidate['compiled_protocol']
    compiled.update(model_spthy=model, model_sha256=text_sha256(model), external_model_candidate=True)
    units, _ = actual_units(compiled, env['protocol_id'])
    compiled['codegen_units'] = units
    lemmas = {u['name']: u for u in units if u['kind'] == 'lemma'}
    for prop in compiled['property_ast']['properties']:
        if prop['id'] in lemmas:
            prop['formula_ast'] = deepcopy(lemmas[prop['id']]['formula'])
            prop['trace_quantifier'] = lemmas[prop['id']]['trace_quantifier']
    document = compiled['property_ast']
    document['property_ast_sha256'] = canonical_sha256({k: v for k, v in document.items() if k != 'property_ast_sha256'})
    return candidate


def _proxy_origin(proxy):
    if not proxy:
        return None
    try:
        parsed = urlsplit(proxy)
        if parsed.scheme not in {'http', 'https', 'socks5', 'socks5h'} or not parsed.hostname:
            return 'configured_origin_unavailable'
        host = '[' + parsed.hostname + ']' if ':' in parsed.hostname else parsed.hostname
        return parsed.scheme + '://' + host + (':' + str(parsed.port) if parsed.port else '')
    except (ValueError, TypeError):
        return 'configured_origin_unavailable'


def register(root, output, proxy, *, authorize_model_calls=False):
    output.mkdir(parents=True, exist_ok=False)
    cases = cases_for_run(root)
    sources = dict(checker_identity()['files'])
    for p in [*root.glob('src/sylph_tr/evaluation/compiler_v4_*.py'),
              root / 'src/sylph_tr/evaluation/structure_utility.py',
              root / 'src/sylph_tr/runtime/providers/codex_cli_provider.py',
              root / 'src/sylph_tr/generation/repair/semantic_action_repairs.py',
              root / 'tools/evaluation/run_structure_utility.py',
              root / 'tests/unit/test_structure_utility.py']:
        sources[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    for name in sources:
        dest = output / 'source-snapshot' / name
        dest.parent.mkdir(parents=True, exist_ok=True); dest.write_bytes((root / name).read_bytes())
    for case in cases: dump(output / 'inputs' / (case['case_id'] + '.json'), case)
    trials = [{'trial_id': f'{cid}-{representation}-r{repeat}', 'case_id': cid, 'representation': representation, 'repeat': repeat}
              for repeat in (1, 2) for cid in ('challenge-base', 'nested-transcript')
              for representation in ('direct_spthy', 'action_plan')]
    random.Random(417).shuffle(trials)
    manifest = {'schema_version': VERSION, 'registered_utc': datetime.now(timezone.utc).isoformat(),
        'authorization': ({'source': 'explicit_current_invocation', 'model_calls': 8,
                           'tamarin_calls': 0} if authorize_model_calls is True else None),
        'source_manifest': sources, 'input_sha256': canonical_sha256(cases),
        'scope': 'public development mechanism ablations and canonical-format generation pilot',
        'independent_protocol_families': 1, 'prior_development_exposure': True, 'hidden_test_set': False,
        'case_ids': [c['case_id'] for c in cases], 'matrix': {'controls': list(CONTROLS), 'faults': list(FAULTS), 'arms': list(ARMS)},
        'labels': 'Known interventions, fixed before execution. Semantic preservation, not security ground truth.',
        'dynamic_faults': list(DYNAMIC_FAULTS), 'dynamic_scenarios': [*TRACE_SCENARIOS, 'forged-signature'],
        'repair_variants': list(REPAIR_VARIANTS), 'repair_expected_recovery': {'clean': True, 'missing_component': True,
            'swapped_components': True, 'missing_verification': False},
        'model_trials': trials, 'requested_model': 'gpt-5.6-sol', 'requested_effort': 'low',
        'model_sampling_seed': None, 'execution_order_seed': 417,
        'model_comparison': '4 direct vs 4 action-plan generations; each plan also evaluated with diagnostic repair on the identical sample',
        'connection': {'system_proxy_used': bool(proxy), 'proxy_origin': _proxy_origin(proxy), 'persistent_settings_changed': False,
            'connectivity_receipt': None, 'probe_observed_tokens': 0,
            'probe_token_ceiling_crossed': False, 'probe_counted_as_utility_sample': False,
            'status': 'not_executed'},
        'budgets': {'max_wall_seconds': 1800, 'max_model_calls': 8, 'max_tamarin_calls': 0,
            'max_observed_tokens': 160000, 'max_lean_process_reservations': 128, 'model_timeout_seconds': 120},
        'analysis': {'unit': 'same-case same-candidate paired decisions', 'uncertainty': 'descriptive only; one previously exposed family',
            'missing_values': 'preserve transport failures, unsupported and unexecuted rows',
            'separate_claims': ['fault filtering', 'repair restoration', 'format generation', 'formal kernel contribution'],
            'proof_security_claim': False, 'natural_language_fidelity_claim': False,
            'shared_oracle_dependencies': ['finite target parser', 'term representation and normalizer']}}
    manifest['manifest_sha256'] = canonical_sha256(manifest)
    dump(output / 'frozen-manifest.json', manifest)
    return manifest, cases


class UtilityExperiment(Experiment):
    def __init__(self, root, output, manifest, cases):
        super().__init__(root, output, manifest, cases)
        self.result['schema_version'] = VERSION
        self.choices = {}

    def prepare(self):
        for case in self.cases:
            projection = compile_semantic_action_plan(case['plan'], case['environment'])
            self.projections[case['case_id']] = projection
            self.choices[case['case_id']] = schedules(case, projection['compiled_protocol']['model_spthy'])
            dump(self.output / 'references' / (case['case_id'] + '.json'), projection)

    def paired_guards(self):
        for case in self.cases:
            cid = case['case_id']
            for mutation in (*CONTROLS, *FAULTS):
                candidate, metadata = target_variant(self.projections[cid], case['environment'], mutation)
                directory = self.output / 'guard-matrix' / cid / mutation
                directory.mkdir(parents=True, exist_ok=True)
                model = candidate['compiled_protocol']['model_spthy']
                (directory / 'candidate.spthy').write_text(model, encoding='utf-8')
                dump(directory / 'projection.json', candidate)
                oracle = replay_oracle(case, model, self.choices[cid]) if mutation in (*CONTROLS, *DYNAMIC_FAULTS) else {'status': 'not_applicable', 'reason': 'property/syntax intervention; predeclared label only'}
                dump(directory / 'independent-oracle.json', oracle)
                source_hash = canonical_sha256([case['environment'], case['plan'], candidate['typed_action_ir'], candidate['protocol_dsl']])
                base_hash = canonical_sha256([case['environment'], case['plan'], self.projections[cid]['typed_action_ir'], self.projections[cid]['protocol_dsl']])
                for arm in ARMS:
                    row = {'trial_id': cid + '-' + mutation + '-' + arm, 'case_id': cid, 'mutation': mutation,
                        'arm': arm, 'label': 'preserving' if mutation in CONTROLS else 'fault',
                        'semantic_fault': mutation in FAULTS and mutation != 'missing_end',
                        'source_sha256': source_hash, 'source_unchanged': source_hash == base_hash,
                        'candidate_sha256': text_sha256(model), 'oracle': oracle['status'], **metadata}
                    started = time.perf_counter()
                    try:
                        if metadata['parse_error']:
                            row.update(status='syntax_rejected', would_accept=False)
                        elif arm == 'syntax_only':
                            actual_units(candidate['compiled_protocol'], case['environment']['protocol_id'])
                            row.update(status='parsed', would_accept=True)
                        elif arm == 'source_semantics':
                            check_source_obligations(candidate, case['environment'], case['plan'])
                            row.update(status='source_checked', would_accept=True)
                        else:
                            report = self.gate(case, candidate, directory / arm)
                            row.update(_status_receipt(report), would_accept=report.get('bidirectional_refinement', {}).get('kernel_checked') is True)
                            if report['status'] in {'dependency_unavailable', 'cancelled'}: row['would_accept'] = None
                    except ValueError as exc:
                        row.update(status='rejected', would_accept=False, error=_error(exc))
                    except (RuntimeError, OSError) as exc:
                        row.update(status='execution_error', would_accept=None, error=_error(exc))
                    row['duration_seconds'] = time.perf_counter() - started
                    row['matches_expectation'] = row['would_accept'] is (mutation in CONTROLS) and row['source_unchanged']
                    self.record('paired-guards', row)

    def paired_repairs(self):
        for case in self.cases:
            for mutation in REPAIR_VARIANTS:
                faulty = repair_variant(case['plan'], mutation)
                for enabled in (False, True):
                    row = {'trial_id': case['case_id'] + '-' + mutation + ('-on' if enabled else '-off'),
                        'case_id': case['case_id'], 'mutation': mutation, 'repair_enabled': enabled,
                        'initial_candidate_sha256': canonical_sha256(faulty),
                        'environment_sha256': canonical_sha256(case['environment']), 'restored': False}
                    directory = self.output / 'repair-matrix' / row['trial_id']
                    dump(directory / 'initial-plan.json', faulty)
                    try:
                        changed, projection, fixes = self.compile_with_correction(deepcopy(faulty), case['environment'], enabled)
                        lower_candidate(case['environment'], changed, projection=projection)
                        oracle = replay_oracle(case, projection['compiled_protocol']['model_spthy'], self.choices[case['case_id']])
                        dump(directory / 'oracle.json', oracle)
                        dump(directory / 'candidate.json', {'plan': changed, 'projection': projection, 'fixes': fixes})
                        row.update(status='conformant', restored=oracle['status'] == 'no_divergence_observed', fixes=len(fixes),
                            candidate_sha256=canonical_sha256(changed), oracle=oracle['status'])
                    except (ValueError, RuntimeError) as exc:
                        row.update(status='rejected', error=_error(exc))
                    self.record('paired-repairs', row)

    def request(self, case, direct):
        common = ('You are a JSON generation provider for a public compiler-conformance experiment. '
            'Preserve all frozen messages, atomic groups and their operation order, transcript components, key identities, '
            'one-use state, comparisons, verified event guards, event arguments, and security goals. '
            'Use step_id equal to atomic group_id without its Atomic suffix. Terminate only at the end of a step. '
            'Do not use tools or claim verification. Return the requested JSON object only. ')
        if direct:
            description = ('Generate model_spthy, a complete model in this finite canonical Tamarin format. '
                'Header: theory SylphTR_<protocol_id>, begin, builtins: signing; final end. '
                'Use SetupLtk_<private-key-id> and Step_<step-id> rules. Each repeatable setup consumes Fr(~key), emits '
                'Registered_<private-key-id>(owner,~key), and produces !Ltk_<private-key-id>(owner,~key), '
                '!Pk_<private-key-id>(owner,pk(~key)), Out(pk(~key)). Owners and public value IDs are quoted constants. '
                'State_<state-id>(owner,ordered_fields) is linear. Event_<event-id> has its declared ordered arguments. '
                'Right-nest tuples for ordered messages and transcripts; equality checks are Eq(a,b) action facts with '
                'restriction Equality: "All x y #i. Eq(x,y) @ #i ==> x = y". Verification uses verify(s,m,pk)=true '
                'through Eq(verify(s,m,pk),true). Emit Event_HostStepReached_<step-id> with sorted nonpublic shared '
                'message/state references, at each protocol step. Include the named authentication goal and an '
                'exists-trace HostDerivedExecutability lemma requiring those markers with linked interface values. '
                'No other restrictions or assumptions are permitted. Local term binder names are free.')
            schema = {'type': 'object', 'properties': {'model_spthy': {'type': 'string'}}, 'required': ['model_spthy'], 'additionalProperties': False}
        else:
            description = ('Generate the complete semantic action plan matching the supplied schema. '
                'The compiler handles key setup and host executability markers. '
                'Build every declared local transcript and retain successful verification before a commit event.')
            schema = semantic_action_plan_contract(case['environment'])
        return [{'role': 'system', 'content': common + description}, {'role': 'user',
            'content': json.dumps({'requirement_environment': case['environment']}, ensure_ascii=False)}], schema

    def model_pilot(self):
        provider = CodexCliProvider(Path(shutil.which('codex')), self.output / 'model-calls',
            model=self.manifest['requested_model'], reasoning_effort='low', isolated_generation=True)
        consecutive_errors, blocked = 0, False
        for trial in self.manifest['model_trials']:
            cid = trial['case_id']; case = next(c for c in self.cases if c['case_id'] == cid)
            base = {**trial, 'host_model_calls': 0, 'usage': None, 'execution_model_identity': None}
            directory = self.output / 'model-pilot' / trial['trial_id']
            if blocked:
                self.record('generation', {**base, 'status': 'not_executed', 'reason': 'two consecutive transport failures or total budget exhausted'})
                continue
            messages, schema = self.request(case, trial['representation'] == 'direct_spthy')
            dump(directory / 'request.json', {'messages': messages, 'schema': schema, 'reference_plan_or_model_supplied': False})
            provider._model_call_context.workflow_id = trial['trial_id']; provider._model_call_context.model_call_budget = 1
            provider._model_call_context.purpose = 'structure-utility'
            start = time.perf_counter()
            try:
                response = provider.call_once(messages=messages, response_schema=schema, timeout_seconds=120)
                dump(directory / 'response.json', response)
                consecutive_errors = 0
                base['status'] = 'response_received'
            except (RuntimeError, ValueError, OSError, TimeoutError) as exc:
                base.update(status='generation_unavailable', error=_error(exc))
                consecutive_errors += 1
                blocked = consecutive_errors >= 2 or 'budget' in str(exc).lower() or 'ceiling' in str(exc).lower()
                response = None
            ledger = provider._model_ledger_snapshot(trial['trial_id'])
            dump(directory / 'ledger.json', ledger)
            base.update(host_model_calls=ledger['model_calls'], usage=ledger['model_usage_summary'],
                        generation_seconds=time.perf_counter() - start)
            self.record('generation', base)
            if response is None: continue
            for repair in ((False,) if trial['representation'] == 'direct_spthy' else (False, True)):
                row = {**trial, 'trial_id': trial['trial_id'] + ('-repair' if repair else '-initial'),
                    'generation_id': trial['trial_id'], 'repair_enabled': repair, 'kernel_checked': False,
                    'initial_response_sha256': canonical_sha256(response), 'same_generation_reused': repair,
                    'strict_acceptance': False, 'protocol_security_proved': False}
                target = directory / ('repaired' if repair else 'initial')
                try:
                    if trial['representation'] == 'direct_spthy':
                        candidate = bind_actual_projection(self.projections[cid], case['environment'], response['model_spthy'])
                        proposal_case = case
                    else:
                        plan, candidate, fixes = self.compile_with_correction(deepcopy(response), case['environment'], repair)
                        row['fixes'] = fixes
                        proposal_case = {**case, 'plan': plan}
                    dump(target / 'projection.json', candidate)
                    row['surface_available'] = True
                    oracle = replay_oracle(case, candidate['compiled_protocol']['model_spthy'], self.choices[cid])
                    dump(target / 'oracle.json', oracle)
                    row['oracle'] = oracle['status']
                    report = self.gate(proposal_case, candidate, target)
                    row.update(_status_receipt(report))
                except (RuntimeError, ValueError, KeyError, TypeError) as exc:
                    row.update(status='candidate_rejected', error=_error(exc))
                self.record('generation-evaluation', row)

    def execute(self):
        if self.manifest.get('authorization') != {'source': 'explicit_current_invocation', 'model_calls': 8, 'tamarin_calls': 0}:
            raise ValueError('Real utility experiment requires current explicit invocation authorization; registration is preparation only')
        try:
            with execution_budget_scope(self.budget):
                for name, operation in [('prepare', self.prepare), ('paired_guards', self.paired_guards),
                                        ('paired_repairs', self.paired_repairs), ('model_pilot', self.model_pilot)]:
                    start = time.perf_counter()
                    try:
                        operation(); self.result['groups'][name] = {'status': 'finished', 'seconds': time.perf_counter() - start}
                    except (RuntimeError, ValueError, KeyError, OSError, TypeError) as exc:
                        self.result['groups'][name] = {'status': 'incomplete', 'error': _error(exc)}
                    dump(self.output / 'results.json', self.result)
        finally:
            self.result.update(finished_utc=datetime.now(timezone.utc).isoformat(), execution_budget=self.budget.report(),
                source_snapshot_unchanged=all(hashlib.sha256((self.root / p).read_bytes()).hexdigest() == h for p, h in self.manifest['source_manifest'].items()),
                lean_process_reservations=self.lean_reservations, lean_process_calls_observed=self.lean_processes)
            dump(self.output / 'results.json', self.result)
        return self.result


def summarize(manifest, result):
    rows = result['rows']; summary = {'guard_arms': [], 'repair_pairs': [], 'model_arms': []}
    for arm in ARMS:
        data = [r for r in rows if r['group'] == 'paired-guards' and r['arm'] == arm]
        summary['guard_arms'].append({'arm': arm, 'registered': len(manifest['case_ids']) * (len(CONTROLS)+len(FAULTS)),
            'observed': len(data), 'semantic_faults': sum(r['semantic_fault'] for r in data),
            'false_accepts': sum(r['semantic_fault'] and r['would_accept'] is True for r in data),
            'controls': sum(r['label'] == 'preserving' for r in data),
            'false_rejects': sum(r['label'] == 'preserving' and r['would_accept'] is False for r in data),
            'execution_errors': sum(r['would_accept'] is None for r in data)})
    pairs = defaultdict(dict)
    for r in rows:
        if r['group'] == 'paired-repairs': pairs[(r['case_id'], r['mutation'])][r['repair_enabled']] = r
    for (cid, mutation), pair in pairs.items():
        off, on = pair.get(False), pair.get(True)
        summary['repair_pairs'].append({'case_id': cid, 'mutation': mutation,
            'off_restored': off['restored'] if off else None, 'on_restored': on['restored'] if on else None,
            'same_input': bool(off and on and off['initial_candidate_sha256'] == on['initial_candidate_sha256'])})
    generation = [r for r in rows if r['group'] == 'generation']
    evaluations = [r for r in rows if r['group'] == 'generation-evaluation']
    for representation, repair in [('direct_spthy', False), ('action_plan', False), ('action_plan', True)]:
        sample = [r for r in generation if r['representation'] == representation]
        evaluated = [r for r in evaluations if r['representation'] == representation and r['repair_enabled'] == repair]
        summary['model_arms'].append({'representation': representation, 'repair': repair,
            'registered': sum(t['representation'] == representation for t in manifest['model_trials']),
            'responses': sum(r['status'] == 'response_received' for r in sample), 'evaluated': len(evaluated),
            'kernel_passed': sum(r['kernel_checked'] is True for r in evaluated),
            'concrete_match': sum(r.get('oracle') == 'no_divergence_observed' for r in evaluated),
            'sample_is_reused': repair})
    summary['dynamic_witnesses'] = {'observed': sum(r['oracle'] == 'divergence' for r in rows if r['group']=='paired-guards' and r['arm']=='syntax_only' and r['mutation'] in DYNAMIC_FAULTS),
        'registered': len(manifest['case_ids']) * len(DYNAMIC_FAULTS)}
    summary['source_snapshot_unchanged'] = result.get('source_snapshot_unchanged')
    summary['execution_budget'] = result.get('execution_budget')
    return summary


def report(output, manifest, results):
    summary = summarize(manifest, results); dump(output / 'summary.json', summary)
    fields = sorted({k for r in results['rows'] for k in r})
    with (output / 'measurements.csv').open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.DictWriter(f, fields); writer.writeheader()
        for r in results['rows']: writer.writerow({k: json.dumps(v, ensure_ascii=False) if isinstance(v,(dict,list)) else v for k,v in r.items()})
    sections = ['<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>结构有效性配对实验</title>',
        '<style>body{font:16px/1.8 system-ui,"Microsoft YaHei",sans-serif;max-width:1080px;margin:40px auto;padding:0 24px;color:#182b43}h1{font-size:30px}h2{margin-top:35px;font-size:22px}table{border-collapse:collapse;width:100%;font-size:14px}th,td{padding:9px;border-bottom:1px solid #ddd;text-align:left;overflow-wrap:anywhere}th{background:#eaf0f6}p{overflow-wrap:anywhere}</style>',
        '<h1>SYLPH-TR 结构有效性：配对消融实验</h1><p>2026-10-18 · 公开开发集 · 保留失败与未执行项</p>',
        '<p><a href="frozen-manifest.json">冻结清单</a> · <a href="results.json">原始结果</a> · <a href="measurements.csv">逐行 CSV</a></p>']
    def p(text): sections.append('<p>'+html.escape(str(text))+'</p>')
    def h(text): sections.append('<h2>'+html.escape(text)+'</h2>')
    def table(headers, data):
        sections.append('<table><thead><tr>'+''.join('<th>'+html.escape(str(v))+'</th>' for v in headers)+'</tr></thead><tbody>')
        sections.extend('<tr>'+''.join('<td>'+html.escape(str(v))+'</td>' for v in r)+'</tr>' for r in data)
        sections.append('</tbody></table>')
    h('能够回答的问题')
    p('本次检验同一候选经过不同校验层的错误接纳率，以及同一缺陷输入经过诊断修复后的恢复率。所有弱校验结果均为离线反事实观测，没有进入生产接受流程。模型部分补充直接代码与结构化计划在当前有限规范下的生成结果。')
    p('4 个案例是此前已见的同一 SignedChallenge 家族变体，并非 4 个独立协议。人工故障有已知干预标签；具体执行反例提供额外核查。结果是机制证据，不作为隐藏基准泛化、自然语言保真或协议安全结论。')
    h('同候选配对：校验结构的增益')
    table(['校验条件','已记录/登记','语义故障','错误接纳','无害控制','误拒绝','执行错误'],
        [[r['arm'],f"{r['observed']}/{r['registered']}",r['semantic_faults'],r['false_accepts'],r['controls'],r['false_rejects'],r['execution_errors']] for r in summary['guard_arms']])
    p('语法负对照 missing_end 单列在原始数据中，不进入语义错误接纳率分母。每个候选字节及源码绑定在各条件中完全相同；弱条件只是少执行一层检查，绝不修改需求以获得通过。')
    p(f"独立源码/实际目标解释器为 {summary['dynamic_witnesses']['observed']}/{summary['dynamic_witnesses']['registered']} 个动态故障找到具体状态或事件分歧；包含伪造签名、重放和错配输入。目标性质弱化与额外限制使用预先声明的干预标签，未冒充官方 Tamarin 反例。")
    if len(summary['guard_arms']) == 3:
        a,b,c=summary['guard_arms']
        p(f"在本面板中，语义检查相对仅语法检查减少错误接纳 {a['false_accepts']-b['false_accepts']} 个；完整内核检查相对语义检查进一步减少 {b['false_accepts']-c['false_accepts']} 个。若后者为零，本实验就没有显示额外的检出率提升；Lean 的证明保证应由形式定理支撑，不能捏造成消融收益。")
    h('同输入配对：诊断修复的增益')
    table(['案例','缺陷/控制','关闭修复后恢复','开启修复后恢复','同一初始输入'],
        [[r['case_id'],r['mutation'],r['off_restored'],r['on_restored'],r['same_input']] for r in summary['repair_pairs']])
    recovered=sum(r['off_restored'] is False and r['on_restored'] is True for r in summary['repair_pairs'])
    damaged=sum(r['off_restored'] is True and r['on_restored'] is False for r in summary['repair_pairs'])
    p(f'配对改善 {recovered} 个，退化 {damaged} 个。恢复要求完整编译与源码约束检查通过，并在独立解释器的登记调度中与冻结原计划一致。该修复模板只针对 transcript 组件；缺少签名验证作为不可修复负对照。')
    h('真实模型生成：表示方式与配对修复')
    table(['表示','修复','登记','返回候选','完成评估','内核通过','具体迹一致'],
        [[r['representation'],r['repair'],r['registered'],r['responses'],r['evaluated'],r['kernel_passed'],r['concrete_match']] for r in summary['model_arms']])
    p('直接代码与动作计划各登记 4 次生成，使用相同模型、任务、推理档位与每次 120 秒上限。结构化输出的修复开/关复用同一次采样，未增加生成调用。顺序由种子 417 打乱；这只是执行顺序种子，不是模型采样种子。请求中没有提供参考完整计划或目标代码。')
    p('直接代码组必须满足本系统有限解析器的命名、事件及公式规范，结构化组由编译器实现这些细节。因此该指标表示接入本系统的规范符合度，不能等同于一般 Tamarin 建模准确率。样本量仅 4 次/表示且来自同一家族，报告描述性差异，不作显著性或泛化断言。')
    model_rows=[r for r in results['rows'] if r['group'] in {'generation','generation-evaluation'}]
    table(['试验','状态','原因'],[[r['trial_id'],r['status'],r.get('error',{}).get('message',str(r.get('diagnostic','')))[:700]] for r in model_rows])
    h('运行、限制与下一步')
    budget=results.get('execution_budget',{})
    p(f"源码快照保持一致：{results.get('source_snapshot_unchanged')}；真实模型主机调用 {budget.get('host_model_calls')}/8；观测 token {budget.get('observed_provider_tokens')}/160000；未报告用量的调用 {budget.get('usage_missing_host_calls')}；实际 Lean 查询 {results.get('lean_process_calls_observed')}。")
    p('此前连通性探针另用 1 次调用，返回合法 JSON，但固定上下文令观测用量达到 8265，超过探针预设 4000 上限，已原样保留记录。正式实验预算在观察实验结果前重新登记；观测 token 上限不是逐次调用前可保证的计费上限。代理仅使用已有系统配置并限于当前进程。')
    p('本次 Tamarin 证明调用为 0。上轮真实预检未能证明 WSL 的硬内存隔离；没有绕过该门槛。独立解释器仍共享有限目标解析器和项规范化器，且只覆盖具体调度。完整编译器正确性、自然语言保真和协议安全标志均保持 false。')
    for name,value in results['groups'].items():
        if value['status']!='finished': p(name+': '+json.dumps(value,ensure_ascii=False))
    p('下一步需要独立多家族盲测、人工审核源合同、支持隔离的官方 Tamarin 运行以及更大规模的配对模型试验。尤其要区分：约束校验有效、某个修复模板有效、生成表示有益、整个代理系统优于基线，这四个结论需要各自的证据。')
    p('清单 SHA-256：'+manifest['manifest_sha256'])
    sections.append('</html>'); (output/'report.html').write_text('\n'.join(sections),encoding='utf-8')
    return summary
