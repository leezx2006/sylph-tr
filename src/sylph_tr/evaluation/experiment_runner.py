"""Durable current-case scheduling around the existing production pipeline.

The ledger authenticates local execution records. It never issues confirmation,
fidelity credentials or strict acceptance; those remain production gate duties.
"""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import sys
import subprocess
import time

from sylph_tr.execution.budget import ExecutionBudget, ExecutionBudgetExceeded, execution_budget_scope
from sylph_tr.execution.control import TaskCancelledError
from sylph_tr.hashing import canonical_sha256
from .experiment_contract import build_plan, validate_plan, read_json, current_source_identity
from .experiment_store import ExperimentStore, exclusive_run, write_json
from .experiment_mechanisms import execute_mechanism, environment_for
from .experiment_metrics import sample_host_memory


def failure_status(error):
    if isinstance(error, (TaskCancelledError, KeyboardInterrupt)):
        return 'cancelled'
    if isinstance(error, ExecutionBudgetExceeded):
        return 'budget_exhausted'
    if isinstance(error, subprocess.TimeoutExpired) or getattr(error, 'status', None) == 'timeout':
        return 'timeout'
    if any(str(error).startswith('experiment.'+code) for code in
           ('stale_source_identity', 'tool_identity_changed', 'lean_identity_changed')):
        return 'identity_mismatch'
    return 'tool_error'


def preflight(tamarin):
    """Version/capability probes only; no model or Tamarin protocol invocation."""
    from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint
    from sylph_tr.verification.bounded_process import execution_runtime_identity, _require_memory_capability
    report = {'ready': False, 'protocol_calls': 0, 'model_calls': 0}
    try:
        tools = collect_proof_toolchain_fingerprint(tamarin)
        report['tools'] = tools
        if tools.get('verified_identity') is not True:
            raise ValueError('unrecognized toolchain')
        if (tools['runtime']['tamarin_version'], tools['runtime']['maude_version']) != ('1.12.0', '3.2.1'):
            raise ValueError('tool versions differ from the frozen policy')
        runtime = execution_runtime_identity(tamarin)
        report['runtime'] = runtime
        _require_memory_capability(runtime)
        report.update(ready=True, identity_sha256=canonical_sha256({'tools': tools, 'runtime': runtime}))
    except Exception as error:
        report['diagnostic'] = {'type': type(error).__name__, 'message': str(error)}
    return report


def authorize(plan, profiles, evidence, authorization):
    if 'tamarin' not in profiles:
        return
    if not evidence or evidence.get('ready') is not True:
        raise ValueError('experiment.proof_runtime_not_qualified')
    expected = {'schema_version': 'sylph-tr.experiment-authorization/1',
        'plan_sha256': plan['plan_sha256'], 'tool_identity_sha256': evidence['identity_sha256'],
        'trial_ids': [r['trial_id'] for r in plan['trials'] if r['profile'] == 'tamarin'],
        'global_limits': plan['global_limits'], 'tool_policy': plan['tool_policy'],
        'scope': 'public_declared_model_analysis_only', 'approved': True}
    # Match the exact typed canonical identity used by the replay ledger.
    # Python value equality equates True/1 and 24/24.0; those encode differently
    # and previously created fresh authorization claims for the same approval.
    if (not isinstance(authorization, dict)
            or canonical_sha256(authorization) != canonical_sha256(expected)):
        raise ValueError('experiment.explicit_bound_authorization_required')


def dry_run(plan, root, profiles):
    validate_plan(plan, root)
    profiles = validate_profiles(profiles)
    return {'status': 'dry_run', 'plan_sha256': plan['plan_sha256'],
        'trials': [{**row, 'scheduling_status': 'planned' if row['profile'] in profiles else 'not_selected'}
                   for row in plan['trials']],
        'selected_count': sum(r['profile'] in profiles for r in plan['trials']),
        'model_calls': 0, 'tamarin_calls': 0, 'lean_calls': 0,
        'authorization_required': 'tamarin' in profiles, 'accepted': False,
        'proof_authority': 'none', 'external_probes_performed': False}


def validate_profiles(profiles):
    if (not isinstance(profiles, (list, tuple)) or not profiles
            or any(p not in {'offline', 'lean', 'tamarin'} for p in profiles)
            or len(set(profiles)) != len(profiles)):
        raise ValueError('experiment.invalid_profiles')
    return list(profiles)


def file_inventory(folder):
    result = {}
    for path in sorted(Path(folder).rglob('*')):
        if path.is_symlink():
            raise ValueError('experiment.symlink_artifact')
        if path.is_file():
            result[path.relative_to(folder).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


@contextmanager
def observed_calls():
    names = {'compile_semantic_action_plan', 'elaborate_semantic_action_plan', 'lower_candidate',
             'apply_registered_semantic_repair', 'check_semantic_repair', 'evaluate_bool_checked',
             'check_candidate_states', 'reserve_execution_call'}
    counts = Counter()
    previous = sys.getprofile()
    def trace(frame, event, arg):
        if event == 'call' and frame.f_code.co_name in names and 'sylph_tr' in frame.f_code.co_filename:
            counts[frame.f_code.co_name] += 1
        if previous:
            previous(frame, event, arg)
    sys.setprofile(trace)
    try:
        yield counts
    finally:
        sys.setprofile(previous)


def execute_proof(trial, plan, output, *, root, store, tamarin, cancelled):
    from sylph_tr.runtime.workflow.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
    request = plan['inputs'][trial['case_id']]['request']
    environment = environment_for(request)
    policy = plan['tool_policy']
    write_json(output/'request.json', request)
    # Queue authentication keys remain outside the public evidence directory.
    private = Path(root)/'.local/experiment-state'/store.identity/trial['trial_id']
    result = run_semantic_action_pipeline(run_id=trial['trial_id'],
        requirement_environment=environment.normalized, semantic_action_plan=request['semantic_action_plan'],
        source_text=request['source_text'], cancelled=cancelled,
        config=SemanticActionPipelineConfig(tamarin=tamarin, artifact_dir=output/'canonical',
            proof_store_dir=private, rule_seal_timeout_seconds=policy['timeout_seconds'],
            static_timeout_seconds=policy['timeout_seconds'], proof_timeout_seconds=policy['timeout_seconds'],
            max_attempts_per_lemma=1))
    if result.get('accepted') is not False:
        raise ValueError('experiment.unconfirmed_candidate_granted_acceptance')
    rows = result.get('proofs', [])
    obligations = result.get('proof_obligations', [])
    complete = bool(obligations) and result.get('analysis_complete') is True
    for obligation in obligations:
        matches = [r for r in rows if r.get('lemma') == obligation['lemma']]
        expected = trial['expected']['security'] if obligation['trace_quantifier'] == 'all-traces' else 'verified'
        complete = complete and len(matches) == 1 and matches[0].get('status') == expected
    complete = complete and result.get('executability_proved') is True
    diagnostics = [*rows, result.get('static_check', {}), result.get('canonical_kernel_check', {}),
                   result.get('rule_seal_report', {}).get('first_rejection') or {}]
    bad = next((r['status'] for r in diagnostics if r.get('status') in {'unknown', 'timeout', 'cancelled', 'tool_error'}), None)
    outcome = bad or ('falsified' if result.get('attack_found') else
                      'verified' if result.get('security_goal_proved') and result.get('executability_proved') else result['status'])
    return {'outcome': outcome, 'expectation_met': bool(complete), 'canonical_result': result,
            'candidate_count': 1, 'scope': 'target_model_analysis_only'}


def _restore(budget, report):
    budget.restore(model_calls=report['host_model_calls'], tamarin_calls=report['tamarin_calls'],
        elapsed_seconds=report['elapsed_seconds'], observed_tokens=report['observed_provider_tokens'],
        usage_missing_calls=report['usage_missing_host_calls'])


def run(plan, root, output, *, profiles=('offline',), resume=False,
        tamarin=None, authorization=None, cancelled=None, max_trials=None):
    root, output = Path(root).resolve(), Path(output).absolute()
    validate_plan(plan, root)
    profiles = validate_profiles(profiles)
    if max_trials is not None and (type(max_trials) is not int or max_trials < 1):
        raise ValueError('experiment.invalid_schedule_limit')
    global_budget = ExecutionBudget('current-experiment', **plan['global_limits'])
    proof_runtime = preflight(tamarin) if 'tamarin' in profiles else None
    authorize(plan, profiles, proof_runtime, authorization)
    lean_identity = None
    if set(profiles) & {'lean', 'tamarin'}:
        from sylph_tr.verification.canonical_kernel_bridge import discover_canonical_kernel
        lean_identity = discover_canonical_kernel().checker_identity()
    if output.is_symlink():
        raise ValueError('experiment.symlink_output')
    if not resume:
        output.mkdir(parents=True, exist_ok=False)
    elif not output.is_dir():
        raise ValueError('experiment.resume_missing')
    with exclusive_run(output):
        store = ExperimentStore(root, output, create=not resume)
        if 'tamarin' in profiles:
            store.claim_authorization(authorization)
        if resume:
            state = store.load('checkpoint.json')
            if (state['plan_sha256'] != plan['plan_sha256'] or state['profiles'] != profiles
                    or state['proof_runtime'] != proof_runtime or state['lean_identity'] != lean_identity):
                raise ValueError('experiment.resume_identity_mismatch')
            if state.get('inflight') is not None:
                # A vanished runner is not proof of child cleanup. Preserve the
                # reservation and require actual process/artifact reconciliation.
                raise ValueError('experiment.interrupted_attempt_requires_reconciliation')
            _restore(global_budget, state['budget'])
            verify_records(store, state, plan)
        else:
            write_json(output/'plan.json', plan)
            state = {'plan_sha256': plan['plan_sha256'], 'profiles': profiles, 'proof_runtime': proof_runtime,
                     'lean_identity': lean_identity, 'tamarin_launcher': tamarin,
                     'results': {}, 'inflight': None, 'status': 'queued', 'budget': global_budget.report()}
        # Explicit resume clears only this run's cancellation request.
        if resume and (output/'cancel.json').exists():
            marker = read_json(output/'cancel.json')
            if marker.get('run_id') != store.identity:
                raise ValueError('experiment.cancel_identity_mismatch')
            (output/'cancel.json').rename(output/('cancel-observed-'+str(time.time_ns())+'.json'))
        def is_cancelled():
            return (output/'cancel.json').exists() or (cancelled is not None and cancelled())
        active_budget = None
        def checkpoint():
            state['budget'] = global_budget.report()
            if active_budget is not None and state['inflight'] is not None:
                state['inflight']['budget'] = active_budget.report()
            store.save('checkpoint.json', state)
        global_budget.checkpoint = checkpoint
        checkpoint()
        executed = 0
        try:
            with execution_budget_scope(global_budget):
                for trial in plan['trials']:
                    identity = trial['trial_id']
                    if trial['profile'] not in profiles or identity in state['results']:
                        continue
                    if max_trials is not None and executed >= max_trials:
                        state['status'] = 'paused'; break
                    if is_cancelled():
                        state['status'] = 'cancelled'; break
                    validate_plan(plan, root)
                    active_budget = ExecutionBudget(identity, **trial['limits'])
                    folder = output/'trials'/identity
                    folder.mkdir(parents=True, exist_ok=False)
                    state.update(status='running', inflight={'trial_id': identity, 'budget': active_budget.report()})
                    checkpoint()
                    started = time.perf_counter(); cpu = time.process_time()
                    detail = {}
                    calls = Counter()
                    memory = {}
                    try:
                        with execution_budget_scope(active_budget), observed_calls() as calls, sample_host_memory() as memory:
                            if trial['profile'] == 'tamarin':
                                detail = execute_proof(trial, plan, folder, root=root, store=store,
                                    tamarin=tamarin, cancelled=is_cancelled)
                            else:
                                detail = execute_mechanism(trial, plan, folder, cancelled=is_cancelled,
                                                           remaining_seconds=active_budget.remaining)
                            if is_cancelled():
                                raise TaskCancelledError('experiment cancelled')
                        validate_plan(plan, root)
                        if proof_runtime and preflight(tamarin) != proof_runtime:
                            raise ValueError('experiment.tool_identity_changed')
                        if lean_identity and discover_canonical_kernel().checker_identity() != lean_identity:
                            raise ValueError('experiment.lean_identity_changed')
                        status = 'completed' if detail['expectation_met'] else 'failed'
                    except (Exception, KeyboardInterrupt) as error:
                        status = failure_status(error)
                        detail.update(expectation_met=False, outcome=status,
                            error={'type': type(error).__name__, 'message': str(error)})
                    write_json(folder/'observation.json', detail)
                    record = {'trial_id': identity, 'plan_sha256': plan['plan_sha256'],
                        'request_sha256': plan['inputs'][trial['case_id']]['request_sha256'],
                        'source_sha256': plan['source_identity']['sha256'], 'status': status,
                        'outcome': detail.get('outcome'), 'expectation_met': detail.get('expectation_met') is True,
                        'usage': active_budget.report(), 'elapsed_seconds': time.perf_counter()-started,
                        'host_cpu_seconds': time.process_time()-cpu, 'observed_calls': dict(calls),
                        'memory_observation': memory,
                        'files': file_inventory(folder), 'accepted': False, 'proof_authority': 'none',
                        'user_confirmed': False}
                    store.save('records/'+identity+'.json', record)
                    state['results'][identity] = canonical_sha256(record)
                    state['inflight'] = None; active_budget = None; executed += 1
                    state['status'] = status
                    checkpoint()
                    if status != 'completed':
                        break
                else:
                    state['status'] = ('completed' if all(
                        store.load('records/'+key+'.json')['status'] == 'completed'
                        for key in state['results']) else 'completed_with_failures')
        except ExecutionBudgetExceeded:
            state['status'] = 'budget_exhausted'
        finally:
            checkpoint()
        summary = summarize(store, state, plan)
        write_json(output/'summary.json', summary)
        return summary


def verify_records(store, state, plan):
    ids = {r['trial_id'] for r in plan['trials']}
    if set(state['results'])-ids:
        raise ValueError('experiment.unscheduled_record')
    records = {}
    for identity, digest in state['results'].items():
        row = store.load('records/'+identity+'.json')
        if (canonical_sha256(row) != digest or row['trial_id'] != identity
                or row['plan_sha256'] != plan['plan_sha256']
                or row['source_sha256'] != plan['source_identity']['sha256']
                or row['accepted'] is not False
                or file_inventory(store.output/'trials'/identity) != row['files']):
            raise ValueError('experiment.record_binding_mismatch')
        records[identity] = row
    return records


def summarize(store, state, plan):
    records = verify_records(store, state, plan)
    statuses, outcomes = Counter(), Counter()
    for trial in plan['trials']:
        row = records.get(trial['trial_id'])
        statuses[row['status'] if row else 'not_executed' if trial['profile'] in state['profiles'] else 'not_selected'] += 1
        if row:
            outcomes[row['outcome']] += 1
    return {'status': state['status'], 'run_id': store.identity, 'plan_sha256': plan['plan_sha256'],
        'scheduled_trials': len(plan['trials']), 'recorded_trials': len(records),
        'status_counts': dict(statuses), 'outcome_counts': dict(outcomes),
        'expectations_met': sum(r['expectation_met'] for r in records.values()),
        'protocol_families': len(plan['protocol_families']), 'usage': state['budget'],
        'accepted': False, 'proof_authority': 'none', 'strict_acceptance_evaluated': False,
        'claim': 'local authenticated stage observations, not source safety or model effectiveness'}


def verify_run(root, output):
    store = ExperimentStore(root, output)
    plan = read_json(Path(output)/'plan.json')
    validate_plan(plan, root)
    state = store.load('checkpoint.json')
    if state['plan_sha256'] != plan['plan_sha256']:
        raise ValueError('experiment.checkpoint_binding')
    if state.get('lean_identity'):
        from sylph_tr.verification.canonical_kernel_bridge import discover_canonical_kernel
        if discover_canonical_kernel().checker_identity() != state['lean_identity']:
            raise ValueError('experiment.lean_identity_changed')
    if state.get('proof_runtime') and preflight(state['tamarin_launcher']) != state['proof_runtime']:
        raise ValueError('experiment.tool_identity_changed')
    return summarize(store, state, plan)


def request_cancel(root, output):
    store = ExperimentStore(root, output)
    write_json(Path(output)/'cancel.json', {'run_id': store.identity,
        'requested_utc': datetime.now(timezone.utc).isoformat()})


def reconcile(root, output):
    """Recover an interrupted checkpoint publication without inventing results.

    An unfinished offline trial cannot own tool children under this closed
    manifest. An unfinished external-tool trial requires an authenticated
    terminal record; absence of one remains blocked, never guessed from age.
    """
    output = Path(output).resolve()
    with exclusive_run(output):
        store = ExperimentStore(root, output)
        plan = read_json(output/'plan.json')
        validate_plan(plan, root)
        store.restore_checkpoint_copy()
        state = store.load('checkpoint.json')
        if state['plan_sha256'] != plan['plan_sha256']:
            raise ValueError('experiment.checkpoint_binding')
        active = state.get('inflight')
        if active is None:
            return summarize(store, state, plan)
        trial = next(r for r in plan['trials'] if r['trial_id'] == active['trial_id'])
        identity = trial['trial_id']; record_path = 'records/'+identity+'.json'
        folder = output/'trials'/identity
        if (output/record_path).is_file():
            record = store.load(record_path)
            check_state = {**state, 'results': {**state['results'], identity:canonical_sha256(record)}}
            verify_records(store, check_state, plan)
            if trial['profile'] != 'offline' and record['status'] != 'completed':
                raise ValueError('experiment.external_cleanup_not_confirmed')
            state['results'][identity] = canonical_sha256(record)
        elif trial['profile'] == 'offline':
            # No tool may execute in this profile (also enforced by zero call
            # budgets and forbidden-dispatch regressions). Preserve partial
            # output, record interruption as failure, never rerun automatically.
            folder.mkdir(parents=True, exist_ok=True)
            write_json(folder/'interruption.json', {'status':'interrupted',
                'expectation_met':False, 'cleanup_basis':'closed_offline_profile_has_no_tool_dispatch'})
            report = active['budget']
            record = {'trial_id':identity, 'plan_sha256':plan['plan_sha256'],
                'request_sha256':plan['inputs'][trial['case_id']]['request_sha256'],
                'source_sha256':plan['source_identity']['sha256'], 'status':'interrupted',
                'outcome':'interrupted', 'expectation_met':False, 'usage':report,
                'elapsed_seconds':None, 'host_cpu_seconds':None, 'observed_calls':{},
                'files':file_inventory(folder), 'accepted':False, 'proof_authority':'none', 'user_confirmed':False}
            store.save(record_path, record)
            state['results'][identity] = canonical_sha256(record)
        else:
            raise ValueError('experiment.external_cleanup_requires_actual_terminal_evidence')
        # Charge the interrupted trial's entire time allowance, conservatively,
        # rather than refunding time unobserved between crash and next checkpoint.
        state['budget']['elapsed_seconds'] += trial['limits']['max_wall_seconds']
        # Counts were reserved before transport. Retain the greatest recorded
        # count even if the terminal row was written before the checkpoint.
        records = verify_records(store, state, plan)
        for key in ('host_model_calls', 'tamarin_calls', 'observed_provider_tokens', 'usage_missing_host_calls'):
            state['budget'][key] = max(state['budget'][key], sum(r['usage'].get(key,0) for r in records.values()))
        state.update(inflight=None, status='paused_after_reconciliation')
        store.save('checkpoint.json', state)
        return summarize(store, state, plan)
