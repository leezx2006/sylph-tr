"""Actual compiler controls and non-authoritative runner lifecycle regressions."""
from copy import deepcopy
from pathlib import Path
import json
import subprocess

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.evaluation import experiment_runner as runner
from sylph_tr.evaluation import experiment_contract as contract
from sylph_tr.evaluation.experiment_contract import build_plan, validate_plan, read_json
from sylph_tr.evaluation.experiment_store import ExperimentStore, exclusive_run

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize('relative', ['pyproject.toml','constraints/core.txt','constraints/test.txt'])
def test_changed_dependency_configuration_invalidates_frozen_plan(monkeypatch, relative):
    plan = contract.build_plan(ROOT)
    original = Path.read_bytes
    target = ROOT/relative
    def changed(path):
        data = original(path)
        return data+b'\n# changed dependency contract\n' if path == target else data
    monkeypatch.setattr(Path, 'read_bytes', changed)
    with pytest.raises(ValueError, match='stale_source_identity'):
        contract.validate_plan(plan, ROOT)


def test_changed_python_runtime_invalidates_frozen_plan(monkeypatch):
    monkeypatch.setattr(contract, 'host_runtime_identity', lambda: {'fixture_runtime':'first'})
    plan = contract.build_plan(ROOT)
    monkeypatch.setattr(contract, 'host_runtime_identity', lambda: {'fixture_runtime':'changed'})
    with pytest.raises(ValueError, match='stale_source_identity'):
        contract.validate_plan(plan, ROOT)


def test_dry_run_is_complete_and_cannot_dispatch(monkeypatch):
    def forbidden(*a, **kw):
        raise AssertionError('dry-run dispatched a tool')
    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    plan = build_plan(ROOT)
    report = runner.dry_run(plan, ROOT, ['offline', 'lean', 'tamarin'])
    assert report['selected_count'] == len(plan['trials']) == 18
    assert report['model_calls'] == report['tamarin_calls'] == report['lean_calls'] == 0
    assert report['authorization_required'] and not report['accepted']
    assert len({r['trial_id'] for r in plan['trials']}) == 18
    assert all(r['mechanism'] != 'transcript-repair' or r['profile'] == 'offline' for r in plan['trials'])


@pytest.mark.parametrize('mutation', ['expectation', 'budget', 'boolean_budget', 'extra', 'source', 'duplicate'])
def test_rehashed_plan_cannot_change_registered_conditions_or_limits(mutation):
    plan = build_plan(ROOT)
    if mutation == 'expectation': plan['trials'][0]['expected']['status'] = 'rejected'
    if mutation == 'budget': plan['global_limits']['max_tamarin_calls'] = 999
    if mutation == 'boolean_budget': plan['global_limits']['max_tamarin_calls'] = True
    if mutation == 'extra': plan['accepted'] = True
    if mutation == 'source': plan['source_identity']['sha256'] = '0'*64
    if mutation == 'duplicate': plan['trials'].append(deepcopy(plan['trials'][0]))
    plan['plan_sha256'] = canonical_sha256({k:v for k,v in plan.items() if k != 'plan_sha256'})
    with pytest.raises(ValueError, match='experiment'):
        validate_plan(plan, ROOT)


def test_actual_offline_all_cases_pause_resume_and_no_duplicate_execution(tmp_path, monkeypatch):
    def forbidden(*a, **kw): raise AssertionError('offline execution called a process')
    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    plan = build_plan(ROOT); output = tmp_path/'run'
    first = runner.run(plan, ROOT, output, max_trials=2)
    assert first['status'] == 'paused' and first['recorded_trials'] == 2
    second = runner.run(plan, ROOT, output, resume=True)
    assert second['status'] == 'completed'
    assert second['recorded_trials'] == second['expectations_met'] == 10
    assert second['status_counts'] == {'completed':10, 'not_selected':8}
    assert second['usage']['tamarin_calls'] == second['usage']['host_model_calls'] == 0
    same = runner.run(plan, ROOT, output, resume=True)
    assert same['recorded_trials'] == 10
    assert runner.verify_run(ROOT, output)['expectations_met'] == 10
    store = ExperimentStore(ROOT, output)
    valid = store.load('records/repair-valid-on.json')
    broken = store.load('records/repair-transcript-omission-on.json')
    assert valid['observed_calls'].get('apply_registered_semantic_repair', 0) == 0
    assert broken['observed_calls']['apply_registered_semantic_repair'] == 1
    assert broken['observed_calls']['lower_candidate'] >= 1
    assert not valid['accepted'] and not broken['accepted']


def test_forged_rehashed_record_cannot_be_resumed(tmp_path):
    plan = build_plan(ROOT); output = tmp_path/'run'
    runner.run(plan, ROOT, output, max_trials=1)
    path = output/'records/offline-signed-challenge.json'
    data = read_json(path)
    data['body']['accepted'] = True
    data['host_tag'] = canonical_sha256(data['body'])
    path.write_text(json.dumps(data), encoding='utf-8')
    with pytest.raises(ValueError, match='unauthenticated'):
        runner.run(plan, ROOT, output, resume=True)


def test_cross_run_record_and_changed_artifact_rejected(tmp_path):
    plan = build_plan(ROOT)
    one, two = tmp_path/'one', tmp_path/'two'
    runner.run(plan, ROOT, one, max_trials=1)
    runner.run(plan, ROOT, two, max_trials=1)
    relative = 'records/offline-signed-challenge.json'
    (two/relative).write_bytes((one/relative).read_bytes())
    with pytest.raises(ValueError, match='unauthenticated'):
        runner.verify_run(ROOT, two)
    p = one/'trials/offline-signed-challenge/request.json'
    p.write_text('{}', encoding='utf-8')
    with pytest.raises(ValueError, match='binding'):
        runner.verify_run(ROOT, one)


def test_busy_output_and_cancel_before_dispatch(tmp_path, monkeypatch):
    plan = build_plan(ROOT); output = tmp_path/'run'
    result = runner.run(plan, ROOT, output, cancelled=lambda: True)
    assert result['status'] == 'cancelled' and result['recorded_trials'] == 0
    with exclusive_run(output):
        with pytest.raises(ValueError, match='busy'):
            runner.run(plan, ROOT, output, resume=True)


def test_real_proof_requires_resource_and_bound_operator_authorization(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, 'preflight', lambda _: {'ready':False})
    def forbidden(*a, **k): raise AssertionError('unapproved proof executed')
    monkeypatch.setattr(runner, 'execute_proof', forbidden)
    with pytest.raises(ValueError, match='runtime_not_qualified'):
        runner.run(build_plan(ROOT), ROOT, tmp_path/'run', profiles=['tamarin'])


def test_unknown_tool_failure_stays_failure_and_stops_batch(tmp_path, monkeypatch):
    def failed(*a, **kw): return {'outcome':'unknown', 'expectation_met':False}
    monkeypatch.setattr(runner, 'execute_mechanism', failed)
    result = runner.run(build_plan(ROOT), ROOT, tmp_path/'run')
    assert result['status'] == 'failed' and result['recorded_trials'] == 1
    assert result['expectations_met'] == 0 and result['outcome_counts'] == {'unknown':1}


def test_unrecorded_inflight_attempt_requires_cleanup_evidence(tmp_path):
    plan = build_plan(ROOT); output = tmp_path/'run'
    runner.run(plan, ROOT, output, max_trials=1)
    store = ExperimentStore(ROOT, output)
    state = store.load('checkpoint.json')
    state['inflight'] = {'trial_id':'offline-unsigned-challenge', 'budget':{}}
    store.save('checkpoint.json', state)
    with pytest.raises(ValueError, match='reconciliation'):
        runner.run(plan, ROOT, output, resume=True)


def test_valid_old_checkpoint_cannot_reset_budget_and_private_copy_recovers(tmp_path):
    plan = build_plan(ROOT); output = tmp_path/'run'
    runner.run(plan, ROOT, output, max_trials=1)
    old = (output/'checkpoint.json').read_bytes()
    runner.run(plan, ROOT, output, resume=True, max_trials=1)
    (output/'checkpoint.json').write_bytes(old)
    with pytest.raises(ValueError, match='stale_checkpoint'):
        runner.run(plan, ROOT, output, resume=True)
    store = ExperimentStore(ROOT, output)
    store.restore_checkpoint_copy()
    assert runner.verify_run(ROOT, output)['recorded_trials'] == 2


def test_one_authorization_cannot_replenish_calls_in_a_second_output(tmp_path):
    one, two = tmp_path/'one', tmp_path/'two'
    one.mkdir(); two.mkdir()
    a, b = ExperimentStore(tmp_path, one, create=True), ExperimentStore(tmp_path, two, create=True)
    authorization = {'fixture_only':True, 'max_calls':24}
    a.claim_authorization(authorization)
    a.claim_authorization(authorization)  # Same owned run may resume.
    with pytest.raises(ValueError, match='already_consumed'):
        b.claim_authorization(authorization)


def test_cancel_during_trial_does_not_preserve_success(tmp_path, monkeypatch):
    flag = [False]
    def stage(*a, **kw):
        flag[0] = True
        return {'expectation_met':True, 'outcome':'passed'}
    monkeypatch.setattr(runner, 'execute_mechanism', stage)
    result = runner.run(build_plan(ROOT), ROOT, tmp_path/'run', cancelled=lambda: flag[0])
    assert result['status'] == 'cancelled' and result['expectations_met'] == 0
    assert result['recorded_trials'] == 1


def test_expired_global_budget_retains_attempt_and_stops(tmp_path, monkeypatch):
    from sylph_tr.execution.budget import ExecutionBudget
    clock = [0.0]
    monkeypatch.setattr(runner, 'ExecutionBudget', lambda *a, **kw: ExecutionBudget(*a, clock=lambda:clock[0], **kw))
    def stage(*a, **kw):
        clock[0] = 4000.0
        return {'expectation_met':True, 'outcome':'passed'}
    monkeypatch.setattr(runner, 'execute_mechanism', stage)
    result = runner.run(build_plan(ROOT), ROOT, tmp_path/'run')
    assert result['status'] == 'budget_exhausted'
    assert result['recorded_trials'] == 1 and result['expectations_met'] == 0
    assert result['usage']['elapsed_seconds'] == 4000.0


def test_exception_is_tool_error_never_an_expected_negative(tmp_path, monkeypatch):
    def failed(*a, **kw): raise OSError('synthetic unavailable tool')
    monkeypatch.setattr(runner, 'execute_mechanism', failed)
    result = runner.run(build_plan(ROOT), ROOT, tmp_path/'run')
    assert result['status'] == 'tool_error' and result['expectations_met'] == 0
    assert result['recorded_trials'] == 1


@pytest.mark.parametrize('error,status', [
    (subprocess.TimeoutExpired('fixture', 1), 'timeout'),
    (ValueError('experiment.stale_source_identity'), 'identity_mismatch'),
    (OSError('missing tool'), 'tool_error'),
])
def test_execution_failures_keep_distinct_states(tmp_path, monkeypatch, error, status):
    def fail(*a, **kw): raise error
    monkeypatch.setattr(runner, 'execute_mechanism', fail)
    result = runner.run(build_plan(ROOT), ROOT, tmp_path/'run')
    assert result['status'] == status and result['expectations_met'] == 0


def test_interrupted_offline_attempt_reconciles_as_failure_without_refund(tmp_path):
    plan = build_plan(ROOT); output = tmp_path/'run'
    runner.run(plan, ROOT, output, max_trials=1)
    store = ExperimentStore(ROOT, output); state = store.load('checkpoint.json')
    before = state['budget']['elapsed_seconds']
    state['inflight'] = {'trial_id':'offline-unsigned-challenge',
                         'budget':runner.ExecutionBudget('interrupted', **plan['trials'][1]['limits']).report()}
    store.save('checkpoint.json', state)
    reconciled = runner.reconcile(ROOT, output)
    assert reconciled['recorded_trials'] == 2 and reconciled['expectations_met'] == 1
    assert reconciled['usage']['elapsed_seconds'] == before+180
    resumed = runner.run(plan, ROOT, output, resume=True)
    assert resumed['status'] == 'completed_with_failures' and resumed['recorded_trials'] == 10
    assert resumed['status_counts']['interrupted'] == 1


def test_external_interruption_without_terminal_evidence_stays_blocked(tmp_path):
    plan = build_plan(ROOT); output = tmp_path/'run'
    runner.run(plan, ROOT, output, max_trials=1)
    store = ExperimentStore(ROOT, output); state = store.load('checkpoint.json')
    state['inflight'] = {'trial_id':'proof-signed-challenge', 'budget':state['budget']}
    store.save('checkpoint.json', state)
    with pytest.raises(ValueError, match='actual_terminal_evidence'):
        runner.reconcile(ROOT, output)


@pytest.mark.real_lean
def test_real_phase_matched_certificates_keep_legal_and_open_branches(tmp_path):
    plan = build_plan(ROOT)
    result = runner.run(plan, ROOT, tmp_path/'real-lean', profiles=['lean'])
    assert result['status'] == 'completed', result
    assert result['recorded_trials'] == result['expectations_met'] == 6
    store = ExperimentStore(ROOT, tmp_path/'real-lean')
    for kind in ('valid', 'sealed-unbound', 'draft-unbound'):
        for arm in ('off', 'on'):
            observed = read_json(tmp_path/'real-lean'/'trials'/('certificate-'+kind+'-'+arm)/'observation.json')
            assert observed['search']['branch_prunable'] == (kind == 'sealed-unbound' and arm == 'on')
            assert observed['independent_final_static']['status'] == 'checked'
            if observed['search']['branch_prunable']:
                assert observed['search']['proof_authority'] == 'lean_static_stable_error_only'
    assert not result['accepted'] and result['usage']['tamarin_calls'] == 0


def _typed_authorization_fixture():
    plan=build_plan(ROOT)
    evidence={'ready':True,'identity_sha256':'a'*64} # Pure fixture, no preflight or tool dispatch.
    authorization={'schema_version':'sylph-tr.experiment-authorization/1',
        'plan_sha256':plan['plan_sha256'],'tool_identity_sha256':evidence['identity_sha256'],
        'trial_ids':[r['trial_id']for r in plan['trials']if r['profile']=='tamarin'],
        'global_limits':deepcopy(plan['global_limits']),'tool_policy':deepcopy(plan['tool_policy']),
        'scope':'public_declared_model_analysis_only','approved':True}
    return plan,evidence,authorization

@pytest.mark.parametrize('field',['approval','budget','timeout','concurrency'])
def test_numeric_reencoding_cannot_authorize_a_second_run(tmp_path,field):
    plan,evidence,approved=_typed_authorization_fixture()
    one=tmp_path/'one';two=tmp_path/'two';one.mkdir();two.mkdir()
    a=ExperimentStore(tmp_path,one,create=True);b=ExperimentStore(tmp_path,two,create=True)
    runner.authorize(plan,['tamarin'],evidence,approved);a.claim_authorization(approved)
    changed=deepcopy(approved)
    if field=='approval':changed['approved']=1
    elif field=='budget':changed['global_limits']['max_tamarin_calls']=24.0
    elif field=='timeout':changed['tool_policy']['timeout_seconds']=120.0
    else:changed['tool_policy']['concurrency']=True
    # Value-equality in Python hides the type change; canonical identity differs.
    assert changed==approved
    with pytest.raises(ValueError,match='explicit_bound_authorization_required'):
        runner.authorize(plan,['tamarin'],evidence,changed)
        b.claim_authorization(changed)

def test_exact_typed_authorization_key_order_does_not_refill_budget(tmp_path):
    plan,evidence,approved=_typed_authorization_fixture()
    one=tmp_path/'one';two=tmp_path/'two';one.mkdir();two.mkdir()
    a=ExperimentStore(tmp_path,one,create=True);b=ExperimentStore(tmp_path,two,create=True)
    runner.authorize(plan,['tamarin'],evidence,approved);a.claim_authorization(approved)
    reordered=dict(reversed(list(approved.items())))
    runner.authorize(plan,['tamarin'],evidence,reordered)
    with pytest.raises(ValueError,match='already_consumed'):
        b.claim_authorization(reordered)
