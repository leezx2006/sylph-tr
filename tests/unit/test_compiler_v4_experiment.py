"""Protect experimental oracle independence and honest evidence denominators."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import random

import pytest

from sylph_tr.evaluation.compiler_v4_cases import coverage_cases, target_variant, CONTROLS, FAULTS
from sylph_tr.evaluation.compiler_v4_semantics import (
    ActionExecutor, SurfaceExecutor, ExecutionRejected, derivable, normal,
    build_schedule, compare_schedule, minimize_counterexample, TRACE_SCENARIOS)
from sylph_tr.evaluation.compiler_v4_experiment import Experiment, freeze
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate


ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope='module')
def cases():
    return coverage_cases(ROOT)


@pytest.mark.parametrize('index', range(11))
def test_declared_coverage_includes_source_language_limits(cases, index):
    case = cases[index]
    if case['expected_profile_supported']:
        projection = compile_semantic_action_plan(case['plan'], case['environment'])
        lower_candidate(case['environment'], case['plan'], projection=projection)
    else:
        if case['case_id'] == 'signed-receipt':
            with pytest.raises(ValueError) as caught:
                compile_semantic_action_plan(case['plan'], case['environment'])
            assert caught.value.code == 'requirement_plan.source_semantics_unknown'
            assert case['expectation']['witness'] == 'unimplemented_profile_obligation'
        else:
            projection = compile_semantic_action_plan(case['plan'], case['environment'])
            with pytest.raises(ValueError) as caught:
                lower_candidate(case['environment'], case['plan'], projection=projection)
            assert case['expectation']['stage'] == 'lowering'
            assert caught.value.code == case['expectation']['diagnostic_code'] == 'profile.initialization'


@pytest.mark.parametrize('variant', (*CONTROLS, *FAULTS))
def test_actual_target_matrix_rebinds_metadata_and_keeps_source_fixed(cases, variant):
    case = next(c for c in cases if c['case_id'] == 'two-registered-keys')
    projection = compile_semantic_action_plan(case['plan'], case['environment'])
    candidate, metadata = target_variant(projection, case['environment'], variant)
    assert candidate['typed_action_ir'] == projection['typed_action_ir']
    assert candidate['protocol_dsl'] == projection['protocol_dsl']
    assert metadata['metadata_rebound'] is (variant != 'missing_end')
    if variant in CONTROLS:
        lower_candidate(case['environment'], case['plan'], projection=candidate)
    else:
        assert candidate['compiled_protocol']['model_spthy'] != projection['compiled_protocol']['model_spthy']
        with pytest.raises(ValueError):
            lower_candidate(case['environment'], case['plan'], projection=candidate)


@pytest.mark.parametrize('driver', ('source', 'target'))
@pytest.mark.parametrize('scenario', TRACE_SCENARIOS)
def test_concrete_prefixes_include_rejections_at_the_intended_step(cases, driver, scenario):
    case = cases[0]
    model = compile_semantic_action_plan(case['plan'], case['environment'])['compiled_protocol']['model_spthy']
    schedule = build_schedule(case['environment'], case['plan'], model, driver=driver, scenario=scenario)
    result = compare_schedule(case['environment'], case['plan'], model, schedule)
    assert result['matched']
    assert result['completed'] is (scenario in TRACE_SCENARIOS[:4])
    if not result['completed']:
        assert result['failed_step'] == len(schedule) - 1
        assert set(result['errors']) == {'source', 'target'}
    else:
        assert result['source']['linear'] == []
        assert result['source']['observations'] == result['target']['observations']


def test_replay_detects_a_real_target_persistence_fault(cases):
    case = cases[0]
    projection = compile_semantic_action_plan(case['plan'], case['environment'])
    model = projection['compiled_protocol']['model_spthy']
    schedule = build_schedule(case['environment'], case['plan'], model, driver='source', scenario='replay')
    mutated, _ = target_variant(projection, case['environment'], 'state_persistent')
    result = compare_schedule(case['environment'], case['plan'], mutated['compiled_protocol']['model_spthy'], schedule)
    # The full world snapshots diverge at state creation, before an attack trace.
    assert not result['matched'] and result['failed_step'] < len(schedule) - 1


def test_interpreters_do_not_call_compiler_or_read_witnesses(cases, monkeypatch):
    import sylph_tr.generation.semantic_action_plan as compiler
    import sylph_tr.verification.canonical_kernel_bridge as bridge
    case = cases[0]
    model = compiler.compile_semantic_action_plan(case['plan'], case['environment'])['compiled_protocol']['model_spthy']
    def forbidden(*a, **kw):
        raise AssertionError('oracle must not call compiler/witness lowering')
    monkeypatch.setattr(compiler, 'compile_semantic_action_plan', forbidden)
    monkeypatch.setattr(bridge, 'lower_candidate', forbidden)
    schedule = build_schedule(case['environment'], case['plan'], model, driver='target', scenario='concurrent-three')
    assert compare_schedule(case['environment'], case['plan'], model, schedule)['completed']


def test_attacker_cannot_extract_signing_key_and_can_use_public_stuck_terms():
    key, message = ('fresh', 7), ('fresh', 8)
    known = [('pk', key), ('sign', message, key)]
    assert not derivable(key, known)
    assert not derivable(message, known)
    assert derivable(('fst', ('pk', ('pub', 'outside_catalog'))), [])
    assert derivable(message, [('pair', message, ('pub', 'public'))])
    assert normal(('verify', ('sign', message, key), message, ('pk', key))) == ('true',)
    assert normal(('verify', ('sign', message, key), message, ('pk', ('fresh', 9))))[0] == 'verify'


def test_failed_step_is_atomic_in_both_interpreters(cases):
    case = cases[0]
    model = compile_semantic_action_plan(case['plan'], case['environment'])['compiled_protocol']['model_spthy']
    schedule = build_schedule(case['environment'], case['plan'], model, driver='source', scenario='wrong-key-instance')
    for executor in (ActionExecutor(case['environment'], case['plan']), SurfaceExecutor(model)):
        for choice in schedule[:-1]: executor.execute(choice)
        before = executor.world.snapshot()
        with pytest.raises(ExecutionRejected): executor.execute(schedule[-1])
        assert executor.world.snapshot() == before


def test_repair_preserves_source_and_changes_only_diagnosed_plan(cases):
    case = cases[0]
    before = deepcopy(case['environment'])
    faulty = deepcopy(case['plan'])
    op = next(o for s in faulty['steps'] for o in s['operations'] if o['kind'] == 'build_transcript')
    op['components'].remove('challenge')
    with pytest.raises(ValueError): Experiment.compile_with_correction(deepcopy(faulty), before, False)
    corrected, projection, fixes = Experiment.compile_with_correction(deepcopy(faulty), before, True)
    assert fixes and before == case['environment'] and faulty != corrected
    lower_candidate(before, corrected, projection=projection)


def test_summary_does_not_drop_unexecuted_or_missing_rows():
    spec = importlib.util.spec_from_file_location('report_renderer', ROOT / 'tools/evaluation/render_compiler_v4_report.py')
    report = importlib.util.module_from_spec(spec); spec.loader.exec_module(report)
    manifest = {'inputs': [{'expected_profile_supported': True}], 'fault_matrix': {'controls': [1], 'faults': [2]},
        'trace_scenarios': [1], 'trace_drivers': [1, 2], 'model_trials': [{'arm': 'direct_spthy'}],
        'performance': {'configurations': [[1, 1]], 'repeats': 3}}
    result = {'rows': [{'group': 'E4', 'status': 'not_executed'},
                       {'group': 'E1', 'status': 'dependency_unavailable', 'matches_expectation': False}]}
    summary = {r['group']: r for r in report.aggregate(manifest, result)['groups']}
    assert summary['E4']['registered'] == 4 and summary['E4']['not_executed_or_missing'] == 4
    assert summary['E1']['expectation_failed'] == 1 and summary['E1']['expectation_matched'] == 0
    assert summary['E5-model']['registered'] == 1 and summary['E5-model']['not_executed_or_missing'] == 1


def test_malformed_target_records_syntax_rejection_without_kernel_or_report_binding(cases, tmp_path):
    case = next(c for c in cases if c['case_id'] == 'two-registered-keys')
    experiment = object.__new__(Experiment)
    experiment.cases, experiment.output = [case], tmp_path
    experiment.projections = {case['case_id']: compile_semantic_action_plan(case['plan'], case['environment'])}
    observed = []
    experiment.record = lambda group, row: observed.append((group, row))
    def forbidden(*a, **kw):
        raise AssertionError('a malformed surface cannot have a canonical binding')
    experiment.gate = forbidden
    experiment.faults(['missing_end'])
    assert len(observed) == 1
    row = observed[0][1]
    assert row['status'] == 'syntax_rejected' and row['matches_expectation']
    assert not row['metadata_rebound'] and not row['kernel_checked']


def test_frozen_run_refuses_overwrite_before_model_or_proof_calls(tmp_path):
    with pytest.raises(FileExistsError): freeze(ROOT, tmp_path)


def test_freeze_does_not_invent_external_call_authorization(tmp_path):
    manifest, _ = freeze(ROOT, tmp_path / 'prepared', model_calls=False)
    assert manifest['authorization'] is None
    assert manifest['execution_permissions']['tamarin'] == 'not_authorized_by_freeze'
    assert manifest['model_execution_requested'] is False
    assert manifest['budgets']['max_model_calls'] == 0


def test_coverage_does_not_count_receipt_schema_failure_as_profile_rejection(cases, tmp_path):
    experiment = object.__new__(Experiment)
    experiment.cases = [next(c for c in cases if c['case_id'] == 'signed-receipt')]
    experiment.output = tmp_path
    experiment.projections, experiment.materials = {}, {}
    rows = []
    experiment.record = lambda group, row: rows.append(row)
    experiment.coverage()
    assert rows[0]['matches_expectation'] is False
    assert rows[0]['target_assertion_reached'] is False
    assert rows[0]['status'] == 'inconclusive_precondition_failure'


def test_replay_invalid_reference_is_not_semantic_agreement(cases):
    case = cases[0]
    model = compile_semantic_action_plan(case['plan'], case['environment'])['compiled_protocol']['model_spthy']
    result = compare_schedule(case['environment'], case['plan'], model,
                              [{'kind': 'action', 'step_id': 'DoesNotExist'}])
    assert result['matched'] is False
    assert result['status'] == 'invalid_schedule'


def test_replay_internal_key_errors_never_match(cases, monkeypatch):
    case = cases[0]
    model = compile_semantic_action_plan(case['plan'], case['environment'])['compiled_protocol']['model_spthy']
    schedule = build_schedule(case['environment'], case['plan'], model, driver='source', scenario='sequential-one')
    def broken(self, choice):
        raise KeyError('broken internal index')
    monkeypatch.setattr(ActionExecutor, 'execute', broken)
    monkeypatch.setattr(SurfaceExecutor, 'execute', broken)
    result = compare_schedule(case['environment'], case['plan'], model, schedule)
    assert result['matched'] is False
    assert result['status'] == 'harness_error'


def test_replay_rejection_cannot_hide_partial_state_commit(cases, monkeypatch):
    case = cases[0]
    model = compile_semantic_action_plan(case['plan'], case['environment'])['compiled_protocol']['model_spthy']
    schedule = build_schedule(case['environment'], case['plan'], model, driver='source', scenario='sequential-one')
    def broken(self, choice):
        self.world.knowledge.append(('pub', 'partial-write'))
        raise ExecutionRejected('injected failure')
    monkeypatch.setattr(ActionExecutor, 'execute', broken)
    monkeypatch.setattr(SurfaceExecutor, 'execute', broken)
    result = compare_schedule(case['environment'], case['plan'], model, schedule)
    assert result['matched'] is False
    assert result['status'] == 'harness_error'


def test_coverage_target_triplet_and_registration(cases, tmp_path):
    """Valid, target-only, and early structural failures retain their stages."""
    target = deepcopy(next(c for c in cases if c['case_id'] == 'out-at-most-once'))
    early = deepcopy(target)
    early['case_id'] += '-broken-input'
    early['environment']['source_semantics']['behavior_constraints'][0]['state_id'] = None
    experiment = object.__new__(Experiment)
    experiment.cases, experiment.output = [target, early], tmp_path
    experiment.projections, experiment.materials = {}, {}
    rows = []
    experiment.record = lambda group, row: rows.append(row)
    experiment.coverage()
    assert rows[0]['completed_stages'] == ['compile']
    assert rows[0]['failed_stage'] == 'lowering' and rows[0]['target_assertion_reached']
    assert rows[0]['witness_satisfied'] and rows[0]['matches_expectation']
    assert rows[0]['status'] == 'target_constraint_rejected'
    assert rows[1]['completed_stages'] == [] and rows[1]['failed_stage'] == 'compile'
    assert not rows[1]['target_assertion_reached'] and not rows[1]['matches_expectation']
    control = cases[0]
    projection = compile_semantic_action_plan(control['plan'], control['environment'])
    assert lower_candidate(control['environment'], control['plan'], projection=projection)
    for case in cases:
        assert set(case['expectation']) == {'stage', 'diagnostic_code', 'obligation', 'preconditions', 'witness'}


@pytest.mark.parametrize('kind', ['code', 'witness', 'obligation'])
def test_expected_code_and_witness_are_both_required(cases, tmp_path, kind):
    case = deepcopy(next(c for c in cases if c['case_id'] == 'out-at-most-once'))
    case['expectation']['diagnostic_code' if kind == 'code' else kind] = 'not-the-registered-assertion'
    experiment = object.__new__(Experiment)
    experiment.cases, experiment.output = [case], tmp_path
    experiment.projections, experiment.materials = {}, {}
    rows = []
    experiment.record = lambda group, row: rows.append(row)
    experiment.coverage()
    assert not rows[0]['matches_expectation']
    assert not rows[0]['witness_satisfied']


@pytest.mark.parametrize('schedule', [[], [None], [{'kind': 'registration', 'key_id': [], 'fresh': [1]}],
    [{'kind': 'action', 'step_id': 'BobChallenge', 'inputs': [], 'fresh': [True]}]])
def test_malformed_schedule_is_typed_and_never_dispatched(cases, monkeypatch, schedule):
    case = cases[0]
    model = compile_semantic_action_plan(case['plan'], case['environment'])['compiled_protocol']['model_spthy']
    def forbidden(*args, **kwargs): raise AssertionError('invalid request dispatched')
    monkeypatch.setattr(ActionExecutor, 'execute', forbidden)
    monkeypatch.setattr(SurfaceExecutor, 'execute', forbidden)
    result = compare_schedule(case['environment'], case['plan'], model, schedule)
    assert result['status'] == 'invalid_schedule' and not result['matched']


def test_two_rejections_need_the_same_reason_and_operation(cases, monkeypatch):
    case = cases[0]
    model = compile_semantic_action_plan(case['plan'], case['environment'])['compiled_protocol']['model_spthy']
    schedule = build_schedule(case['environment'], case['plan'], model, driver='source', scenario='sequential-one')
    def source(self, choice):
        raise ExecutionRejected('source prose', code='state_unavailable', operation='state_access')
    def target(self, choice):
        raise ExecutionRejected('different prose', code='signature_guard', operation='verify_registered_signature')
    monkeypatch.setattr(ActionExecutor, 'execute', source)
    monkeypatch.setattr(SurfaceExecutor, 'execute', target)
    observed = compare_schedule(case['environment'], case['plan'], model, schedule)
    assert not observed['matched'] and observed['status'] == 'divergence'


def test_missing_actual_rule_is_unsupported_not_semantic_rejection(cases):
    case = cases[0]
    projection = compile_semantic_action_plan(case['plan'], case['environment'])
    model = projection['compiled_protocol']['model_spthy']
    schedule = build_schedule(case['environment'], case['plan'], model, driver='source', scenario='sequential-one')
    missing, _ = target_variant(projection, case['environment'], 'setup_removed')
    result = compare_schedule(case['environment'], case['plan'], missing['compiled_protocol']['model_spthy'], schedule)
    assert result['status'] == 'unsupported' and not result['matched']
    assert result['outcomes']['target']['status'] == 'unsupported'


@pytest.mark.parametrize('status', ['cancelled', 'dependency_unavailable', 'unsupported'])
def test_kernel_not_executed_never_reaches_registered_assertion(cases, tmp_path, status):
    experiment = object.__new__(Experiment)
    experiment.cases, experiment.output = [cases[0]], tmp_path
    experiment.projections, experiment.materials = {}, {}
    experiment.gate = lambda *a: {'status': status, 'passed': False}
    rows = []
    experiment.record = lambda group, row: rows.append(row)
    experiment.coverage()
    assert rows[0]['status'] == status
    assert not rows[0]['target_assertion_reached'] and not rows[0]['matches_expectation']


@pytest.mark.parametrize('seed', [417, 20261026, 9173])
def test_seeded_fresh_renaming_relation_and_counterexample_minimization(cases, tmp_path, seed):
    rng = random.Random(seed)
    case = cases[0]
    projection = compile_semantic_action_plan(case['plan'], case['environment'])
    model = projection['compiled_protocol']['model_spthy']
    scenario = rng.choice(TRACE_SCENARIOS[:4])
    original = build_schedule(case['environment'], case['plan'], model, driver='source', scenario=scenario)
    names = {n for c in original for n in c.get('fresh', [])}
    mapping = dict(zip(sorted(names), rng.sample(range(10000, 1000000), len(names))))
    def rename(value):
        if isinstance(value, dict):
            return {k: ([mapping[n] for n in v] if k == 'fresh' else
                        {key: mapping[n] for key, n in v.items()} if k == 'key_material' else rename(v))
                    for k, v in value.items()}
        if isinstance(value, (tuple, list)):
            if len(value) == 2 and value[0] == 'fresh': return ('fresh', mapping[value[1]])
            return [rename(v) for v in value]
        return value
    schedule = rename(original)
    equivalent, _ = target_variant(projection, case['environment'], rng.choice(CONTROLS))
    good = compare_schedule(case['environment'], case['plan'], equivalent['compiled_protocol']['model_spthy'], schedule)
    assert good['status'] == 'enabled' and good['completed'] and good['nonempty_execution']
    faulty, _ = target_variant(projection, case['environment'], 'state_persistent')
    bad_model = faulty['compiled_protocol']['model_spthy']
    bad = compare_schedule(case['environment'], case['plan'], bad_model, schedule)
    assert bad['status'] == 'divergence'
    reduced = minimize_counterexample(case['environment'], case['plan'], bad_model, schedule, max_checks=64)
    (tmp_path / f'relation-seed-{seed}.json').write_text(json.dumps({'seed': seed, 'scenario': scenario,
        'fresh_mapping': mapping, 'original_schedule': original, 'actual_schedule': schedule,
        'good': good, 'bad': bad, 'minimized': reduced}, indent=2), encoding='utf-8')
    assert reduced['checks'] <= 64 and reduced['minimality'] == 'deletion_1_minimal'
    assert 0 < len(reduced['schedule']) < len(schedule)
    assert reduced['replay']['status'] == 'divergence'
    limited = minimize_counterexample(case['environment'], case['plan'], bad_model, schedule, max_checks=1)
    assert limited['minimality'] == 'budget_limited' and limited['checks'] == 1
