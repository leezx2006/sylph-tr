"""Bounded step-label equivalence; not structural or protocol equivalence."""
from copy import deepcopy

import pytest

from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256
from unit.test_semantic_action_plan import base_environment, base_plan


def renamed_plan():
    renamed = base_plan()
    for index, step in enumerate(renamed['steps']):
        step['step_id'] = f'CandidatePhase{index}'
    return renamed


def documents(environment=None):
    plan, renamed = base_plan(), renamed_plan()
    environment = base_environment() if environment is None else environment
    left, right = [compile_semantic_action_plan(p, environment) for p in (plan, renamed)]
    return left['compiled_protocol']['property_ast'], right['compiled_protocol']['property_ast'], right


def test_strict_gate_checks_candidate_proofs_after_step_renaming(tmp_path, monkeypatch):
    # Unit-only queue trust; actual compiler, model bytes and strict acceptance.
    # Removing the binding fix must reject here before reaching the review gate.
    import unit.test_canonical_strict_authority as fixtures
    from sylph_tr.benchmark.strict_verdict import evaluate_strict_verdict
    task, _ = fixtures.complete_host_task()
    _, candidate, projection = documents(task['requirement_environment'])
    monkeypatch.setattr(fixtures, 'complete_host_task', lambda: (task, projection))
    _, result, context = fixtures.strict_unit_fixture(tmp_path, semantic_action_plan=renamed_plan())
    result['proof_queue']['properties'] = deepcopy(candidate['properties'])
    result.pop('strict_fidelity_evidence')  # no old review may authorize this candidate
    result['result_sha256'] = canonical_sha256({k: v for k, v in result.items() if k != 'result_sha256'})
    current = evaluate_strict_verdict(result, **context)
    assert current['status'] == 'awaiting_fidelity', current
    assert current['executability_proved'] and current['security_goal_proved']
    assert not current['accepted']


def test_binding_is_deterministic_and_preserves_inputs():
    from sylph_tr.benchmark.candidate_property_binding import bind_property_documents
    left, right, _ = documents()
    before = deepcopy((left, right))
    report = bind_property_documents(left, right)
    assert report == bind_property_documents(left, right)
    assert report['mode'] == 'step_label_bijection'
    assert report['frozen_properties_sha256'] == canonical_sha256(left['properties'])
    assert report['candidate_properties_sha256'] == canonical_sha256(right['properties'])
    assert len(report['step_mapping']) == len(base_plan()['steps'])
    assert (left, right) == before


@pytest.mark.parametrize('change', ['drop_target', 'empty', 'strength', 'quantifier',
    'formula', 'argument', 'producer', 'merge', 'reorder', 'marker', 'map',
    'signature', 'schema', 'hash', 'unknown_field'])
def test_renaming_does_not_admit_changed_semantics(change):
    from sylph_tr.benchmark.candidate_property_binding import bind_property_documents
    left, right, _ = documents()
    props = right['properties']
    if change == 'drop_target': props.pop()
    if change == 'empty': props.clear()
    if change == 'strength': props[-1]['kind'] = 'noninjective_agreement'
    if change == 'quantifier': props[-1]['trace_quantifier'] = 'exists-trace'
    if change == 'formula': props[-1]['formula_ast'] = {'kind': 'boolean', 'value': True}
    if change == 'argument': props[-1]['events'][0]['arguments'][0]['name'] = 'unbound'
    if change == 'producer': props[-1]['events'][0]['producer_transition'] = 'unknown'
    if change == 'merge': props[0]['events'][1]['producer_transition'] = props[0]['events'][0]['producer_transition']
    if change == 'reorder': props[0]['events'].reverse()
    if change == 'marker': props[0]['events'][0]['action'] = 'OtherMarker'
    if change == 'map': right['tamarin_action_fact_map'][props[-1]['events'][0]['action']] = 'DifferentFact'
    if change == 'signature': right['action_signatures'][props[-1]['events'][0]['action']][0] = 'private_key'
    if change == 'schema': right['schema_version'] = 'unknown'
    if change == 'unknown_field': right['provenance_override'] = True
    right['property_ast_sha256'] = canonical_sha256({k: v for k, v in right.items() if k != 'property_ast_sha256'})
    if change == 'hash': right['property_ast_sha256'] = '0' * 64
    with pytest.raises(ValueError):
        bind_property_documents(left, right)


def test_exact_legacy_document_remains_exact_not_upgrade():
    from sylph_tr.benchmark.candidate_property_binding import bind_property_documents
    left, _, _ = documents()
    assert bind_property_documents(left, deepcopy(left))['mode'] == 'exact'


def test_security_fact_names_are_not_alpha_renamed():
    from sylph_tr.benchmark.candidate_property_binding import bind_property_documents
    left, right, _ = documents()
    # Even a fully recompiled public event rename is a task semantic change.
    env = base_environment()
    plan = base_plan()
    old = env['events'][0]['id']
    env['events'][0]['id'] = 'DifferentBusinessEvent'
    for goal in env['security_goals']:
        for key in ('running_event', 'commit_event'):
            if goal.get(key) == old:
                goal[key] = 'DifferentBusinessEvent'
    for step in plan['steps']:
        for op in step['operations']:
            if op.get('event_id') == old:
                op['event_id'] = 'DifferentBusinessEvent'
    changed = compile_semantic_action_plan(plan, env)['compiled_protocol']['property_ast']
    with pytest.raises(ValueError):
        bind_property_documents(left, changed)


def test_step_names_can_be_swapped_without_sequential_text_replacement():
    from sylph_tr.benchmark.candidate_property_binding import bind_property_documents
    plan = base_plan()
    renamed = deepcopy(plan)
    names = [s['step_id'] for s in plan['steps']]
    for step, name in zip(renamed['steps'], reversed(names)):
        step['step_id'] = name
    docs = [compile_semantic_action_plan(p, base_environment())['compiled_protocol']['property_ast']
            for p in (plan, renamed)]
    assert bind_property_documents(*docs)['mode'] == 'step_label_bijection'


@pytest.mark.parametrize('change', ['binding_report', 'old_queue', 'old_model', 'self_reported_success'])
def test_binding_never_authorizes_stale_or_missing_evidence(tmp_path, monkeypatch, change):
    import unit.test_canonical_strict_authority as fixtures
    from sylph_tr.benchmark.strict_verdict import evaluate_strict_verdict
    from sylph_tr.benchmark.candidate_property_binding import bind_property_documents
    task, old_projection = fixtures.complete_host_task()
    _, candidate, projection = documents(task['requirement_environment'])
    monkeypatch.setattr(fixtures, 'complete_host_task', lambda: (task, projection))
    _, result, context = fixtures.strict_unit_fixture(tmp_path, semantic_action_plan=renamed_plan())
    result['proof_queue']['properties'] = deepcopy(candidate['properties'])
    result['candidate_property_binding'] = bind_property_documents(task['property_ast'], candidate)
    if change == 'binding_report':
        result['candidate_property_binding']['step_mapping'] = {}
    if change == 'old_queue':
        result['proof_queue']['properties'] = deepcopy(task['property_ast']['properties'])
    if change == 'old_model':
        from pathlib import Path
        import hashlib
        model = Path(result['model_path'])
        model.write_bytes(old_projection['compiled_protocol']['model_spthy'].encode('utf-8'))
        result['model_sha256'] = hashlib.sha256(model.read_bytes()).hexdigest()
        result['proof_queue']['model_sha256'] = result['model_sha256']
    if change == 'self_reported_success':
        result['proof_queue']['lemmas'] = []
        result.update(accepted=True, semantic_fidelity_passed=True,
                      executability_proved=True, security_goal_proved=True)
    result['result_sha256'] = canonical_sha256({k: v for k, v in result.items() if k != 'result_sha256'})
    current = evaluate_strict_verdict(result, **context)
    assert current['status'] == 'needs_revalidation', current
    assert not current['accepted']
    assert not current['executability_proved'] and not current['security_goal_proved']
