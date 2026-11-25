"""A concrete replay witness is neither a search completeness nor safety claim."""
from copy import deepcopy
import json

import pytest

from integration.test_existing_review_handoff import model_plan, review_request, semantic_proposal
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.structured_requirement_review import build_review, resolve_review
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
from sylph_tr.verification.canonical_trace_instance import (
    TraceInstanceRejected, construct_execution, execute_schedule,
    export_trace_instance, render_trace_instance,
)


def public_material():
    draft = build_review({**review_request(), 'task_mode': 'model_existing'}, semantic_proposal())
    confirmed = resolve_review(draft, {'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})
    environment = confirmed['generation_input']['requirement_environment']
    plan = model_plan()
    projection = compile_semantic_action_plan(plan, environment)
    witness = lower_candidate(environment, plan, projection=projection)['witness']
    return environment, plan, projection, witness


def _steps(execution):
    return [{key: deepcopy(row[key]) for key in ('rule_id', 'substitution', 'fresh_names')} for row in execution['steps']]


def test_public_actual_source_has_nonempty_ground_register_challenge_response_accept_execution():
    environment, plan, projection, witness = public_material()
    original = deepcopy(witness)
    execution = construct_execution(witness)
    assert witness == original
    assert len(execution['steps']) == 4
    assert execution['initial_state'] == {'linear': [], 'persistent': [], 'knowledge': [], 'used_names': []}
    assert execution['final_state']['linear'] == []
    fresh = [name for row in execution['steps'] for name in row['fresh_names']]
    assert len(fresh) == len(set(fresh)) == 2
    assert not set(fresh) & set(witness['trace_refinement']['public_atoms'])
    event_names = [fact['signature']['name'] for batch in execution['trace'] for fact in batch]
    assert 'Event_InjectiveAgreementRunning' in event_names
    assert 'Event_InjectiveAgreementCommit' in event_names
    assert {guard['kind'] for guard in execution['steps'][-1]['guards']} == {'equal', 'verify'}
    assert execution['steps'][-1]['consumed']
    assert execution['steps'][-1]['input_derivations']
    assert execution['source_binding']['model_sha256'] == projection['compiled_protocol']['model_sha256']
    assert execution['nonempty'] and not execution['lean_checked'] and not execution['protocol_security_proved']
    assert execution['discharged_blockers'] == []
    assert execute_schedule(witness, _steps(execution)) == execution


def test_execution_construction_never_reads_target_as_the_expected_source():
    _environment, _plan, _projection, witness = public_material()
    original = construct_execution(witness)
    changed = deepcopy(witness)
    changed['trace_refinement']['target_rules'] = []
    rebuilt = construct_execution(changed)
    assert rebuilt['steps'] == original['steps']
    assert rebuilt['trace'] == original['trace']
    assert rebuilt['trace_witness_sha256'] != original['trace_witness_sha256']


def test_replay_of_concrete_acceptance_cannot_consume_the_same_linear_state_twice():
    *_source, witness = public_material()
    execution = construct_execution(witness)
    steps = _steps(execution)
    steps.append(deepcopy(steps[-1]))
    with pytest.raises(TraceInstanceRejected, match='instance.linear'):
        execute_schedule(witness, steps)


def test_cross_session_challenge_mismatch_is_rejected_in_concrete_guard_check():
    *_source, witness = public_material()
    execution = construct_execution(witness, [0, 1, 1, 2, 3])
    steps = _steps(execution)
    accept = next(rule for rule in witness['trace_refinement']['source_rules'] if rule['rule_id'] == steps[-1]['rule_id'])
    binder = accept['linear_premises'][0]['arguments'][-1]['binder']
    current = steps[-1]['substitution'][str(binder)]['slot']
    challenges = [row['fresh_names'][0] for row in steps if row['rule_id'] == 1]
    other = next(name for name in challenges if name != current)
    steps[-1]['substitution'][str(binder)] = {'kind': 'atom', 'slot': other}
    with pytest.raises(TraceInstanceRejected, match='instance.guard'):
        execute_schedule(witness, steps)


@pytest.mark.parametrize('mutation', ['fresh_reuse', 'public_fresh', 'wrong_key', 'missing_input',
                                     'nonground', 'invalid_constructor', 'boolean_atom', 'unknown_rule', 'empty'])
def test_concrete_negative_assignments_have_explicit_failure_categories(mutation):
    *_source, witness = public_material()
    execution = construct_execution(witness)
    steps = _steps(execution)
    expected = {
        'fresh_reuse': 'instance.fresh', 'public_fresh': 'instance.fresh',
        'wrong_key': 'instance.guard', 'missing_input': 'instance.network',
        'nonground': 'instance.ground', 'invalid_constructor': 'instance.ground',
        'boolean_atom': 'instance.ground', 'unknown_rule': 'instance.rule', 'empty': 'instance.schedule',
    }[mutation]
    if mutation in {'fresh_reuse', 'public_fresh'}:
        name = steps[0]['fresh_names'][0] if mutation == 'fresh_reuse' else witness['trace_refinement']['public_atoms'][0]
        steps[1]['fresh_names'][0] = name
        binder = next(rule for rule in witness['trace_refinement']['source_rules'] if rule['rule_id'] == 1)['fresh_binders'][0]
        steps[1]['substitution'][str(binder)] = {'kind': 'atom', 'slot': name}
    elif mutation == 'wrong_key':
        rule = next(rule for rule in witness['trace_refinement']['source_rules'] if rule['rule_id'] == 3)
        binder = next(guard for guard in rule['guards'] if guard['kind'] == 'verify')['signature']['binder']
        steps[-1]['substitution'][str(binder)]['arguments'][1] = {'kind': 'atom', 'slot': 9999}
    elif mutation == 'missing_input':
        steps.pop(2)
    elif mutation in {'nonground', 'invalid_constructor', 'boolean_atom'}:
        key = next(iter(steps[0]['substitution']))
        steps[0]['substitution'][key] = {
            'nonground': {'kind': 'var', 'binder': 0, 'sort': 'fresh'},
            'invalid_constructor': {'kind': 'untrusted'},
            'boolean_atom': {'kind': 'atom', 'slot': True},
        }[mutation]
    elif mutation == 'unknown_rule':
        steps[-1]['rule_id'] = 9999
    else:
        steps = []
    with pytest.raises(TraceInstanceRejected, match=expected):
        execute_schedule(witness, steps)


def test_incomplete_scheduler_fails_without_calling_it_a_security_refutation():
    *_source, witness = public_material()
    with pytest.raises(TraceInstanceRejected, match='instance.no_witness.*no completeness claim'):
        construct_execution(witness, [0, 1, 3, 2])


@pytest.mark.parametrize('field', ['trace', 'final_state', 'source_binding', 'execution_sha256'])
def test_rehashed_execution_record_cannot_invent_a_closed_proof(field):
    *_source, witness = public_material()
    execution = construct_execution(witness)
    execution[field] = 'forged'
    if field != 'execution_sha256':
        execution['execution_sha256'] = canonical_sha256({key: value for key, value in execution.items() if key != 'execution_sha256'})
    with pytest.raises(TraceInstanceRejected, match='instance.binding'):
        render_trace_instance(witness, execution)


def test_export_binds_actual_inputs_and_explicitly_requires_independent_compilation(tmp_path):
    *_source, witness = public_material()
    result = export_trace_instance(tmp_path, witness)
    source = (tmp_path / 'ActualTraceRefinement.lean').read_text(encoding='utf-8')
    record = json.loads((tmp_path / 'actual-trace-instance.json').read_text(encoding='utf-8'))
    assert result['lean_source_sha256'] == record['lean_source_sha256'] == text_sha256(source)
    assert record['witness_sha256'] == canonical_sha256(witness)
    assert record['proof_status'] == 'not_compiled'
    assert record['protocol_security_proved'] is False and record['discharged_blockers'] == []
    assert 'theorem actualSourceRun' in source and 'theorem actualTargetRun' in source
    assert 'target_injective_authentication_transfers actualCorrespondence targetSafety' in source
    assert 'sorry' not in source and 'admit' not in source
    with pytest.raises(TraceInstanceRejected, match='instance.output'):
        export_trace_instance(tmp_path, witness)


@pytest.mark.real_lean
def test_actual_public_trace_has_closed_kernel_checked_execution_and_conditional_transfer(tmp_path):
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    environment, plan, projection, witness = public_material()
    result = export_trace_instance(tmp_path / 'closed-proof', witness)
    compiled = LeanDevelopmentTool().run([result['lean_path']])
    evidence = {'environment': environment, 'plan': plan, 'projection': projection, 'witness': witness,
                'instance': result, 'compiler': {'return_code': compiled.returncode, 'stdout': compiled.stdout,
                                               'stderr': compiled.stderr, 'execution': compiled.execution}}
    (tmp_path / 'actual-trace-proof-evidence.json').write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding='utf-8')
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr
    assert 'sorryAx' not in compiled.stdout
    assert "'actualSourceRun' depends on axioms: [propext, Classical.choice, Quot.sound]" in compiled.stdout
    assert "'actualConditionalInjectiveTransfer'" in compiled.stdout
    assert "'actualRegistrationChecks'" in compiled.stdout
    assert "'actualRegisteredPairs'" in compiled.stdout
    assert witness['trace_refinement']['registration_provenance']['registrations']
    assert result['proof_status'] == 'not_compiled', 'stored request is immutable; execution receipt supplies separate proof evidence'
