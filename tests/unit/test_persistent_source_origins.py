"""Adversarial origin/guard transport checks, with two independent algorithms.

These finite source fixtures isolate origin analysis; actual schema, surface,
Lean and Tamarin checks are additionally required for training admission.
"""
from copy import deepcopy
from types import SimpleNamespace
import pytest

from sylph_tr.requirements.source_behavior import check_occurrences_and_guards
from sylph_tr.verification.canonical_source_obligations import _source_condition_paths,BridgeRejected
from sylph_tr.generation.planning.semantic_action_plan import SemanticActionError

def op(kind,**kwargs):return dict(kind=kind,**kwargs)
def step(*operations):return dict(role='Receiver',operations=list(operations))
def fixture(*,persistent=True):
    access='read_persistent_state' if persistent else 'consume_state'
    source=dict(task_mode='design_new',secrecy_contexts=[],behavior_constraints=[
        dict(constraint_id='Receive',kind='message_occurrence',message_id='Signed',direction='receive_message',
            role='Receiver',occurrence='required',guard_id=None),
        dict(constraint_id='EqualPayload',kind='compare',role='Receiver',left_ref='expected',right_ref='wire',
            input_message_id='Signed',acceptance_id='Accept'),
        dict(constraint_id='Accept',kind='accept',role='Receiver',goal_id='Agreement')])
    state=dict(id='Queue',fields=['wire'],persistent=persistent,initial=False)
    env=SimpleNamespace(normalized=dict(source_semantics=source),public_values=set(),initial_values={'Receiver':[]},
        states={'Queue':state},messages={'Signed':dict(fields=['wire'],receive_fields=['wire'])},
        security_goals=[dict(id='Agreement',commit_event='Accepted')])
    steps=[step(op('receive_message',message_id='Signed'),op('create_state',state_id='Queue')),
        step(op(access,state_id='Queue'),op('build_transcript',output_ref='expected'),
            op('compare_bound_field',left_ref='expected',right_ref='wire'),op('emit_commit',event_id='Accepted'))]
    return env,steps

def run(which,env,steps):
    if which=='forward':check_occurrences_and_guards(steps,env)
    else:_source_condition_paths(env.normalized['source_semantics'],env,steps)

@pytest.mark.parametrize('which',['forward','backward'])
@pytest.mark.parametrize('persistent',[False,True])
def test_receive_origin_survives_a_value_carrying_fact(which,persistent):
    run(which,*fixture(persistent=persistent))

@pytest.mark.parametrize('which',['forward','backward'])
@pytest.mark.parametrize('bad_position',[0,1,2])
def test_an_unrelated_producer_cannot_be_hidden_by_the_last_scheduled_good_one(which,bad_position):
    env,steps=fixture()
    steps.insert(bad_position,step(op('fresh_value',value_ref='wire'),op('create_state',state_id='Queue')))
    with pytest.raises((SemanticActionError,BridgeRejected)):
        run(which,env,steps)

@pytest.mark.parametrize('which',['forward','backward'])
def test_all_producers_with_a_common_received_origin_are_supported_even_after_the_consumer(which):
    env,steps=fixture()
    env.states['Received']=dict(id='Received',fields=['wire'],persistent=True,initial=False)
    steps[0]['operations'][-1]['state_id']='Received'
    producer=step(op('read_persistent_state',state_id='Received'),op('create_state',state_id='Queue'))
    steps.insert(1,deepcopy(producer));steps.append(deepcopy(producer))
    run(which,env,steps)

@pytest.mark.parametrize('which',['forward','backward'])
def test_a_second_read_does_not_inherit_a_guard_for_a_different_fact_instance(which):
    env,steps=fixture()
    steps[1]['operations'].insert(-1,op('read_persistent_state',state_id='Queue'))
    with pytest.raises((SemanticActionError,BridgeRejected)):
        run(which,env,steps)

@pytest.mark.parametrize('which',['forward','backward'])
@pytest.mark.parametrize('drop_operand',[False,True])
def test_a_guard_is_carried_only_by_the_complete_checked_tuple(which,drop_operand):
    env,steps=fixture()
    env.states['Checked']=dict(id='Checked',fields=['wire'] if drop_operand else ['wire','expected'],persistent=True,initial=False)
    steps[1]['operations'][-1]=op('create_state',state_id='Checked')
    steps.append(step(op('read_persistent_state',state_id='Checked'),op('emit_commit',event_id='Accepted')))
    if drop_operand:
        with pytest.raises((SemanticActionError,BridgeRejected)):run(which,env,steps)
    else:run(which,env,steps)

@pytest.mark.parametrize('which',['forward','backward'])
def test_guard_inheritance_also_requires_every_producer(which):
    env,steps=fixture()
    env.states['Checked']=dict(id='Checked',fields=['wire','expected'],persistent=True,initial=False)
    steps[1]['operations'][-1]=op('create_state',state_id='Checked')
    steps.append(step(op('read_persistent_state',state_id='Checked'),op('emit_commit',event_id='Accepted')))
    steps.append(step(op('read_persistent_state',state_id='Queue'),op('build_transcript',output_ref='expected'),op('create_state',state_id='Checked')))
    with pytest.raises((SemanticActionError,BridgeRejected)):run(which,env,steps)

@pytest.mark.parametrize('which',['forward','backward'])
def test_an_initial_fact_does_not_prove_a_received_origin(which):
    env,steps=fixture();env.states['Queue']['initial']=True
    with pytest.raises((SemanticActionError,BridgeRejected)):run(which,env,steps)

@pytest.mark.parametrize('which',['forward','backward'])
def test_fresh_rebinding_breaks_the_received_origin(which):
    env,steps=fixture();steps[1]['operations'].insert(1,op('fresh_value',value_ref='wire'))
    with pytest.raises((SemanticActionError,BridgeRejected)):run(which,env,steps)

@pytest.mark.parametrize('which',['forward','backward'])
def test_a_self_sustaining_state_cycle_cannot_invent_origin_evidence(which):
    env,steps=fixture()
    steps[0]['operations'].pop()
    steps.append(step(op('read_persistent_state',state_id='Queue'),op('create_state',state_id='Queue')))
    with pytest.raises((SemanticActionError,BridgeRejected)):run(which,env,steps)

def test_rule_only_export_does_not_silently_weaken_canonical_registration_requirements():
    from sylph_tr.verification.canonical_bisimulation import lean_bisimulation_declarations
    value={'bidirectional_refinement':dict(source_rules=[],target_rules=[],true_atom=0)}
    with pytest.raises(KeyError,match='registration_policies'):
        lean_bisimulation_declarations(value)
    source=lean_bisimulation_declarations(value,include_registration=False)
    assert 'probeV4Target' in source and 'probeV4RegistrationIds' not in source
