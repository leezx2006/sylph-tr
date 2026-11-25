"""Adversarial source/target examples for exact permissions and initialization.

Assertions check observable rule changes and rejection boundaries, not a copy
of the normalizer. No model calls or security proof success doubles are used.
"""
from copy import deepcopy
from types import SimpleNamespace
import pytest

from current_requirements import current_import_fixture
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_source_instances_secrecy import secrecy_fixture
from unit.test_generated_symbol_hygiene import rename
from unit.test_canonical_kernel_bridge import rebind_source_metadata
from unit.test_semantic_repair_contract import fixture as repair_fixture
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from sylph_tr.generation.repair import semantic_repair_contract as repair
from sylph_tr.verification.canonical_source_obligations import check_source_obligations, BridgeRejected
from sylph_tr.hashing import canonical_sha256
from sylph_tr.benchmark.server import _make_semantic_action_checkpoint, _validated_semantic_action_checkpoint

SOURCE = 'Explicit signed challenge source.'


def fixture():
    return current_import_fixture(base_environment(),SOURCE),base_plan()


def declare(env, group_id, role, operations):
    env['source_semantics']['atomic_groups'].append(dict(group_id=group_id,role=role,
        operations=[dict(kind=kind,ref=ref) for kind,ref in operations]))


@pytest.mark.parametrize('acl',[[],['Alice']])
def test_owner_does_not_gain_access_and_revocation_changes_checkpoint_identity(acl):
    env,actions=fixture(); original=deepcopy(env)
    original['states'].append(dict(id='Additional',owner='Bob',access_roles=['Bob'],persistent=False,initial=False,fields=['bob_id']))
    env=deepcopy(original)
    checkpoint=_make_semantic_action_checkpoint(actions,source_text=SOURCE,requirement_environment=original)
    env['states'][-1]['access_roles']=acl
    normalized=validate_canonical_requirement_environment(env,source_text=SOURCE).normalized
    assert normalized['states'][-1]['access_roles']==acl
    assert canonical_sha256(normalized)!=canonical_sha256(original)
    with pytest.raises(ValueError,match='environment'):
        _validated_semantic_action_checkpoint(checkpoint,source_text=SOURCE,requirement_environment=normalized)
    actions['steps'].append(dict(step_id='UnauthorizedWrite',role='Bob',operations=[dict(kind='create_state',state_id='Additional'),dict(kind='terminate')]))
    with pytest.raises(SemanticActionError,match='capability.state_access'):
        compile_semantic_action_plan(actions,env)


def test_explicit_nonowner_can_create_and_consume_authorized_state():
    env,actions=fixture()
    env['states'].append(dict(id='Delegated',owner='Alice',access_roles=['Bob'],persistent=False,initial=False,fields=['bob_id']))
    actions['steps'].extend([
        dict(step_id='BobStore',role='Bob',operations=[dict(kind='create_state',state_id='Delegated')]),
        dict(step_id='BobRead',role='Bob',operations=[dict(kind='consume_state',state_id='Delegated'),dict(kind='terminate')])])
    declare(env,'StoreAtomic','Bob',[('create_state','Delegated')])
    declare(env,'ReadAtomic','Bob',[('consume_state','Delegated')])
    projection=compile_semantic_action_plan(actions,env)
    store=next(r for r in projection['compiled_protocol']['codegen_units'] if r.get('name')=='Step_BobStore')
    assert any(f['name']=='State_Delegated' and f['arguments']==["'Alice'","'bob_id'"] for f in store['conclusions'])
    check_source_obligations(projection,env,actions)


def test_owner_revocation_cannot_borrow_frozen_automatic_carry_authority():
    parent,env,job,host,parameters=repair_fixture()
    changed=deepcopy(env.normalized); changed['states'][0]['access_roles']=[]
    with pytest.raises(SemanticActionError,match='behavior_conflict'):
        repair.apply_semantic_repair_template(parent,changed,template_id=repair.CARRY,parameters=parameters,job=job,host_contract=host)
    from sylph_tr.generation.repair.semantic_repair_contract import discover_declared_continuation_repair
    # Rejection precedes proposal construction; no changed environment is
    # returned that could restore the revoked owner permission.
    assert changed['states'][0]['access_roles']==[]


def provisioned_fixture(policy='at_most_once',holders=('Alice','Bob')):
    env,actions=fixture()
    env['values'].append(dict(id='seed',type={'kind':'Nonce'},creator='Alice',public=False,source='initial',
        initialization=dict(policy=policy,instance_scope='global' if policy=='at_most_once' else 'transition',holders=list(holders))))
    for role in env['roles']:
        if role['id'] in holders: role['initial_values'].append('seed')
    return env,actions


@pytest.mark.parametrize('policy',['at_most_once','repeatable'])
def test_initial_registration_policy_and_shared_instance_reach_real_rules(policy):
    env,actions=provisioned_fixture(policy)
    for role,mid in [('Alice','AliceSeed'),('Bob','BobSeed')]:
        env['messages'].append(dict(id=mid,sender=role,receiver='Bob' if role=='Alice' else 'Alice',fields=['seed'],receive_fields=[]))
        env['source_semantics']['behavior_constraints'].append(dict(constraint_id=mid+'Send',kind='message_occurrence',role=role,
            message_id=mid,direction='send_message',occurrence='required',guard_id=None,receive_fields=[]))
        actions['steps'].append(dict(step_id=mid,role=role,operations=[dict(kind='send_message',message_id=mid),dict(kind='terminate')]))
        declare(env,mid+'Atomic',role,[('send_message',mid)])
    result=compile_semantic_action_plan(actions,env)
    rules=result['compiled_protocol']['codegen_units']
    setup=next(r for r in rules if r.get('name')=='SetupInitial_seed')
    assert len(setup['premises'])==1 and setup['premises'][0]['name']=='Fr'
    assert len(setup['conclusions'])==2 and {f['arguments'][0] for f in setup['conclusions']}=={"'Alice'","'Bob'"}
    assert len({f['arguments'][1] for f in setup['conclusions']})==1
    assert any(r.get('name')=='UniqueProvisioning_seed' for r in rules)==(policy=='at_most_once')
    assert setup['actions'][0]['name']=='Provisioned_seed'


@pytest.mark.parametrize('mutation',['foreign_fresh','missing_policy','wrong_distribution','session'])
def test_initial_knowledge_conflicts_and_unknown_policy_are_never_filled(mutation):
    env,actions=provisioned_fixture()
    if mutation=='foreign_fresh': env['roles'][0]['initial_values'].append('challenge')
    elif mutation=='missing_policy': env['values'][-1].pop('initialization')
    elif mutation=='wrong_distribution': env['roles'][1]['initial_values'].remove('seed')
    else: env['values'][-1]['initialization']['instance_scope']='session'
    with pytest.raises(SemanticActionError): validate_canonical_requirement_environment(env,source_text=SOURCE)


def initializer_fixture(origin='derived'):
    env,actions=provisioned_fixture(holders=('Alice',))
    env['values'].append(dict(id='seed_pair',type={'kind':'Transcript'},creator=None,public=False,source='derived'))
    env['semantic_relations']['transcripts']['seed_pair']=['alice_id','seed']
    ref='seed_pair'
    if origin in {'received','fresh'}:
        ref='unavailable_input'
        env['values'].append(dict(id=ref,type={'kind':'Nonce'},creator='Alice',public=False,source=origin))
    env['states'].append(dict(id='SeedCache',owner='Alice',access_roles=['Alice'],persistent=False,initial=True,
        fields=[ref],initialization='at_most_once',initialization_scope='global',session_ref=None))
    actions['steps'].append(dict(step_id='ReadCache',role='Alice',operations=[dict(kind='consume_state',state_id='SeedCache'),dict(kind='terminate')]))
    declare(env,'ReadCacheAtomic','Alice',[('consume_state','SeedCache')])
    return env,actions


def test_derived_initializer_uses_declared_recipe_and_same_provisioned_instance():
    env,actions=initializer_fixture()
    result=compile_semantic_action_plan(actions,env)
    setup=next(r for r in result['compiled_protocol']['codegen_units'] if r.get('name')=='SetupState_SeedCache')
    assert setup['premises']==[dict(name='Initial_seed',arguments=["'Alice'",'seed'],persistent=True)]
    assert setup['conclusions'][0]['arguments']==["'Alice'","<'alice_id', seed>"]
    assert 'Fr' not in [f['name'] for f in setup['premises']]
    from sylph_tr.verification.event_compilation import check_event_compilation
    report=check_event_compilation(validate_canonical_requirement_environment(env,source_text=SOURCE),actions,result['compiled_protocol'])
    assert report['passed'],report['violations']


@pytest.mark.parametrize('origin',['received','fresh'])
def test_state_initializer_cannot_invent_network_or_runtime_generated_input(origin):
    env,actions=initializer_fixture(origin)
    before=deepcopy(env)
    with pytest.raises(SemanticActionError,match='initializer_source_unsupported'):
        compile_semantic_action_plan(actions,env)
    assert env==before


def test_separate_source_guard_cannot_be_coalesced_into_unconditional_send_even_after_rehashing():
    env,actions=fixture(); env['source_semantics']['task_mode']='model_existing'
    env['source_semantics']['behavior_constraints'].append(dict(constraint_id='IndependentCheck',kind='compare',role='Alice',
        left_ref='alice_id',right_ref='bob_id',acceptance_id=None,input_message_id=None))
    comparison=dict(kind='compare_bound_field',left_ref='alice_id',right_ref='bob_id')
    actions['steps'].append(dict(step_id='Independent',role='Alice',operations=[comparison,dict(kind='terminate')]))
    declare(env,'IndependentAtomic','Alice',[('compare_bound_field','IndependentCheck')])
    projection=compile_semantic_action_plan(actions,env); check_source_obligations(projection,env,actions)
    changed=deepcopy(actions); changed['steps'].pop(); changed['steps'][1]['operations'].insert(-1,comparison)
    with pytest.raises(SemanticActionError,match='atomic_scope'): compile_semantic_action_plan(changed,env)
    weak=deepcopy(env); weak.pop('source_semantics')
    changed_projection=compile_semantic_action_plan(changed,weak)
    rebind_source_metadata(env,changed,changed_projection)
    # The attacker aligns the new non-rendered mode metadata as well. This
    # preserves the original test's duty: reject the actual merged rule at the
    # independent atomic-boundary check, not an earlier metadata mismatch.
    changed_projection['protocol_dsl']['task_mode']='model_existing'
    with pytest.raises(BridgeRejected,match='merged independent source groups'):
        check_source_obligations(changed_projection,env,changed)


@pytest.mark.parametrize('name',['true','false','sign','verify','let','h'])
def test_internal_reserved_identifier_renaming_preserves_checked_protocol(name):
    env,actions=fixture(); env=rename(env,'challenge',name); actions=rename(actions,'challenge',name)
    projection=compile_semantic_action_plan(actions,env)
    check_source_obligations(projection,env,actions)
    assert next(r for r in projection['compiled_protocol']['codegen_units'] if r.get('name')=='Step_BobChallenge')['premises'][0]['name']=='Fr'


def test_two_observers_of_same_secret_keep_distinct_goal_event_and_trigger():
    source,actions=secrecy_fixture()
    source['security_intents'].append(dict(goal_id='ReceivedSecrecy',kind='secrecy',secret_ref='challenge',observer_role='Alice',
        scope='session',session_ref='challenge',trigger_kind='receive_message',trigger_ref='ChallengeMessage',
        data_refs=['challenge'],compromise_exceptions=[]))
    actions['steps'][1]['operations'].insert(1,dict(kind='emit_secret',event_id='ReceivedSecrecySecret'))
    source['atomic_groups'][1]['operations'].append(dict(kind='emit_secret',ref='ReceivedSecrecySecret'))
    env=elaborate_requirement_semantic_plan(source,source_text=SOURCE)['requirement_environment']
    projection=compile_semantic_action_plan(actions,env)
    goals={g['id']:g for g in env['security_goals'] if g['kind']=='secrecy'}
    assert {g['secret_ref'] for g in goals.values()}=={'challenge'}
    assert len({g['secret_event'] for g in goals.values()})==2
    props={p['id']:p for p in projection['compiled_protocol']['property_ast']['properties']}
    assert props['ChallengeSecrecy']['events'][0]['producer_transition']=='BobChallenge'
    assert props['ReceivedSecrecy']['events'][0]['producer_transition']=='AliceResponse'


def test_fresh_session_id_has_same_rules_and_independent_support_as_challenge():
    env,actions=fixture(); original=compile_semantic_action_plan(actions,env)
    next(v for v in env['values'] if v['id']=='challenge')['type']={'kind':'SessionId'}
    projection=compile_semantic_action_plan(actions,env); check_source_obligations(projection,env,actions)
    assert projection['compiled_protocol']['model_spthy']==original['compiled_protocol']['model_spthy']
