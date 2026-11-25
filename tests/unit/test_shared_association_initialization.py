"""Association-instance boundaries: semantic negatives, not admission tests."""
from copy import deepcopy
import pytest
from sylph_tr.requirements.shared_associations import validate_shared_associations
from sylph_tr.requirements.requirement_semantic_plan import requirement_semantic_plan_contract,elaborate_requirement_semantic_plan
from sylph_tr.compiler.shared_association_initialization import compile_shared_association_initializers
from sylph_tr.compiler.tamarin_ast import render_tamarin_unit
from sylph_tr.domain.json_schema import validate_json_schema
from sylph_tr.domain.semantic_types import SemanticActionError

def association_plan(disclosure='per_identity_any_time'):
    fields=['IdA','IdB','kAB']
    return dict(schema_version='sylph-tr.requirement-semantic-plan/3.0',protocol_id='AssociationContractControl',
        roles=[{'role_id':'Alice'},{'role_id':'Bob'}],base_values=[],transcripts=[],authentications=[],dh_exchanges=[],hash_bindings=[],
        messages=[dict(message_id='IdentityObservation',sender='Alice',receiver='Bob',fields=['IdA'])],states=[dict(state_id=s,owner=r,access_roles=[r],lifecycle='linear',initial=True,fields=list(fields),
            initialization='repeatable',initialization_scope='association',session_ref=None) for s,r in [('StartA','Alice'),('StartB','Bob')]],
        security_intents=[dict(goal_id='Executable',kind='exists_trace')],threat_assumptions=[],modeling_abstractions=[],
        shared_keys=[],behavior_constraints=[],atomic_groups=[],
        threat_model=dict(network='active_dolev_yao',compromises=[] if disclosure=='none' else [dict(key_id='AB',timing='any_time',goal_id=None)]),
        shared_associations=[dict(association_id='ABAssociation',key_id='AB',key_value_ref='kAB',
            identity_bindings=[dict(role='Alice',value_ref='IdA'),dict(role='Bob',value_ref='IdB')],initial_states=['StartA','StartB'],
            identity_source='attacker_selected_public_names',registration='repeatable',session_creation='joint_repeatable',disclosure=disclosure)])

def test_current_schema_is_shared_and_incomplete_component_is_not_admitted():
    plan=association_plan();schema=requirement_semantic_plan_contract(plan['protocol_id'])
    assert validate_json_schema(plan,schema)['passed']
    result=validate_shared_associations(plan)
    assert result['associations'][0]['key_identity']==dict(key_id='AB',value_ref='kAB',association_id='ABAssociation',owners=['Alice','Bob'])
    assert not result['full_action_profile_supported'] and not result['production_admission']
    # The component fixture has no complete message occurrence/action plan.
    # Full instance actions have separate controls; this remains non-admitted.
    with pytest.raises(SemanticActionError,match='message_coverage_unknown'):
        elaborate_requirement_semantic_plan(plan,source_text='Repeatable public identity associations with joint session start.')

def test_exact_joint_initializer_uses_one_fresh_key_and_two_public_identities():
    plan=association_plan();before=deepcopy(plan);result=compile_shared_association_initializers(plan)
    assert plan==before
    identities,registration,start,disclose=result['units'];a,b,k=registration['conclusions'][0]['arguments']
    assert a.startswith('$') and b.startswith('$') and k.startswith('~')
    assert registration['premises']==[dict(name='In',arguments=['<'+a+', '+b+'>'],persistent=False),dict(name='Fr',arguments=[k],persistent=False)]
    assert [f['arguments'] for f in registration['conclusions']]==[[a,b,k],[a,b,k],[a,k],[b,k]]
    assert [f['arguments'] for f in start['premises']]==[[a,b,k],[a,b,k]]
    assert [f['arguments'] for f in start['conclusions']]==[[a,b,k],[a,b,k]]
    assert all(f['persistent'] for f in start['premises']) and not any(f['persistent'] for f in start['conclusions'])
    assert not start['actions'] and not registration['actions']
    assert all(u['kind']=='rule' for u in result['units']) # No uniqueness/inequality restriction.
    assert disclose['premises'][0]['arguments'][1]==disclose['conclusions'][0]['arguments'][0]
    assert disclose['premises'][0]['arguments'][0]==disclose['actions'][0]['arguments'][0]
    assert not result['production_admission'] and not result['integrated_with_action_compiler']
    assert all(render_tamarin_unit(u) for u in result['units'])

def test_no_disclosure_is_an_explicit_source_choice():
    result=compile_shared_association_initializers(association_plan('none'))
    assert len(result['units'])==3 and not any(u['actions'] for u in result['units'])

@pytest.mark.parametrize('mutation',[
    'duplicate_runtime_ref','key_is_identity_ref','reuse_base_value','reuse_derived_value','duplicate_key',
    'undeclared_owner','same_owner','reversed_states','missing_state','shared_initializer',
    'persistent_start','noninitial_start','global_scope','session_scope','single_start','wrong_key_slot',
    'state_extra_field','unrequested_disclosure','missing_disclosure','late_disclosure','duplicate_disclosure',
    'identity_uniqueness_restriction','extra_ast','nonpublic_identity_source','independent_sessions','one_registration',
    'orphan_initializer','legacy_schema','malformed_threat','malformed_roles','malformed_values'])
def test_rejects_semantic_changes_and_unsupported_shortcuts(mutation):
    p=association_plan();a=p['shared_associations'][0];s=p['states'][0]
    if mutation=='duplicate_runtime_ref':a['identity_bindings'][1]['value_ref']='IdA'
    elif mutation=='key_is_identity_ref':a['key_value_ref']='IdA'
    elif mutation=='reuse_base_value':p['base_values']=[dict(value_id='IdA',kind='agent',source='public',source_role=None)]
    elif mutation=='reuse_derived_value':p['pair_projections']=[dict(output_ref='kAB',pair_ref='x',index=0)]
    elif mutation=='duplicate_key':p['shared_keys']=[dict(key_id='AB',owners=['Alice','Bob'],kind='initial',initialization='at_most_once',instance_scope='global')]
    elif mutation=='undeclared_owner':a['identity_bindings'][1]['role']='Mallory'
    elif mutation=='same_owner':a['identity_bindings'][1]['role']='Alice'
    elif mutation=='reversed_states':a['initial_states'].reverse()
    elif mutation=='missing_state':p['states'].pop()
    elif mutation=='shared_initializer':a['initial_states']=['StartA','StartA']
    elif mutation=='persistent_start':s['lifecycle']='persistent'
    elif mutation=='noninitial_start':s['initial']=False
    elif mutation=='global_scope':s['initialization_scope']='global'
    elif mutation=='session_scope':s['initialization_scope']='session'
    elif mutation=='single_start':a['initial_states'].pop()
    elif mutation=='wrong_key_slot':s['fields']=['IdA','kAB','IdB']
    elif mutation=='state_extra_field':s['fields'].append('nonce')
    elif mutation=='unrequested_disclosure':a['disclosure']='none'
    elif mutation=='missing_disclosure':p['threat_model']['compromises']=[]
    elif mutation=='late_disclosure':p['threat_model']['compromises'][0]['timing']='after_commit'
    elif mutation=='duplicate_disclosure':p['threat_model']['compromises']*=2
    elif mutation=='identity_uniqueness_restriction':a['distinct_identities']=True
    elif mutation=='extra_ast':a['tamarin']='rule Fake: ...'
    elif mutation=='nonpublic_identity_source':a['identity_source']='any_message'
    elif mutation=='independent_sessions':a['session_creation']='independent'
    elif mutation=='one_registration':a['registration']='at_most_once'
    elif mutation=='orphan_initializer':p['shared_associations']=[]
    elif mutation=='legacy_schema':p['schema_version']='sylph-tr.requirement-semantic-plan/2.0'
    elif mutation=='malformed_threat':p['threat_model']=None
    elif mutation=='malformed_roles':p['roles']=[{'role_id':123}]
    elif mutation=='malformed_values':p['base_values']=None
    with pytest.raises(SemanticActionError):compile_shared_association_initializers(p)

def test_symbol_namespace_cannot_alias_underscore_partitioning():
    from sylph_tr.compiler.shared_association_initialization import _name
    assert _name('AssocRole','A_B','C')!=_name('AssocRole','A','B_C')
    assert _name('assoc','A_B','C')!=_name('assoc','A','B_C')
