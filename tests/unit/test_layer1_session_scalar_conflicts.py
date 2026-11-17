"""Unknown session correspondence must not hide a contradictory scalar contract.

The source fixture is a machine-authored development interpretation. These
tests check host consistency only, never source entailment or human review.
"""
from copy import deepcopy
import json
from pathlib import Path
import pytest
from sylph_tr.requirements.layer1_alignment import check_layer1_environment_facts, check_layer2_alignment
from sylph_tr.requirements.layer1_schema import iter_facts
from unit.test_layer1_alignment import field, reseal

ROOT=Path(__file__).resolve().parents[2]

def inputs():
    source=json.loads((ROOT/'tests/fixtures/one-shot-session-source-handoff-development-20261002.json').read_text(encoding='utf-8'))
    probe=json.loads((ROOT/'benchmarks/rag_experiment_drafts/one-shot-session-source-id-probe-v2-20261002.json').read_text(encoding='utf-8'))
    return source['layer1_output'],probe['requirement_environment'],probe['semantic_action_plan']

def report(bundle,env,plan,stage):
    if stage=='environment':return check_layer1_environment_facts(bundle,requirement_environment=env)
    return check_layer2_alignment(bundle,requirement_environment=env,semantic_action_plan=plan)

@pytest.mark.parametrize('stage',['environment','actions'])
@pytest.mark.parametrize('collection,index,key,value,fact,source_field',[
    ('states',0,'persistent',True,'pending_state','lifecycle'),
    ('states',0,'initial',True,'pending_state','initial'),
    ('keys',0,'kind','decryption_private','signing_key','key_kind'),
    ('keys',1,'trust_source','registered','verification_key','acquisition'),
])
def test_explicit_scalar_drift_is_rejected_despite_unresolved_session_scope(stage,collection,index,key,value,fact,source_field):
    bundle,env,plan=inputs();original=deepcopy(bundle)
    env[collection][index][key]=value
    result=report(bundle,env,plan,stage)
    assert result['status']=='conflict'
    assert field(result,fact,source_field)['status']=='mismatch'
    diagnostic=next(d for d in result['diagnostics'] if d.get('fact_ids')==[fact] and d.get('field')==source_field)
    assert diagnostic['output_locations']==[{'artifact':'requirement_environment','pointer':f'/{collection}/{index}/{key}'}]
    assert diagnostic['source']['spans']
    assert not result['semantic_fidelity_passed']
    assert sum(r['status']=='scope_unresolved' for r in result['objects'])==11
    assert bundle==original

@pytest.mark.parametrize('stage',['environment','actions'])
def test_equal_scalars_do_not_certify_scope_identity_or_reference_relationships(stage):
    bundle,env,plan=inputs();result=report(bundle,env,plan,stage)
    assert result['status']=='needs_review' and not result['has_definite_conflicts']
    for fact,name in [('pending_state','lifecycle'),('pending_state','initial'),('signing_key','key_kind'),('verification_key','acquisition')]:
        observation=field(result,fact,name)
        assert observation['status']=='pending'
        assert observation['output_locations']
    for fact,name in [('pending_state','owner'),('pending_state','contents'),('pending_state','scope'),('signing_key','owners'),('signing_key','paired_with')]:
        assert field(result,fact,name)['status']=='pending'
    assert not result['semantic_fidelity_passed']

@pytest.mark.parametrize('damage',['missing','alias_only','duplicate','unknown_scope'])
def test_unresolved_candidate_identity_cannot_become_a_scalar_conflict(damage):
    bundle,env,plan=inputs();env['states'][0]['persistent']=True
    obj=next(o for o in bundle['structure']['objects'] if o['id']=='pending')
    if damage=='missing':env['states']=[]
    elif damage=='alias_only':obj['aliases'].append('other_pending');env['states'][0]['id']='other_pending'
    elif damage=='duplicate':env['states'].append(deepcopy(env['states'][0]))
    else:obj['scope']={'status':'not_stated','value':None,'question':'Which instance contains this state?'}
    reseal(bundle)
    result=report(bundle,env,plan,'environment')
    assert field(result,'pending_state','lifecycle')['status']=='pending'
    assert not any(d.get('fact_ids')==['pending_state'] for d in result['diagnostics'])

@pytest.mark.parametrize('value',[None,'false',0,1])
def test_non_boolean_candidate_state_flags_are_not_normalized_into_source_facts(value):
    bundle,env,plan=inputs();env['states'][0]['persistent']=value
    result=report(bundle,env,plan,'environment')
    assert field(result,'pending_state','lifecycle')['status']=='pending'
    assert not result['has_definite_conflicts']

@pytest.mark.parametrize('status,value',[('not_stated',None),('ambiguous',None),('specified','temporary')])
def test_unknown_or_prose_source_lifecycle_is_not_guessed(status,value):
    bundle,env,plan=inputs();env['states'][0]['persistent']=True
    fact=next(f for _,_,f in iter_facts(bundle['structure']) if f['id']=='pending_state')
    fact['fields']['lifecycle']={'status':status,'value':value,'question':'' if status=='specified' else 'Specify the state lifecycle.'}
    reseal(bundle)
    result=report(bundle,env,plan,'environment')
    assert field(result,'pending_state','lifecycle')['status']=='pending'
    assert not result['has_definite_conflicts']

@pytest.mark.parametrize('operator',['at_least_one','exactly_one'])
def test_unresolved_source_alternative_cannot_be_treated_as_an_unconditional_scalar_requirement(operator):
    bundle,env,plan=inputs();env['states'][0]['persistent']=True
    from sylph_tr.hashing import text_sha256
    from sylph_tr.requirements.layer1_bundle import _statement_coverage, _unclassified_spans
    original=bundle['source_documents'][0]['text']
    clause='\nEither pending records are single-use or pending records are persistent.'
    bundle['source_documents'][0]['text']=original+clause
    bundle['binding']['source_sha256']=text_sha256(original+clause)
    bundle['structure']['source_versions']['original']=text_sha256(original+clause)
    cited={'document_id':'original','kind':'original_explicit','spans':[{'start':len(original)+1,'end':len(original+clause),'quote':clause[1:]}]}
    statement=next(s for s in bundle['structure']['statements'] if s['id']=='state_and_threat_statement')
    statement['source']=deepcopy(cited)
    state=next(f for _,_,f in iter_facts(bundle['structure']) if f['id']=='pending_state')
    state['source']=deepcopy(cited)
    for key in bundle['field_sources']:
        if key.startswith('pending_state/'):bundle['field_sources'][key]=deepcopy(cited)
    bundle['structure']['logic_groups']=[{'id':'unresolved_state_choice','operator':operator,
        'alternatives':[{'id':'choice_linear','text':'pending records are single-use','object_ids':['pending']},
                        {'id':'choice_other','text':'pending records are persistent','object_ids':['pending']}],
        'statement_ids':[statement['id']],'source':deepcopy(statement['source'])}]
    bundle['coverage']['statements']=_statement_coverage(bundle['structure'])
    bundle['coverage']['unclassified_spans']=_unclassified_spans(bundle['structure'],bundle['source_documents'])
    reseal(bundle)
    result=report(bundle,env,plan,'environment')
    assert result['status']=='needs_review'
    assert field(result,'pending_state','lifecycle')['status']=='pending'
    assert not result['has_definite_conflicts']
    env['keys'][1]['trust_source']='registered'
    unrelated=report(bundle,env,plan,'environment')
    assert unrelated['status']=='conflict'
    assert field(unrelated,'pending_state','lifecycle')['status']=='pending'
    assert field(unrelated,'verification_key','acquisition')['status']=='mismatch'
