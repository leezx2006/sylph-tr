from copy import deepcopy
from pathlib import Path
import json,re,sys
import pytest
HERE=Path(__file__).resolve().parents[1]/'fixtures/derived_aead'
from tests.fixtures.derived_aead_source_check import check,ControlRejected
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.compiler.protocol_dsl import compile_protocol_dsl
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
def read(p):return json.loads(p.read_text(encoding='utf8'))
R=read(HERE/'association.json')
MODEL=(HERE/'association.spthy').read_text(encoding='utf8')


def test_actual_local_hash_is_used_without_a_preshared_registration_fallback():
    from sylph_tr.domain.json_schema import validate_json_schema
    from sylph_tr.requirements.requirement_semantic_plan import requirement_semantic_plan_contract
    assert validate_json_schema(R['requirement_semantic_plan'],requirement_semantic_plan_contract(R['requirement_semantic_plan']['protocol_id']))['passed']
    env=elaborate_requirement_semantic_plan(R['requirement_semantic_plan'],source_text=R['source_text'])['requirement_environment']
    result=compile_semantic_action_plan(R['semantic_action_plan'],env)
    assert result['compiled_protocol']['model_spthy']==MODEL
    assert 'SetupShared_SessionCipherKey' not in MODEL and 'key_SessionCipherKey' not in MODEL
    assert MODEL.count('localCipherKey = h(CipherKeyInput)')==3
    blockers=result['compiled_protocol']['compiler_report']['certification_blockers']
    assert 'derived_aead_keys.concrete_refinement_unproved' in blockers
    assert 'derived_mac_keys.concrete_refinement_unproved' in blockers
    with pytest.raises(Exception) as stopped:lower_candidate(env,R['semantic_action_plan'],projection=result)
    assert getattr(stopped.value,'unsupported',False)


def test_direct_dsl_needs_its_own_derived_aead_opt_in():
    env=elaborate_requirement_semantic_plan(R['requirement_semantic_plan'],source_text=R['source_text'])['requirement_environment']
    projection=compile_semantic_action_plan(R['semantic_action_plan'],env)
    kwargs=dict(allow_experimental_pair_fields=True,allow_experimental_key_initialization=True,
        allow_experimental_shared_associations=True,allow_experimental_derived_mac_keys=True)
    with pytest.raises(ValueError,match='experimental_derived_aead_keys'):
        compile_protocol_dsl(projection['protocol_dsl'],**kwargs)
    result=compile_protocol_dsl(projection['protocol_dsl'],allow_experimental_derived_aead_keys=True,**kwargs)
    assert 'derived_aead_keys.concrete_refinement_unproved' in result['compiler_report']['certification_blockers']


@pytest.mark.parametrize('change,expected',[
    ('missing_hash','scope.unbound_value'),('missing_input','scope.unbound_value'),
    ('wrong_key','requirement.aead_key_identity'),('derived_reveal','requirement_plan.threat_unsupported'),
    ('dropped_seed_state','lifecycle.missing_continuation_state')])
def test_missing_actual_key_derivation_and_bad_origin_still_fail(change,expected):
    r=deepcopy(R);req=r['requirement_semantic_plan'];plan=r['semantic_action_plan'];s=next(s for s in plan['steps'] if s['step_id']=='AliceRespond')
    if change=='missing_hash':s['operations']=[o for o in s['operations'] if not(o['kind']=='hash_value' and o['output_ref']=='localCipherKey')]
    if change=='missing_input':s['operations']=[o for o in s['operations'] if not(o['kind']=='build_transcript' and o['output_ref']=='CipherKeyInput')]
    if change=='wrong_key':next(o for o in s['operations'] if o['kind']=='encrypt_shared')['key_ref']='SharedAB'
    if change=='derived_reveal':req['threat_model']['compromises']=[dict(key_id='SessionCipherKey',timing='any_time',goal_id=None)]
    if change=='dropped_seed_state':next(st for st in req['states'] if st['state_id']=='AwaitBob')['fields'].remove('association_key')
    with pytest.raises(SemanticActionError) as rejected:
        env=elaborate_requirement_semantic_plan(req,source_text=r['source_text'])['requirement_environment']
        compile_semantic_action_plan(plan,env)
    assert rejected.value.code==expected


def test_independent_checker_does_not_call_any_generator(monkeypatch):
    def forbidden(*args,**kwargs):raise AssertionError('generator used by independent checker')
    for path in ['sylph_tr.compiler.semantic_action_compilation.compile_semantic_action_plan',
        'sylph_tr.compiler.semantic_action_compilation.project_semantic_action_plan_to_protocol_dsl',
        'sylph_tr.compiler.semantic_action_elaboration.elaborate_semantic_action_plan',
        'sylph_tr.compiler.protocol_dsl.compile_protocol_dsl']:
        monkeypatch.setattr(path,forbidden)
    result=check(R,MODEL)
    assert result['status']=='passed' and result['rules']==7 and result['goals']==5
    assert not result['trace_refinement_proved'] and not result['protocol_security_proved']


def mutation(name):
    code=MODEL
    if name=='wrong_hash_input':return code.replace('localCipherKey = h(CipherKeyInput)','localCipherKey = h(nonce_a)',1)
    if name=='wrong_key_term':return code.replace('evidenceAB = senc(ABSent, localCipherKey)','evidenceAB = senc(ABSent, nonce_a)',1)
    if name=='wrong_ciphertext':return code.replace('ABRecovered = sdec(evidenceAB, localCipherKey)','ABRecovered = sdec(evidenceBA, localCipherKey)',1)
    if name=='drop_plaintext_comparison':return code.replace('Eq(ABRecovered, ABExpected), ','',1)
    if name=='drop_ciphertext_check':return code.replace('Eq(evidenceAB, senc(ABRecovered, localCipherKey)), ','',1)
    if name=='wrong_state':return code.replace('AssocState_9_RuntimeAB_8_AwaitBob','AssocState_9_RuntimeAB_8_FakeWait',1)
    if name=='extra_rule':return code.replace('restriction Equality:','rule FabricateDerivedKey:\n  [ Fr(~hidden) ]\n  --[ ]->\n  [ Out(~hidden) ]\n\nrestriction Equality:',1)
    if name=='weaken_authentication':return re.sub(r'(lemma ABInjective:\s*)"[^"\n]*"',r'\1"All x #i. (Eq(x, x) @ #i) ==> (x = x)"',code,count=1)
    if name=='unsupported_formula':return re.sub(r'(lemma ABInjective:\s*)"[^"\n]*"',r'\1"true"',code,count=1)
    if name=='extra_restriction':return code.replace('restriction Equality:','restriction AddedLimit:\n  "All x #i. (Eq(x,x) @ #i) ==> (x = x)"\n\nrestriction Equality:',1)
    if name=='drop_seed_freshness':return code.replace(', Fr(~assoc_9_RuntimeAB_15_association_key)','',1)
    if name=='weaken_executability_order':return code.replace(' & #k < #l','',1)
    if name=='extra_equation':return code.replace('builtins: hashing, symmetric-encryption','builtins: hashing, symmetric-encryption\nequations: h(x) = x',1)
    raise AssertionError(name)


@pytest.mark.parametrize('name',['wrong_hash_input','wrong_key_term','wrong_ciphertext','drop_plaintext_comparison',
    'drop_ciphertext_check','wrong_state','extra_rule','weaken_authentication','extra_restriction',
    'drop_seed_freshness','weaken_executability_order','extra_equation','unsupported_formula'])
def test_actual_target_mutations_are_independently_rejected(name):
    code=mutation(name);assert code!=MODEL
    with pytest.raises(ControlRejected):check(R,code)


@pytest.mark.parametrize('name',['goal_participants','atomic_hash','kdf_input_order','source_threat'])
def test_independent_checker_rejects_source_mismatches(name):
    r=deepcopy(R);req=r['requirement_semantic_plan']
    if name=='goal_participants':req['security_intents'][0]['claimant_role']='Bob'
    if name=='atomic_hash':req['atomic_groups'][1]['operations']=[o for o in req['atomic_groups'][1]['operations'] if o['kind']!='hash_value']
    if name=='kdf_input_order':next(t for t in req['transcripts'] if t['transcript_id']=='CipherKeyInput')['components'].reverse()
    if name=='source_threat':req['threat_model']['network']='passive_only'
    with pytest.raises(ControlRejected):check(r,MODEL)


def test_authenticated_dh_uses_the_actual_local_session_value_for_its_envelope():
    request=read(HERE/'dh-envelope.json')
    env=elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],source_text=request['source_text'])['requirement_environment']
    result=compile_semantic_action_plan(request['semantic_action_plan'],env)
    code=result['compiled_protocol']['model_spthy']
    assert code==(HERE/'dh-envelope.spthy').read_text(encoding='utf8')
    assert code.count('localCipherKey = h(session_key)')==2
    assert 'session_key = (bob_share) ^ alice_exponent' in code
    assert 'session_key = (alice_share) ^ bob_exponent' in code
    assert 'senc(ABSent, localCipherKey)' in code and 'sdec(encryptedAB, localCipherKey)' in code
    assert 'SetupShared_SessionCipherKey' not in code and 'key_SessionCipherKey' not in code
    goals={u['name'] for u in result['compiled_protocol']['codegen_units'] if u['kind']=='lemma'}
    assert goals=={'HostDerivedExecutability','ABInjective','ABAgreement','BAInjective','BAAgreement',
        'AliceSessionSecrecy','BobSessionSecrecy','EnvelopeAgreement'}
    assert 'derived_aead_keys.concrete_refinement_unproved' in result['compiled_protocol']['compiler_report']['certification_blockers']
    with pytest.raises(Exception) as stopped:lower_candidate(env,request['semantic_action_plan'],projection=result)
    assert getattr(stopped.value,'unsupported',False)
