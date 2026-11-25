"""Original stateful source blocks, independent actual rules and closed proofs."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from unit.test_canonical_kernel_bridge import fixture
from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.source_stateful_v6 import prepare, verify_binding, render, export


def test_every_original_block_and_setup_have_source_programs():
    env,plan,projection=fixture()
    value=prepare(env,plan,projection)
    assert not value['boundaries'] and not value['uncovered_candidate_rules']
    assert {p['source_id'] for p in value['programs']}=={'BobChallenge','AliceResponse','BobAccept','alice_sk'}
    for program in value['programs']:
        if program['source_kind']!='step': continue
        step=next(row for row in plan['steps'] if row['step_id']==program['source_id'])
        assert len(program['operations'])==len(step['operations'])
        assert program['source_operations_sha256']==canonical_sha256(step['operations'])
    challenge=next(p for p in value['programs'] if p['source_id']=='BobChallenge')
    assert [op['kind'] for op in challenge['operations']]==['fresh','create','core']
    acceptance=next(p for p in value['programs'] if p['source_id']=='BobAccept')
    assert acceptance['operations'][0]['kind']=='read' and acceptance['operations'][0]['consume'] is True
    assert verify_binding(value,env,plan,projection)
    source=render(value)
    assert 'SourceStatefulV6.finite_run_simulates actualTransactionsChecked' in source
    assert 'actualAllRulesCovered' in source and 'RegistryProvenanceV6.checked_target_origin' in source
    assert 'import SylphTRFormal.SourceStatefulV6' not in source
    assert 'theorem checked_execution_in_candidate' in source
    assert value['proof_authority']=='none' and value['discharged_blockers']==[]


@pytest.mark.parametrize('field',['programs','registrations','actual_target','actual_formulas','key_references','boundaries','remaining'])
def test_rehashed_mutation_does_not_rebind_original_inputs(field):
    env,plan,projection=fixture()
    value=prepare(env,plan,projection)
    value[field]={} if isinstance(value[field],dict) else []
    if field=='boundaries': value[field]=[{'invented':'covered'}]
    assert len(canonical_sha256(value))==64
    with pytest.raises(ValueError) as error:
        verify_binding(value,env,plan,projection)
    assert error.value.code=='v6.binding'


@pytest.mark.parametrize('bad',[True,-1,'0)\naxiom injected : False'])
def test_state_reference_numeric_injection_is_rejected(bad):
    env,plan,projection=fixture()
    value=prepare(env,plan,projection)
    value['programs'][0]['operations'][1]['state']=bad
    with pytest.raises(ValueError,match='nonnegative integer'):
        render(value)


def test_actual_formulas_are_parsed_from_model_bytes():
    env,plan,projection=fixture()
    value=prepare(env,plan,projection)
    assert [row['name'] for row in value['actual_formulas']]==['Equality','HostDerivedExecutability','InjectiveAgreement']
    assert value['actual_formulas'][0]['formula']['kind']=='quantifier'
    assert value['actual_formulas'][1]['trace_quantifier']=='exists-trace'
    assert value['actual_formulas'][2]['trace_quantifier']=='all-traces'
    assert all(row['status']=='encoded' for row in value['formula_encodings'])
    assert [row['name'] for row in value['formula_encodings']]==['Equality','HostDerivedExecutability','InjectiveAgreement']


def test_export_is_immutable_and_remains_a_request(tmp_path):
    env,plan,projection=fixture()
    result=export(tmp_path,env,plan,projection)
    assert result['proof_status']=='not_compiled' and result['proof_authority']=='none'
    assert result['discharged_blockers']==[]
    assert (tmp_path/'actual-model.spthy').read_bytes()==projection['compiled_protocol']['model_spthy'].encode()
    assert json.loads(Path(result['request_path']).read_text(encoding='utf-8'))['lean_source_sha256']==result['lean_source_sha256']
    with pytest.raises(ValueError,match='preserve existing'):
        export(tmp_path,env,plan,projection)


def test_current_source_closure_required_for_render():
    env,plan,projection=fixture()
    value=prepare(env,plan,projection)
    value['binding']['checker_files'].pop('formal/SylphTRFormal/SourceStatefulV6.lean')
    with pytest.raises(ValueError) as error: render(value)
    assert error.value.code=='v6.source_changed'


def test_verification_origin_uses_actual_target_guard_and_registered_identity():
    env, plan, projection = fixture()
    value = prepare(env, plan, projection)
    sites = value['verification_origin_sites']
    assert len(sites) == 1 and sites[0]['eligible'] is True
    site = sites[0]
    rule = value['actual_target']['target_rules'][site['rule_index']]
    assert site['actual_rule_sha256'] == canonical_sha256(rule)
    assert site['actual_guard_sha256'] == canonical_sha256(rule['equalities'][site['equality_index']])
    source = render(value)
    assert 'match ((CanonicalTraceV4.mapRule MessageTheoryV4.decode actualVerificationRule0).equalities[' in source
    assert 'theorem actualVerificationSiteCheck0' in source
    assert 'VerificationOriginV6.target_verification_has_prior_signature actualKeySecrecyCheck0' in source
    assert value['protocol_security_proved'] is False and value['discharged_blockers'] == []
    changed = deepcopy(value)
    changed['verification_origin_sites'][0]['registration_index'] = 999
    with pytest.raises(ValueError, match='changed input'):
        verify_binding(changed, env, plan, projection)


def test_current_v3_names_still_export_nonempty_execution_and_comparison_semantics():
    from unit.test_declared_comparison_repair import fixture as current_fixture, apply
    from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
    parent, env, job, host, parameters = current_fixture()
    child = apply(parent, env, job, host, parameters)['plan']
    value = prepare(env.normalized, child, compile_semantic_action_plan(child, env))
    source = render(value)
    assert not value['boundaries'] and not value['uncovered_candidate_rules']
    assert 'theorem actualOperationalExecutability' in source
    assert 'theorem actualComparisonEvaluation' in source and 'theorem actualComparisonGuard' in source
    assert value['discharged_blockers'] == [] and value['proof_authority'] == 'none'


@pytest.mark.real_lean
def test_real_stateful_programs_and_rejection_certificates(tmp_path):
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    env,plan,projection=fixture()
    exported=export(tmp_path/'positive',env,plan,projection)
    tool=LeanDevelopmentTool()

    def run(path,label):
        result=tool.run([str(path)],timeout=60)
        receipt={'argv':result.args,'returncode':result.returncode,'stdout':result.stdout,'stderr':result.stderr,
                 'execution':result.execution,'input_sha256':__import__('hashlib').sha256(Path(path).read_bytes()).hexdigest()}
        (tmp_path/(label+'.receipt.json')).write_text(json.dumps(receipt,indent=2),encoding='utf-8')
        (tmp_path/(label+'.stdout.log')).write_text(result.stdout,encoding='utf-8',newline='\n')
        (tmp_path/(label+'.stderr.log')).write_text(result.stderr,encoding='utf-8',newline='\n')
        return result

    positive=run(exported['lean_path'],'positive')
    assert positive.returncode==0,positive.stdout+positive.stderr
    assert 'sorryAx' not in positive.stdout and 'actualFiniteRun' in positive.stdout and 'actualRegistryOrigin0' in positive.stdout
    assert 'actualPrivateKeySecret0' in positive.stdout and 'actualOperationalExecutability' in positive.stdout
    for mutation in ('fresh_creator','missing_fresh','state_identity','state_owner','state_payload','state_read_mode','registration_identity','termination'):
        value=deepcopy(exported['witness'])
        challenge=next(p for p in value['programs'] if p['source_id']=='BobChallenge')
        accept=next(p for p in value['programs'] if p['source_id']=='BobAccept')
        setup=next(p for p in value['programs'] if p['source_kind']=='key_initialization')
        selected=challenge
        if mutation=='fresh_creator': challenge['operations'][0]['creator']+=19
        elif mutation=='missing_fresh': challenge['operations'].pop(0)
        elif mutation=='state_identity': challenge['operations'][1]['state']+=100
        elif mutation=='state_owner': challenge['states'][0]['owner']+=19
        elif mutation=='state_payload': challenge['states'][0]['fields'] += [value['value_references']['alice_id']]
        elif mutation=='state_read_mode':
            accept['operations'][0]['consume']=False; selected=accept
        elif mutation=='registration_identity':
            setup['operations'][0]['public_ref']=setup['operations'][0]['private_ref']; selected=setup
        else:
            accept['operations'].append({'kind':'core','operation':{'kind':'send','sender':0,'fields':[]}}); selected=accept
        index=value['programs'].index(selected)
        bad=tmp_path/(mutation+'.lean'); bad.write_text(render(value,include_execution=False),encoding='utf-8',newline='\n')
        rejected=run(bad,mutation)
        assert rejected.returncode==1 and 'Tactic `decide` proved that the proposition' in rejected.stdout and 'is false' in rejected.stdout
        certificate=tmp_path/(mutation+'-rejection.lean')
        certificate.write_text(render(value,rejection_index=index),encoding='utf-8',newline='\n')
        accepted=run(certificate,mutation+'-rejection')
        assert accepted.returncode==0 and 'sorryAx' not in accepted.stdout,accepted.stdout+accepted.stderr
    from unit.test_semantic_signature_key_identity import two_signatures_fixture
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
    for shared in (False,True):
        env,plan=two_signatures_fixture(shared=shared)
        candidate=export(tmp_path/('shared-key' if shared else 'two-keys'),env,plan,compile_semantic_action_plan(plan,env))
        compiled=run(candidate['lean_path'],'shared-key' if shared else 'two-keys')
        assert compiled.returncode==0 and 'sorryAx' not in compiled.stdout,compiled.stdout+compiled.stderr
        assert 'actualPrivateKeySecret0' in compiled.stdout
        if not shared:
            assert 'actualPrivateKeySecret1' in compiled.stdout
            changed=deepcopy(candidate['witness'])
            index=next(i for i,p in enumerate(changed['programs']) if p['source_id']=='AliceResponse')
            signing=[op['operation'] for op in changed['programs'][index]['operations'] if op['kind']=='core' and op['operation']['kind']=='sign']
            assert signing[0]['key_ref']!=signing[1]['key_ref']
            signing[0]['key_ref']=signing[1]['key_ref']
            path=tmp_path/'same-owner-wrong-key.lean'; path.write_text(render(changed,include_execution=False),encoding='utf-8',newline='\n')
            rejected=run(path,'same-owner-wrong-key')
            assert rejected.returncode==1 and 'Tactic `decide` proved that the proposition' in rejected.stdout and 'is false' in rejected.stdout
            path=tmp_path/'same-owner-rejection.lean';path.write_text(render(changed,rejection_index=index),encoding='utf-8',newline='\n')
            certified=run(path,'same-owner-rejection')
            assert certified.returncode==0 and 'sorryAx' not in certified.stdout,certified.stdout+certified.stderr
