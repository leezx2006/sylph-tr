"""Actual source/target obligations for the local v2 correspondence."""
from copy import deepcopy
import json

import pytest

from unit.test_canonical_kernel_bridge import fixture, check
from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.canonical_kernel_bridge import (
    check_canonical_kernel, lower_candidate, verify_report_binding, _declarations, _EXPRESSION,
    _lean_surface_term, discover_canonical_kernel)
from sylph_tr.verification.canonical_local_refinement import build_local_refinement
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment


def test_actual_key_and_linear_state_leaves_are_consumed_without_discharge():
    env, plan, projection = fixture()
    report = check(env, plan, projection)
    local = report['local_refinement']
    assert local['passed'] and not local['lean_checked']
    assert local['discharged_blockers'] == []
    assert {'key_registration','signing_identity','verification_identity','linear_create','linear_consume'} <= set(local['source_leaf_counts'])
    assert report['witness']['local_refinement']['term_obligations']
    assert verify_report_binding(report, projection, env, plan)


@pytest.mark.parametrize('field', ['fact_obligations', 'term_obligations', 'schema_version', 'source_leaf_counts',
                                 'preconditions','proof_coverage'])
def test_local_witness_cannot_be_removed_or_rehashed(field):
    env, plan, projection = fixture()
    report = check(env, plan, projection)
    local = report['witness']['local_refinement']
    local[field] = [] if field.endswith('obligations') else 'forged'
    report['binding']['witness_sha256'] = canonical_sha256(report['witness'])
    report['local_refinement']['witness_sha256'] = canonical_sha256(local)
    with pytest.raises(ValueError):
        verify_report_binding(report, projection, env, plan)


@pytest.mark.parametrize('kind', ['linear_create','linear_consume','signing_identity','verification_identity','verification_guard'])
def test_source_projection_independently_rejects_target_payload_or_key_mutation(kind):
    env, plan, projection = fixture()
    witness = lower_candidate(env, plan, projection=projection)['witness']
    obligation = next(row for row in witness['local_refinement']['fact_obligations'] if row['leaf']==kind)
    target = witness['surface']['facts'][obligation['target_index']]
    target['arguments'][-1] = {'kind':'atom','slot':9999}
    with pytest.raises(ValueError, match='source expression differs'):
        build_local_refinement(validate_requirement_environment(env), projection['typed_action_ir']['transitions'], witness)


@pytest.mark.parametrize('field,value', [('lean_checked', True), ('discharged_blockers',['typed_signature_key_identity']),
                                        ('remaining',[]), ('scope','full protocol proof'),
                                        ('proof_coverage',{'MSR_trace_refinement':True})])
def test_summary_cannot_upgrade_local_or_synthetic_authority(field,value):
    env, plan, projection = fixture()
    report=check(env,plan,projection)
    report['local_refinement'][field]=value
    with pytest.raises(ValueError):
        verify_report_binding(report,projection,env,plan)


def test_previous_report_version_does_not_inherit_v2_authority():
    env,plan,projection=fixture()
    report=check(env,plan,projection)
    report['schema_version']='sylph-tr.canonical-kernel-check/1.0'
    with pytest.raises(ValueError,match='unknown kernel report/profile'):
        verify_report_binding(report,projection,env,plan)


def test_authorized_non_owner_state_access_retains_behavior_and_refinement_blocker():
    from current_requirements import current_import_fixture
    from unit.test_semantic_action_plan import base_environment, base_plan
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
    from sylph_tr.acceptance.refinement_policy import concrete_refinement_blockers
    env=base_environment()
    env['states'][0].update(owner='Alice',access_roles=['Alice','Bob'])
    env=current_import_fixture(env,'Public authorized non-owner state-access fixture.')
    plan=base_plan(); projection=compile_semantic_action_plan(plan,env)
    report=check(env,plan,projection)
    assert report['status']=='passed', report
    local=report['local_refinement']
    assert local['proof_coverage']['owner_guarded_consume'] is False
    assert local['proof_coverage']['authorized_non_owner_access'] is False
    assert local['discharged_blockers']==[]
    assert all(row['actor']=='Bob' and row['state_owner']=='Alice' and row['declared_access']
               for row in local['preconditions']['state_access'])
    actual=report['witness']['surface']['facts']
    state_rows=[row for row in report['witness']['local_refinement']['fact_obligations']
                if row['leaf'] in {'linear_create','linear_consume'}]
    assert len(state_rows)==2
    for row in state_rows:
        assert actual[row['target_index']]==row['source']
        assert row['source']['arguments'][0]=={'kind':'atom','slot':report['witness']['public_atoms']["'Alice'"]}
    for step in projection['typed_action_ir']['transitions']:
        step.pop('evidence_audit',None)
    assert 'state_access_transfer.concrete_refinement_unproved' in concrete_refinement_blockers(
        validate_requirement_environment(env),projection['typed_action_ir'],plan)


@pytest.mark.real_lean
def test_actual_local_obligations_have_closed_proof_and_negative_kernel_result(tmp_path):
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    env,plan,projection=fixture()
    material=lower_candidate(env,plan,projection=projection)
    kernel=discover_canonical_kernel()
    report=check_canonical_kernel(projection,env,plan,kernel=kernel)
    assert report['status']=='passed' and report['local_refinement']['lean_checked']
    assert report['local_refinement']['discharged_blockers']==[]
    witness=deepcopy(material['witness'])
    row=next(item for item in witness['local_refinement']['fact_obligations'] if item['leaf']=='linear_consume')
    row['source']['arguments'][-1]={'kind':'atom','slot':9999}
    negative=kernel.evaluate_bool_checked(_declarations(material['state'],witness),_EXPRESSION)
    assert negative['value'] is False
    # A checked concrete instance, separate from runtime #eval evidence.
    original=material['witness']
    state_row=next(item for item in original['local_refinement']['fact_obligations'] if item['leaf']=='linear_create')['source']
    owner=state_row['arguments'][0]['slot']
    payload=', '.join(_lean_surface_term(term) for term in state_row['arguments'][1:])
    consumer=next(step for step in plan['steps'] if any(op['kind']=='consume_state' for op in step['operations']))
    consumer_slot=original['public_atoms']["'"+consumer['role']+"'"]
    key_row=next(item for item in original['local_refinement']['fact_obligations'] if item['leaf']=='signing_identity')['source']
    signed=next(item for item in original['local_refinement']['term_obligations'] if item['leaf']=='signing_identity')['source']
    key_owner=key_row['arguments'][0]['slot']
    key_id=key_row['signature']['fact_id']
    key_value=_lean_surface_term(key_row['arguments'][1])
    message=_lean_surface_term(signed['arguments'][0])
    signer=next(step for step in plan['steps'] if any(op['kind']=='sign_registered' for op in step['operations']))
    signer_slot=original['public_atoms']["'"+signer['role']+"'"]
    source=('import Lean\nimport SylphTRFormal\nopen SylphTRFormal\n'+_declarations(material['state'],original)
        +'\ntheorem actual_complete_check : '+_EXPRESSION+' = true := by decide\n'
        +'def actualFrame : CanonicalRefinementV2.Frame CanonicalBridgeV1.SurfaceTerm := '
        +f'⟨{owner}, {state_row["signature"]["fact_id"]}, [{payload}]⟩\n'
        +f'def actualConsumer : Nat := {consumer_slot}\n'
        +'example : actualConsumer = actualFrame.owner := by decide\n'
        +'theorem actual_linear_correspondence :\n'
        +'  CanonicalRefinementV2.consume actualConsumer (CanonicalRefinementV2.encodeFrame actualFrame) '
         '([actualFrame].map CanonicalRefinementV2.encodeFrame) = '
         '(CanonicalRefinementV2.consume actualConsumer actualFrame [actualFrame]).map '
         '(List.map CanonicalRefinementV2.encodeFrame) :=\n'
        +'  CanonicalRefinementV2.linear_consume_commutes actualConsumer actualFrame [actualFrame]\n'
        +'example : (CanonicalRefinementV2.consume actualFrame.owner actualFrame [actualFrame]).bind '
         '(CanonicalRefinementV2.consume actualFrame.owner actualFrame) = none := by decide\n'
        +'#print axioms actual_complete_check\n#print axioms actual_linear_correspondence\n')
    source += (f'def actualKey : CanonicalRefinementV2.KeyRef CanonicalBridgeV1.SurfaceTerm := ⟨{key_owner}, {key_id}, {key_value}⟩\n'
        +f'def actualSigner : Nat := {signer_slot}\n'
        +'example : actualSigner = actualKey.owner := by decide\n'
        +f'def actualMessage : CanonicalBridgeV1.SurfaceTerm := {message}\n'
        +'theorem actual_signing_correspondence :\n'
        +' CanonicalRefinementV2.targetSign actualSigner (CanonicalRefinementV2.encodeKey actualKey) (CanonicalBridgeV1.encode actualMessage) = '
         '(CanonicalRefinementV2.sourceSign actualSigner actualKey actualMessage).map CanonicalBridgeV1.encode :=\n'
        +' CanonicalRefinementV2.signing_commutes actualSigner actualKey actualMessage\n'
        +'theorem actual_registered_verification :\n'
        +' CanonicalRefinementV2.targetVerify (CanonicalRefinementV2.encodeKey actualKey) (CanonicalRefinementV2.encodeKey actualKey) '
         '(CanonicalBridgeV1.encode actualMessage) (CanonicalBridgeV1.encode actualMessage) = true := by decide\n'
        +'example : CanonicalRefinementV2.targetVerify (CanonicalRefinementV2.encodeKey actualKey) '
         '(CanonicalRefinementV2.encodeKey {actualKey with keyId := actualKey.keyId + 1}) '
         '(CanonicalBridgeV1.encode actualMessage) (CanonicalBridgeV1.encode actualMessage) = false := by decide\n'
        +'#print axioms actual_signing_correspondence\n#print axioms actual_registered_verification\n')
    proof=tmp_path/'ActualLocalRefinement.lean';proof.write_text(source,encoding='utf-8')
    compiled=LeanDevelopmentTool().run([str(proof)])
    assert compiled.returncode==0,compiled.stdout+compiled.stderr
    (tmp_path/'actual-local-evidence.json').write_text(json.dumps({'environment':env,'source_plan':plan,
        'projection':projection,'report':report,'negative':negative,'closed_proof':{
        'return_code':compiled.returncode,'stdout':compiled.stdout,'execution':compiled.execution}},indent=2),encoding='utf-8')
