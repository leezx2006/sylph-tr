"""Source-led denominators and immutable treatment controls."""
from copy import deepcopy
import importlib
from pathlib import Path
import sys
import pytest
from sylph_tr.hashing import canonical_sha256, text_sha256
sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'tools/evaluation'))


def api():
    return importlib.import_module('layer1_controlled_evaluation')


def case(cid='example', protocol='family'):
    source='If verification succeeds, the receiver MUST accept.'
    unit={'unit_id':cid+'_u1','important':True,'source_sha256':text_sha256(source),
        'source_evidence':[{'start':0,'end':len(source),'quote':source}],
        'assertion':source,'classification':'normative_requirement',
        'semantic_facets':{'subject':'receiver','condition':'verification succeeds'},
        'reference_authority':'model_assisted_source_interpretation_not_independent_gold','human_decision':None}
    return {'case_id':cid,'protocol':protocol,'source_sha256':text_sha256(source),
        'request':{'natural_language':source,'protocol_id':cid,'task_mode':'model_existing',
            'provider':'deepseek','model':'deepseek-chat','outline_format':'structured_v2_3',
            'intent':'extract_protocol_requirements','confirm_model_calls':True},
        'registry':None,'registry_provenance':{'status':'missing'},'units':[unit],'context':[]}


def plan():
    return api().freeze_plan([case()], code_versions={'fixture.py':'a'*64})


def test_both_arms_remain_in_plan_when_shared_registry_is_missing():
    p=plan()
    assert [s['arm'] for s in p['schedule']]==['G0','G1']
    assert p['planned_first_outputs']==2 and p['max_provider_attempts_proposed']==6
    assert p['authorized_provider_attempts']==0
    assert p['cases'][0]['registry_status']=='missing'
    assert p['rules']['semantic_accuracy_without_independent_review'] is None


def test_schedule_and_denominators_are_fixed_before_outputs_and_source_changes_rejected():
    p=api().freeze_plan([case('a'),case('b')],code_versions={'fixture.py':'a'*64})
    assert [(s['case_id'],s['arm']) for s in p['schedule']]==[('a','G0'),('a','G1'),('b','G1'),('b','G0')]
    bad=case();bad['request']['natural_language']='Different source.'
    with pytest.raises(ValueError,match='source'):
        api().freeze_plan([bad],code_versions={'fixture.py':'a'*64})
    assert p['evaluation_unit_denominator_per_arm']==2


def test_freeze_refuses_fake_human_gold_and_duplicate_cases():
    bad=case();bad['units'][0]['human_decision']='approved'
    with pytest.raises(ValueError,match='authority'):
        api().freeze_plan([bad],code_versions={'fixture.py':'a'*64})
    with pytest.raises(ValueError,match='duplicate'):
        api().freeze_plan([case(),case()],code_versions={'fixture.py':'a'*64})


def test_not_executed_outputs_are_never_scored_as_semantic_omissions():
    p=plan();runs=api().blank_runs(p)
    out=api().summarize(p,runs,[])
    assert out['planned_first_outputs']==2 and out['executed_first_outputs']==0
    assert out['semantic_unit_counts'] is None and out['generation_gain'] is None
    assert out['not_executed_first_outputs']==2 and out['external_provider_calls']==0


def test_failed_response_stays_in_source_unit_denominator_with_explicit_unavailable():
    p=plan();runs=api().blank_runs(p)
    runs[0].update(status='executed_no_candidate',candidate=None,candidate_sha256=canonical_sha256(None),
        external_provider_calls=1,elapsed_seconds=1.5,origin='real_provider')
    row=api().audit_template(p,runs[0])[0]
    assert row['verdict']=='unavailable'
    assert row['human_decision'] is None
    out=api().summarize(p,runs,[{'sample_id':runs[0]['sample_id'],'rows':[row]}])
    assert out['executed_first_outputs']==1 and out['failed_first_outputs']==1
    assert out['semantic_unit_counts']['all_units']['denominator']==1
    assert out['semantic_unit_counts']['all_units']['unavailable']==1


def test_review_cannot_change_importance_or_claim_human_confirmation():
    p=plan();run=api().blank_runs(p)[0]
    run.update(status='executed_candidate',candidate={'action':'accept'},
        candidate_sha256=canonical_sha256({'action':'accept'}),origin='provider_double')
    rows=api().audit_template(p,run)
    rows[0].update(verdict='partial',reason='Success condition missing.',evidence_paths=['/action'])
    valid=api().summarize(p,[run,api().blank_runs(p)[1]],[{'sample_id':run['sample_id'],'rows':rows}])
    assert valid['independent_semantic_accuracy'] is None
    wrong=deepcopy(rows);wrong[0]['important']=False
    with pytest.raises(ValueError,match='importance'):
        api().summarize(p,[run,api().blank_runs(p)[1]],[{'sample_id':run['sample_id'],'rows':wrong}])


def test_stale_plan_or_missing_trial_refuses_a_favorable_summary():
    p=plan();runs=api().blank_runs(p)
    with pytest.raises(ValueError,match='coverage'):
        api().summarize(p,runs[:1],[])
    runs[0]['plan_sha256']='b'*64
    with pytest.raises(ValueError,match='binding'):
        api().summarize(p,runs,[])


def test_repair_provider_attempts_and_unknown_invoice_are_not_dropped():
    p=plan();runs=api().blank_runs(p)
    runs[0].update(status='executed_no_candidate',candidate_sha256=canonical_sha256(None),
        origin='real_provider',provider_evidence_verified=True,external_provider_calls=1,
        repair_external_provider_calls=2,elapsed_seconds=2.0,repair_elapsed_seconds=3.0)
    out=api().summarize(p,runs,[])
    assert out['external_provider_calls']==3
    assert out['cost_cny'] is None
    assert out['elapsed_seconds_observed']==5.0
    assert out['failed_first_outputs']==1
