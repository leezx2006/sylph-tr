"""Pairing uses actual host receipts; semantic decisions below are hand fixtures."""
from copy import deepcopy
import importlib
import json
import pytest
from integration.test_layer1_controlled_execution import setup_plan, assessment, selected_patch, _runtime, _completion


@pytest.fixture(scope='module')
def executed(tmp_path_factory):
    from layer1_controlled_execution import execute_first, execute_repairs
    plan,candidate=setup_plan();runtime=_runtime(tmp_path_factory.mktemp('controlled-pairing'))
    try:
        first=execute_first(plan,plan['schedule'][0]['sample_id'],runtime,
            provider_double=lambda **kw:_completion(candidate))
        def reply(**kw):
            ctx=json.loads(kw['messages'][1]['content'])['repair_context']
            return _completion(selected_patch(plan['cases'][0]['request']['natural_language'],ctx))
        repaired=execute_repairs(plan,first,assessment(plan,first),runtime,provider_double=reply)
        return plan,first,repaired
    finally:runtime.close()


def test_only_receipt_bound_children_are_paired_and_double_is_not_real_gain(executed):
    plan,first,repaired=executed;api=importlib.import_module('layer1_controlled_evaluation')
    paired=api.verified_repair_pairs(plan,repaired)
    assert paired['pairs'] and all(p['origin']=='provider_double' for p in paired['pairs'])
    assert paired['pairs'][0]['parent_candidate_sha256']==first['candidate_sha256']
    summary=api.summarize_repairs(plan,[repaired],[])
    assert summary['real_provider_pairs']==0
    assert summary['provider_double_pairs']>=1
    assert summary['automatic_repair_gain'] is None


def test_tampered_receipt_and_caller_supplied_patch_cannot_be_reported_as_model_repair(executed):
    plan,first,repaired=executed;api=importlib.import_module('layer1_controlled_evaluation')
    bad=deepcopy(repaired);bad['repairs'][0]['host_result']['receipt']['patch_sha256']='0'*64
    checked=api.verified_repair_pairs(plan,bad)
    assert not checked['pairs'] and checked['rejected_pairing']
    manual=deepcopy(repaired)
    for row in manual['repairs']:row['origin']='caller_supplied_unverified'
    assert not api.verified_repair_pairs(plan,manual)['pairs']


def test_semantic_transitions_require_both_bound_assessments_and_keep_uncertainty(executed):
    plan,first,repaired=executed;api=importlib.import_module('layer1_controlled_evaluation')
    pair=api.verified_repair_pairs(plan,repaired)['pairs'][0]
    before=assessment(plan,first)
    child={**first,'candidate':pair['child_candidate'],'candidate_sha256':pair['child_candidate_sha256']}
    after=api.audit_template(plan,child)
    after[0].update(verdict='preserved',reason='Hand fixture: behavior retains the explicit necessary condition.',
        evidence_paths=['/structure/modules/goals/functional_facts/0/fields/behavior'])
    audits=[{'sample_id':first['sample_id'],'stage_id':'extraction-0','rows':before},
        {'sample_id':first['sample_id'],'stage_id':pair['child_stage_id'],'rows':after}]
    result=api.summarize_repairs(plan,[repaired],audits)
    assert result['transitions']['assessed_pairs']==1
    assert result['transitions']['improved_to_preserved']==1
    assert result['automatic_repair_gain'] is None  # Hand fixture, not observed real effect.
    assert result['independent_semantic_accuracy'] is None
    wrong=deepcopy(audits);wrong[1]['rows'][0]['candidate_sha256']='0'*64
    with pytest.raises(ValueError,match='candidate'):api.summarize_repairs(plan,[repaired],wrong)
