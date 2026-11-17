"""Actual host phases with only the external provider replaced."""
from copy import deepcopy
import importlib
import json
from pathlib import Path
import sys
import pytest
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from tests.layer1_constraint_cases import wire_case
from tests.unit.test_layer1_semantic_experiment import case, patch as fixture_patch
from sylph_tr.hashing import canonical_sha256,text_sha256
from sylph_tr.requirements.object_registry import build_registry
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools/evaluation'))


def setup_plan():
    from layer1_controlled_evaluation import freeze_plan
    source,candidate=case();request,_=wire_case()
    request.update(natural_language=source,intent='extract_protocol_requirements',
        task_mode='model_existing',provider='deepseek',model='deepseek-chat',confirm_model_calls=True)
    registry=build_registry({'objects':candidate['structure']['objects']},source)
    mapping=registry['handle_to_id']
    def remap(value):
        if isinstance(value,dict):return {k:remap(v) for k,v in value.items()}
        if isinstance(value,list):return [remap(v) for v in value]
        return mapping.get(value,value) if isinstance(value,str) else value
    candidate=remap(candidate);candidate['structure']['objects']=registry['objects']
    unit={'unit_id':'u','important':True,'assertion':source,'source_sha256':text_sha256(source),
        'source_evidence':[{'start':0,'end':len(source),'quote':source}],
        'reference_authority':'model_assisted_source_interpretation_not_independent_gold','human_decision':None}
    c={'case_id':'example','protocol':'example','request':request,'source_sha256':text_sha256(source),
        'registry':registry,'registry_provenance':{},'units':[unit],'context':[]}
    return freeze_plan([c],code_versions={}),candidate


def assessment(plan,run):
    from layer1_controlled_evaluation import audit_template
    rows=audit_template(plan,run)
    rows[0].update(verdict='partial',reason='Explicit success condition not bound to the functional goal.',
        evidence_paths=['/structure/modules/goals/functional_facts/0/fields/when'])
    return rows


def selected_patch(source, context):
    """Hand-authored provider double follows the host's actual permission.

    This checks execution mechanics, never the ability of a real model to
    choose or preserve English meaning. The existing selector is not changed
    to make the fixture's original hard-coded `when` path fit.
    """
    proposal=fixture_patch(source,context)
    path=context['allowed_paths'][0]
    assert path.endswith('/behavior')
    proposal['edits'][0].update(path=path,value={
        'status':'specified','value':'Alice MUST accept the message only if the signature is valid',
        'question':''})
    return proposal


def test_first_phase_then_source_selected_isolated_patch_keeps_parent_and_trace(tmp_path):
    api=importlib.import_module('layer1_controlled_execution')
    plan,candidate=setup_plan();runtime=_runtime(tmp_path)
    try:
        run=api.execute_first(plan,plan['schedule'][0]['sample_id'],runtime,
            provider_double=lambda **kwargs:_completion(candidate))
        assert run['status']=='executed_candidate' and run['external_provider_calls']==0
        assert run['first_record']['role']=='first_pass'
        assert runtime._contract_store.load_extraction_attempt(run['clarification_id'],1) is None
        with pytest.raises(ValueError,match='assessment'):
            api.execute_repairs(plan,run,[],runtime,provider_double=lambda **kwargs:None)
        def repair(**kwargs):
            body=json.loads(kwargs['messages'][1]['content'])
            assert 'first_assessment' not in body
            return _completion(selected_patch(plan['cases'][0]['request']['natural_language'],body['repair_context']))
        result=api.execute_repairs(plan,run,assessment(plan,run),runtime,provider_double=repair)
        assert result['repairs'][0]['status']=='applied_isolated'
        assert result['repairs'][0]['origin']=='provider_double'
        assert result['repairs'][0]['parent_candidate_sha256']==run['candidate_sha256']
        assert result['production_candidate_unchanged_by_isolated'] is True
        assert result['automatic_reservations_used']<=2
        assert runtime._contract_store.load_extraction_attempt(run['clarification_id'],0)==run['first_record']
    finally:runtime.close()


def test_information_needed_preserves_unknown_and_malformed_first_is_recorded(tmp_path):
    api=importlib.import_module('layer1_controlled_execution')
    plan,candidate=setup_plan();runtime=_runtime(tmp_path)
    try:
        run=api.execute_first(plan,plan['schedule'][0]['sample_id'],runtime,
            provider_double=lambda **kwargs:_completion(candidate))
        def needed(**kwargs):
            body=json.loads(kwargs['messages'][1]['content']);ctx=body['repair_context']
            patch=selected_patch(plan['cases'][0]['request']['natural_language'],ctx)
            patch.update(decision='information_needed',reason='Additional source context is required.',edits=[],affected_entities=[])
            return _completion(patch)
        repaired=api.execute_repairs(plan,run,assessment(plan,run),runtime,provider_double=needed)
        assert repaired['repairs'][0]['status']=='information_needed'
        assert repaired['repairs'][0]['candidate_sha256']==run['candidate_sha256']
        other=api.execute_first(plan,plan['schedule'][1]['sample_id'],runtime,
            provider_double=lambda **kwargs:_completion({'structure':None,'sections':None}))
        assert other['first_record']['candidate']=={'structure':None,'sections':None}
        assert other['mechanical']['schema_passed'] is False
        assert other['provider_trace'][0]['raw_response']
        assert other['external_provider_calls']==0
    finally:runtime.close()


def test_fixture_editing_unselected_field_is_still_rejected(tmp_path):
    api=importlib.import_module('layer1_controlled_execution')
    plan,candidate=setup_plan();runtime=_runtime(tmp_path)
    try:
        run=api.execute_first(plan,plan['schedule'][0]['sample_id'],runtime,
            provider_double=lambda **kwargs:_completion(candidate))
        def outside(**kwargs):
            body=json.loads(kwargs['messages'][1]['content'])
            return _completion(fixture_patch(plan['cases'][0]['request']['natural_language'],body['repair_context']))
        repaired=api.execute_repairs(plan,run,assessment(plan,run),runtime,provider_double=outside)
        assert repaired['repairs'][0]['status']=='rejected'
        assert 'outside permission' in repaired['repairs'][0]['error']
        assert repaired['production_candidate_unchanged_by_isolated'] is True
    finally:runtime.close()


def test_provider_failure_is_counted_with_failure_attempt_and_trace_retained(tmp_path):
    api=importlib.import_module('layer1_controlled_execution')
    plan,_=setup_plan();runtime=_runtime(tmp_path)
    def failed(**kwargs):raise TimeoutError('Hand fixture: response unavailable')
    try:
        run=api.execute_first(plan,plan['schedule'][0]['sample_id'],runtime,provider_double=failed)
        assert run['status']=='executed_no_candidate'
        assert run['candidate'] is None and run['provider_double_invocations']==1
        assert run['provider_trace'][0]['error_type']=='TimeoutError'
        assert run['first_record']['role']=='first_pass' and run['external_provider_calls']==0
    finally:runtime.close()
