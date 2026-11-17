from copy import deepcopy
import json
from unittest.mock import patch
import pytest
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from unit.test_layer1_source_repair import original, patch_for, reviewed_context
from unit.test_layer1_source_agreement import _response
from sylph_tr.requirements.layer1_source_repair import inspect_candidate, build_repair_context, apply_repair_patch
from sylph_tr.requirements.requirement_outline import SECTIONS


def valid_case():
    request, raw, proposal = original('totp')
    context = reviewed_context('totp', request, raw, proposal)
    candidate, _ = apply_repair_patch(proposal, patch_for('totp',context,proposal),context,
                                     source_text=request['natural_language'],original_response=raw)
    return request, candidate


def test_registry_without_state_object_requires_behavior_without_invented_state_fact(tmp_path):
    request, candidate = valid_case()
    request['object_registry_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    system_prompts = []

    def model(**kwargs):
        if kwargs['schema_name'] == 'layer1_object_registry':
            return _completion({'objects': [row for row in candidate['structure']['objects']
                                            if row['kind'] != 'state']})
        system_prompts.append(kwargs['messages'][0]['content'])
        return {'choices': [{'finish_reason': 'length',
                             'message': {'content': '{"sections":'}}]}

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='outline.incomplete'):
                runtime.prepare_requirement_clarification(request)
        assert len(system_prompts) == 1
        assert 'no declared state object' in system_prompts[0]
        assert 'preserve the behavior requirement' in system_prompts[0]
    finally:
        runtime.close()


def test_registry_stage_is_used_by_the_real_extraction_entry(tmp_path):
    request, candidate = valid_case()
    request['object_registry_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key='test-only'
    calls=[]
    def model(**kwargs):
        calls.append(kwargs)
        if len(calls)==1: return _completion({'objects':candidate['structure']['objects']})
        registry=json.loads(kwargs['messages'][1]['content'])['object_registry']
        result=deepcopy(candidate); mapping=registry['handle_to_id']
        def remap(value):
            if isinstance(value,dict): return {k:remap(v) for k,v in value.items()}
            if isinstance(value,list): return [remap(v) for v in value]
            return mapping.get(value,value) if isinstance(value,str) else value
        result=remap(result); result['structure']['objects']=registry['objects']
        return _completion(result)
    try:
        with patch.object(runtime,'_call_generation_chat',side_effect=model):
            draft=runtime.prepare_requirement_clarification(request)
        assert len(calls)==2
        assert draft['consistency']['consistent']
        assert draft['extraction']['object_registry']['registry_sha256']
        assert all(o['id'].startswith('obj_') for o in draft['structure']['objects'])
        assert runtime._contract_store.load_clarification(draft['clarification_id'],'object-registry')['raw_response']
    finally: runtime.close()


def test_review_is_persisted_and_pending_source_review_blocks_resolution(tmp_path):
    request,candidate=valid_case(); request['source_agreement_gate']=True
    runtime=_runtime(tmp_path);runtime.deepseek_api_key='test-only'
    def model(**kwargs):
        body=json.loads(kwargs['messages'][1]['content'])
        if 'source_agreement_request' not in body:return _completion(candidate)
        query=body['source_agreement_request']
        return _completion(_response(query, findings=[]))
    try:
        with patch.object(runtime,'_call_generation_chat',side_effect=model):
            draft=runtime.prepare_requirement_clarification(request)
        identity=draft['clarification_id']
        answer={'draft_sha256':draft['draft_sha256'],'confirmed':True,
                'sections':{k:{'text':draft['sections'][k]['text'],'retain_unknown':True} for k in SECTIONS},
                'structure_review':{'decisions':[],'supplements':[]}}
        with pytest.raises(ValueError,match='source_review'):
            runtime.resolve_requirement_clarification(identity,answer)
        transition={'action':'review_source','review_sha256':draft['source_review']['review_sha256'],
                    'decisions':[],'source_assessment':'reviewed'}
        reviewed=runtime.resolve_requirement_clarification(identity,transition)
        assert reviewed['handoff_ready'] and not reviewed['semantic_fidelity_passed']
        assert runtime.get_requirement_clarification(identity)['source_review_current']==reviewed
        with pytest.raises(ValueError,match='binding'):
            runtime.resolve_requirement_clarification(identity,transition)
        resolved=runtime.resolve_requirement_clarification(identity,answer)
        assert not resolved['semantic_fidelity_passed']
    finally:runtime.close()


@pytest.mark.parametrize('fail_patch',[False,True])
def test_confirmed_source_error_repairs_into_new_version_without_inheriting_review(tmp_path, fail_patch):
    from unit.test_layer1_source_agreement import _finding, _response
    request, candidate = valid_case(); request['source_agreement_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []
    def model(**kwargs):
        calls.append(kwargs)
        body = json.loads(kwargs['messages'][1]['content'])
        if 'source_agreement_request' in body:
            return _completion(_response(body['source_agreement_request'], findings=[_finding()] if len(calls)==2 else []))
        if 'repair_context' in body:
            if fail_patch:
                return _completion({'schema_version':'sylph-tr.layer1-repair-patch/1.0',
                    'context_sha256':body['repair_context']['context_sha256'], 'decision':'patch',
                    'reason':'Invalid scope probe', 'edits':[{'op':'replace_cell',
                        'path':'/structure/modules/participants/facts/0/fields/duties',
                        'value':{'status':'specified','value':'Invented duties','question':''},
                        'source_segment_ids':['source_0008'],'reason':'Invalid scope probe'}]})
            return _completion({'schema_version':'sylph-tr.layer1-repair-patch/1.0',
                'context_sha256':body['repair_context']['context_sha256'], 'decision':'patch',
                'reason':'Restore the source scope', 'edits':[{'op':'replace_cell', 'path':_finding()['path'],
                    'value':{'status':'specified','value':'Reject a second attempt of the same successfully validated OTP','question':''},
                    'source_segment_ids':['source_0008'], 'reason':'Restore the source scope'}]})
        return _completion(candidate)
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
            identity = draft['clarification_id']; review = draft['source_review']
            repair = {'action':'repair_source', 'review_sha256':review['review_sha256'], 'confirm_model_calls':True}
            with pytest.raises(ValueError, match='confirmed'):
                runtime.resolve_requirement_clarification(identity, repair)
            assert len(calls)==2
            reviewed = runtime.resolve_requirement_clarification(identity, {
                'action':'review_source', 'review_sha256':review['review_sha256'], 'source_assessment':'not_reviewed',
                'decisions':[{'id':review['findings'][0]['id'], 'state':'confirmed_error',
                              'reason':'The source limits reuse rejection', 'source_segment_ids':['source_0008']}]})
            repair['review_sha256'] = reviewed['review_sha256']
            if fail_patch:
                for index in (1,2):
                    with pytest.raises(ValueError,match='scope'):
                        runtime.resolve_requirement_clarification(identity,repair)
                    assert runtime._contract_store.load_clarification(identity,f'source-repair-{index}')['error']
                with pytest.raises(ValueError,match='limit'):
                    runtime.resolve_requirement_clarification(identity,repair)
                assert len(calls)==4
                assert runtime._contract_store.load_clarification(identity,'draft')==draft
                return
            child = runtime.resolve_requirement_clarification(identity, repair)
            assert runtime.resolve_requirement_clarification(identity, repair) == child
        assert len(calls)==4
        assert child['clarification_id'] != identity
        assert child['source_review']['revision']==0
        assert not child['source_review']['handoff_ready']
        assert child['extraction']['authority']=='automatic_source_repair'
        assert runtime._contract_store.load_clarification(identity,'source-repair-1')['receipt']['dependency_impact']
        assert runtime._contract_store.load_clarification(identity,'draft')==draft
    finally: runtime.close()


def test_registry_table_mutation_is_recorded_as_failure(tmp_path):
    request,candidate = valid_case(); request['object_registry_gate']=True
    runtime=_runtime(tmp_path); runtime.deepseek_api_key='test-only'
    try:
        with patch.object(runtime,'_call_generation_chat',side_effect=[
                _completion({'objects':candidate['structure']['objects']}), _completion(candidate)]):
            with pytest.raises(ValueError,match='object_registry.binding'):
                runtime.prepare_requirement_clarification(request)
        folders=list((runtime._contract_store.root/'clarifications').iterdir())
        attempt=runtime._contract_store.load_extraction_attempt(folders[0].name,0)
        assert attempt['object_registry_error'] and not attempt['draft_created']
        assert runtime._contract_store.load_clarification(folders[0].name,'draft') is None
    finally:runtime.close()
