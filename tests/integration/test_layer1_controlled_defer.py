"""Separate initial observation from repair without losing root budget/history."""
from copy import deepcopy
from unittest.mock import patch
import pytest
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from tests.layer1_constraint_cases import wire_case
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api.runtime_clarification import _prepare_requirement_clarification
from sylph_tr.runtime.api.layer1_workflow import budget_count


def test_deferred_initial_repair_saves_first_response_and_resumes_under_same_root(tmp_path):
    request,candidate=wire_case()
    request.update(intent='extract_protocol_requirements',task_mode='model_existing',
        provider='deepseek',model='deepseek-chat',confirm_model_calls=True)
    bad=deepcopy(candidate)
    field=bad['structure']['modules']['cryptography']['facts'][0]['fields']
    field['key']['value']='undeclared_key'
    runtime=_runtime(tmp_path); identity='c'*24; calls=[]
    def first(**kwargs):
        calls.append(kwargs)
        return _completion(bad)
    try:
        with patch.object(runtime,'_call_generation_chat',side_effect=first):
            with pytest.raises(ValueError,match='repair.deferred'):
                _prepare_requirement_clarification(runtime,request,identity,defer_automatic_repairs=True)
        stored=runtime._contract_store.load_extraction_attempt(identity,0)
        assert stored['candidate']==bad and stored['original_response']==_completion(bad)
        assert stored['draft_created'] is False and budget_count(runtime,identity)==0
        assert len(calls)==1
        def repair(**kwargs):
            import json
            body=json.loads(kwargs['messages'][1]['content'])
            ctx=body['repair_context']
            return _completion({'schema_version':'sylph-tr.layer1-repair-patch/1.2',
                'context_sha256':ctx['context_sha256'],'decision':'information_needed',
                'reason':'Cannot choose a source-supported key.','edits':[]})
        with patch.object(runtime,'_call_generation_chat',side_effect=repair):
            try:
                runtime.resolve_requirement_clarification(identity,{'action':'retry_content_repair',
                    'parent_candidate_sha256':canonical_sha256(bad),'confirm_model_calls':True})
            except ValueError as exc:
                assert 'information_needed' in str(exc)
        assert runtime._contract_store.load_extraction_attempt(identity,0)==stored
        assert runtime._contract_store.load_extraction_attempt(identity,1)['decision']=='information_needed'
        assert budget_count(runtime,identity)==1
    finally:
        runtime.close()

