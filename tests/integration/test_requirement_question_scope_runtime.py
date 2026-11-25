"""Production extraction/store/confirmation chain with an explicit provider double."""
import json
from unittest.mock import patch
import pytest

from integration.test_requirement_clarification_runtime import isolate_host_configuration
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_review_provenance_transport import inline_proposal
from unit.test_structured_requirement_review import semantic_proposal, review_request, SOURCE
from unit.test_requirement_question_scope import scoped_question


def test_runtime_model_contract_and_scoped_question_do_not_forget_known_inputs(tmp_path):
    runtime=_runtime(tmp_path)
    try:
        proposal=semantic_proposal();proposal['issues']=[scoped_question()];seen=[]
        def model(**kwargs):
            seen.append(kwargs)
            return dict(choices=[dict(message=dict(content=json.dumps(inline_proposal(proposal))),finish_reason='stop')])
        with patch.object(runtime,'_codex_app_readiness',return_value={'ready':True}),patch.object(runtime,'_call_generation_chat',side_effect=model):
            draft=runtime.prepare_requirement_clarification(review_request())
        contract=seen[0]['response_schema']['properties']['issues']['items']
        assert {'affected_fields','prerequisites','category','parent_target'}<=set(contract['required'])
        stored=runtime.get_requirement_clarification(draft['clarification_id'])
        projected=[i['target'] for i in stored['issues'] if i['code']=='review.unresolved_choice']
        assert projected==['base_values/challenge/kind']
        assert len(seen)==1 and stored['elaboration'] is None and not stored['accepted']
        with patch.object(runtime._task_executor,'submit',side_effect=AssertionError('no dispatch before confirmation')):
            result=runtime.resolve_requirement_clarification(draft['clarification_id'],dict(
                draft_sha256=draft['draft_sha256'],confirmed=True,patches=[]))
        assert result['generation_input'] is None and not result['accepted']
    finally:runtime.close()


def test_runtime_blocks_fresh_symmetric_key_even_if_model_casts_it_to_nonce(tmp_path):
    runtime=_runtime(tmp_path)
    try:
        p=semantic_proposal();sentence='Alice generates a fresh symmetric key K.'
        request={**review_request(),'natural_language':SOURCE+' '+sentence}
        p['semantic_plan']['base_values'].append(dict(value_id='K',kind='nonce',source='fresh',source_role='Alice'))
        p['provenance'].append(dict(target='base_values/K',quotes=[sentence]))
        with patch.object(runtime,'_codex_app_readiness',return_value={'ready':True}),patch.object(runtime,'_call_generation_chat',return_value={
                'choices':[{'message':{'content':json.dumps(inline_proposal(p))},'finish_reason':'stop'}]}):
            draft=runtime.prepare_requirement_clarification(request)
        found=[i for i in draft['issues'] if i['code']=='review.fresh_symmetric_key_unsupported']
        assert len(found)==1 and found[0]['blocking']
        assert draft['status']=='unsupported_semantics' and not draft['ready_to_resolve']
        with patch.object(runtime._task_executor,'submit',side_effect=AssertionError('no unsupported dispatch')):
            with pytest.raises(ValueError,match='unsupported_semantics'):
                runtime.resolve_requirement_clarification(draft['clarification_id'],dict(
                    draft_sha256=draft['draft_sha256'],confirmed=True,patches=[]))
        assert not draft['accepted']
    finally:runtime.close()
