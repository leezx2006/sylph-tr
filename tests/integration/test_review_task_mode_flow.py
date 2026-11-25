"""Mode identity at the real provider boundary and immutable review store."""
import json
import pytest
from integration.test_review_provider_boundary_recovery import host
from integration.test_review_provenance_transport import inline_proposal
from unit.test_structured_requirement_review import review_request, SOURCE


@pytest.mark.parametrize('mode', ['model_existing','synthesize_new'])
def test_mode_survives_extract_correct_read_and_confirm(host, mode):
    runtime, transport = host
    payload={**review_request(),'task_mode':mode,'provider':'deepseek','model':'fixture'}
    transport.enqueue(inline_proposal())
    draft=runtime.prepare_requirement_clarification(payload)
    assert draft['input']['task_mode']==mode
    assert json.loads(transport.requests[0]['messages'][-1]['content'])['task_mode']==mode
    transport.enqueue({'patches':[dict(target='messages/ChallengeMessage/fields',value=['challenge'],
        source_quotes=[SOURCE],supplement_quotes=[])]})
    child=runtime.prepare_requirement_clarification({**payload,'correction_of':draft['clarification_id'],
        'correction_draft_sha256':draft['draft_sha256'],'correction_targets':['messages/ChallengeMessage/fields']})
    assert not child.get('correction_failed')
    assert json.loads(transport.requests[1]['messages'][-1]['content'])['task_mode']==mode
    assert child['input']['task_mode']==mode
    assert runtime.get_requirement_clarification(child['clarification_id'])['input']['task_mode']==mode
    result=runtime.resolve_requirement_clarification(child['clarification_id'],
        dict(draft_sha256=child['draft_sha256'],confirmed=True,patches=[]))
    assert result['input']['task_mode']==mode
    assert result['generation_input']['task_mode'] == mode
    assert bool(result['generation_input']['document_contract']) == (mode == 'model_existing')
    if mode == 'model_existing':
        assert result['generation_input']['executable_operator_mode'] is False
        assert result['generation_input']['operator_cegis_enabled'] is False
    revision=runtime.prepare_requirement_clarification(dict(intent='revise_structured_review',clarification_id=child['clarification_id']))
    assert revision['input']['task_mode']==mode
    assert runtime.history_payload()['items']==[]


def test_wrong_mode_correction_fails_before_model_call(host):
    runtime, transport=host
    payload={**review_request(),'task_mode':'model_existing','provider':'deepseek','model':'fixture'}
    transport.enqueue(inline_proposal())
    parent=runtime.prepare_requirement_clarification(payload)
    with pytest.raises(ValueError,match='source or task changed'):
        runtime.prepare_requirement_clarification({**payload,'task_mode':'synthesize_new',
            'correction_of':parent['clarification_id'],'correction_draft_sha256':parent['draft_sha256'],
            'correction_targets':['messages/ChallengeMessage/fields']})
    assert len(transport.requests)==1


def test_extraction_prompt_requires_explicit_semantic_choices_not_defaults(host):
    runtime, transport=host
    wire=inline_proposal()
    wire['semantic_plan']['authentications'][0].pop('key_initialization')
    transport.enqueue(wire)
    parent=runtime.prepare_requirement_clarification({**review_request(),'provider':'deepseek','model':'fixture'})
    assert parent['semantic_plan']['authentications'][0]['key_initialization'] is None
    assert any(i['target'].endswith('/key_initialization') for i in parent['issues'])
    result=runtime.resolve_requirement_clarification(parent['clarification_id'],
        dict(draft_sha256=parent['draft_sha256'],confirmed=True,patches=[]))
    assert result['generation_input'] is None
