"""Actual provider serialization plus persisted review operations; fixed responses only."""
from copy import deepcopy
import json
import pytest
from integration.test_review_provider_boundary_recovery import host, request, correction_request, patch_content
from integration.test_review_provenance_transport import inline_proposal
from unit.test_structured_requirement_review import SOURCE
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan


@pytest.mark.parametrize('group',['authentications','encryptions'])
@pytest.mark.parametrize('omitted',[False,True])
def test_unknown_policy_survives_wire_import_edit_and_storage(host,tmp_path,group,omitted):
    runtime,http=host
    p=inline_proposal()
    if group=='encryptions':
        p['semantic_plan']['encryptions']=[dict(encryption_id='Envelope',key_pair_id='EnvelopeKey',
            producer_role='Alice',recipient_role='Bob',message_ref='auth_transcript',ciphertext_ref='cipher',
            decrypted_ref='plaintext',encryption_trust_source='initial',source_quotes=[SOURCE])]
    row=p['semantic_plan'][group][0]
    if omitted:row.pop('key_initialization',None)
    else:row['key_initialization']=None
    http.enqueue(p)
    draft=request(runtime)
    assert draft['semantic_plan'][group][0]['key_initialization'] is None
    assert any(i['target'].endswith('/key_initialization') for i in draft['issues'])
    assert not draft.get('generation_input') and not draft['accepted']
    schema=json.loads(http.requests[0]['messages'][0]['content'])['response_schema']
    assert 'key_initialization' in json.dumps(schema)
    # Import is a new immutable child, not an overwrite or implicit migration.
    child=runtime.prepare_requirement_clarification(dict(intent='import_structured_review',
        clarification_id=draft['clarification_id'],draft_sha256=draft['draft_sha256'],
        source_sha256=draft['source_sha256'],wire_proposal=deepcopy(p)))
    assert child['semantic_plan'][group][0]['key_initialization'] is None
    http.enqueue(patch_content('messages/ChallengeMessage/fields',['challenge']))
    fixed=correction_request(runtime,child,['messages/ChallengeMessage/fields'])
    assert not fixed.get('correction_failed'),fixed.get('issues')
    assert fixed['semantic_plan'][group][0]['key_initialization'] is None
    assert runtime.get_requirement_clarification(draft['clarification_id'])==draft
    assert runtime.get_requirement_clarification(fixed['clarification_id'])==fixed
    with pytest.raises(ValueError,match='key_initialization'):
        elaborate_requirement_semantic_plan(fixed['semantic_plan'],source_text=SOURCE)
    (tmp_path/'boundary-exchanges.json').write_text(json.dumps(dict(requests=http.requests,
        draft=draft,imported=child,corrected=fixed),ensure_ascii=False,indent=2),encoding='utf8')
