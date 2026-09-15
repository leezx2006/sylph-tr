"""Exercise persisted authenticated review boundary; provider is a fixed fake."""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_requirement_clarification_runtime import isolate_host_configuration
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_review_provenance_transport import inline_proposal, request
from unit.test_structured_requirement_review import semantic_proposal, SOURCE
from unit.test_structured_requirement_review import review_request
from sylph_tr.hashing import canonical_sha256


def test_model_issue_decision_survives_confirmation_read_and_revision(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        proposal = semantic_proposal()
        proposal['issues'] = [{'target':'authentications/AliceAuthentication', 'kind':'unsupported_semantics',
            'question':'Unsupported?', 'quotes':[SOURCE]}]
        seen=[]
        draft=request(runtime,inline_proposal(proposal),seen)
        assert draft['issues'][0]['authority']=='model_proposal'
        decision={'issue_id':draft['issues'][0]['issue_id'], 'decision':'dismiss_as_model_error',
                  'reason':'I checked the explicit signature operation against the source.'}
        resolved=runtime.resolve_requirement_clarification(draft['clarification_id'], {
            'draft_sha256':draft['draft_sha256'], 'confirmed':True, 'patches':[], 'issue_decisions':[decision]})
        assert resolved['status']=='resolved_requires_fidelity_review'
        restored=runtime.get_requirement_clarification(draft['clarification_id'])
        assert restored['issue_decisions']==[decision]
        revised=runtime.prepare_requirement_clarification({'intent':'revise_structured_review',
            'clarification_id':draft['clarification_id']})
        assert revised['issue_decisions']==[decision] and not revised['issues']
        assert len(seen)==1 and not resolved['accepted'] and not resolved['semantic_fidelity_passed']
        # A confirmed protocol field is no longer an LLM-editable proposal.
        # Metadata can still be audited without changing the confirmed relation.
        target = 'issues/0/quotes'
        patch_reply = {'patches': [{'target': target, 'value': [SOURCE],
            'source_quotes': [SOURCE], 'supplement_quotes': []}]}
        with patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(
                runtime, '_call_generation_chat', return_value={'choices': [{'message': {'content': json.dumps(patch_reply)}, 'finish_reason': 'stop'}]}):
            corrected = runtime.prepare_requirement_clarification({**review_request(),
                'correction_of': revised['clarification_id'], 'correction_targets': [target],
                'correction_draft_sha256': revised['draft_sha256'],
                'supplement': 'Keep the same explicitly specified signed message.'})
        assert corrected['issue_decisions'] == [decision]
        assert corrected['proposal']['issues'] == proposal['issues']
        assert not corrected['accepted'] and not corrected['semantic_fidelity_passed']
        assert runtime.history_payload()['items']==[]
    finally:
        runtime.close()


def test_historical_issue_authority_is_read_only_without_rewriting_receipt(tmp_path):
    runtime=_runtime(tmp_path)
    try:
        draft=request(runtime,inline_proposal(),[])
        old=deepcopy(draft)
        old.pop('diagnostic_policy_version')
        old['clarification_id']='f'*24
        old['draft_sha256']=canonical_sha256({k:v for k,v in old.items()
            if k not in ('clarification_id','extraction','draft_sha256')})
        runtime._contract_store.save_clarification(old['clarification_id'],'draft',old)
        shown=runtime.get_requirement_clarification(old['clarification_id'])
        assert shown['status']=='needs_revalidation' and not shown['ready_to_resolve']
        assert shown['generation_input'] is None
        assert runtime._contract_store.load_clarification(old['clarification_id'],'draft')==old
        with pytest.raises(ValueError,match='needs_revalidation'):
            runtime.resolve_requirement_clarification(old['clarification_id'],{
                'draft_sha256':old['draft_sha256'],'confirmed':True,'patches':[]})
    finally:
        runtime.close()
