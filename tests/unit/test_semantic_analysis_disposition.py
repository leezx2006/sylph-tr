from types import SimpleNamespace
import pytest


def test_existing_attack_is_not_permission_for_protocol_redesign():
    from sylph_tr.runtime.workflow import runtime_semantic_execution as execution
    decide = getattr(execution, 'existing_attack_disposition', lambda *_: None)
    result = {'attack_found': True, 'analysis_complete': True, 'accepted': False}
    assert decide('model_existing', result) == 'awaiting_fidelity'
    assert decide('synthesize_new', result) is None
    assert decide('model_existing', {**result, 'analysis_complete': False}) == 'analysis_incomplete'
    assert decide('model_existing', {'attack_found': False}) is None


def test_nonfrozen_existing_attack_can_be_reviewed_without_security_certification():
    from unit.test_canonical_strict_authority import payload
    from sylph_tr.runtime.storage.workflow_models import SemanticActionWorkflowPayload
    row = payload(SemanticActionWorkflowPayload, {'analysis_complete': True, 'attack_found': True})
    row.task_mode = 'model_existing'
    row.state = 'rejected'
    row.fixed_semantic_action_plan = None
    assert row.fidelity_review_available is True
    assert row.public_dict()['accepted'] is False
