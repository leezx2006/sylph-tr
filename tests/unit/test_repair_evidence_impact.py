from copy import deepcopy
from sylph_tr.generation.repair.evidence_impact import repair_evidence_impact


def test_changed_message_and_removed_state_edges_retain_all_possible_consumers():
    plan = {'steps': [
        {'step_id': 'producer', 'operations': [{'kind': 'send_message', 'message_id': 'm'}]},
        {'step_id': 'receiver', 'operations': [{'kind': 'receive_message', 'message_id': 'm'},
                                             {'kind': 'create_state', 'state_id': 's'}]},
        {'step_id': 'consumer', 'operations': [{'kind': 'consume_state', 'state_id': 's'}]},
        {'step_id': 'other', 'operations': [{'kind': 'terminate'}]}]}
    candidate = deepcopy(plan)
    candidate['steps'][0]['operations'][0]['message_id'] = 'other_message'
    result = repair_evidence_impact(plan, candidate)
    assert result['changed_steps'] == ['producer']
    assert result['possibly_affected_steps'] == ['consumer', 'producer', 'receiver']
    assert result['changed_operation_slots'][0]['before_sha256'] != result['changed_operation_slots'][0]['after_sha256']
    assert not result['local_evidence_reuse_authorized'] and not result['proof_reuse_authorized']


def test_role_metadata_and_added_or_deleted_steps_cannot_disappear_from_impact():
    parent = {'steps': [{'step_id': 'one', 'role': 'Alice', 'operations': [{'kind': 'terminate'}]}]}
    child = deepcopy(parent)
    child['steps'][0]['role'] = 'Bob'
    child['steps'].append({'step_id': 'two', 'operations': [{'kind': 'terminate'}]})
    result = repair_evidence_impact(parent, child)
    assert result['changed_steps'] == result['possibly_affected_steps'] == ['one', 'two']
    assert len(result['changed_operation_slots']) == 1


def test_persistent_readers_and_their_downstream_consumers_remain_affected():
    parent = {'steps': [
        {'step_id': 'producer', 'operations': [{'kind': 'create_state', 'state_id': 's'}]},
        {'step_id': 'reader', 'operations': [{'kind': 'read_persistent_state', 'state_id': 's'},
                                            {'kind': 'send_message', 'message_id': 'm'}]},
        {'step_id': 'receiver', 'operations': [{'kind': 'receive_message', 'message_id': 'm'}]},
        {'step_id': 'reader2', 'operations': [{'kind': 'read_persistent_state', 'state_id': 's'}]},
    ]}
    child = deepcopy(parent)
    child['steps'][0]['operations'] = []
    result = repair_evidence_impact(parent, child)
    assert result['possibly_affected_steps'] == ['producer', 'reader', 'reader2', 'receiver']
    assert result['proof_reuse_authorized'] is False
    assert result['local_evidence_reuse_authorized'] is False
