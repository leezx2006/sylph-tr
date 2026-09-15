"""Automatic continuation checks must use actual rules, not substitute programs."""
from copy import deepcopy

from integration.test_encrypted_state_bridge import stateful_encryption_fixture
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.lean_block_export import export_lean_blocks


def fixture():
    env, plan = stateful_encryption_fixture('sign_then_encrypt')
    report = export_lean_blocks(env, plan, compile_semantic_action_plan(plan, env)['compiled_protocol'])
    return env, report


def test_automatic_consumer_links_real_checkpoint_rule_and_machine():
    _, report = fixture()
    bridge = report['state_consumer_bridge']
    assert len(bridge['consumers']) == 1
    row = bridge['consumers'][0]
    assert row['step_id'] == 'BobCommitLater'
    assert report['machine_segments'][row['segment_index']]['step_id'] == 'BobCommitLater'
    assert report['surface_rule_execution_rules'][row['rule_index']]['name'] == 'Step_BobCommitLater'
    assert row['schema_index'] == 1
    assert row['allowed_actors'] == [report['owner_slots']['Bob']]
    assert row['events'] == [{'action_index': 0, 'arity': 4, 'label': report['event_slots']['BobCommit']}]
    assert any(row['step_id'] == 'BobVerify' for row in bridge['unsupported_segments'])
    assert not bridge['full_refinement_proved']


def test_unrecognized_raw_action_is_not_silently_dropped():
    from sylph_tr.verification.surface_state_bridge_export import build_state_consumers
    env, report = fixture()
    rules = deepcopy(report['surface_rule_execution_rules'])
    rule = next(row for row in rules if row['name'] == 'Step_BobCommitLater')
    rule['actions'].append({'name': 'Event_Unreviewed', 'symbol_slot': 999,
                            'persistent': False, 'arguments': [{'kind': 'atom', 'slot': 0}]})
    result = build_state_consumers(report['surface_state_bridge'], report['state_declarations'],
                                  rules, report['machine_segments'], report['blocks'],
                                  {row['id']: row for row in env['states']},
                                  report['event_slots'], report['owner_slots'])
    assert result['consumers'] == []
    assert any(row['step_id'] == 'BobCommitLater' and 'action' in row['reason']
               for row in result['unsupported_segments'])
