from copy import deepcopy

from sylph_tr.verification.surface_state_bridge_export import build_state_fact_schemas
from integration.test_lean_machine_segments import evidence, export


def fixture():
    report = export(evidence())
    return report, (report['state_declarations'], report['surface_rule_execution_rules'],
                    report['blocks'], report['surface_shared_trace'])


def test_actual_state_schema_binds_verified_marker_to_transcript_and_key():
    report, args = fixture()
    result = build_state_fact_schemas(*args)
    assert result['status'] == 'exported_unchecked'
    schemas = result['schemas']
    assert len(schemas) == 2
    assert schemas[0]['route_index'] == 0
    assert schemas[0]['rule_index'] == 1
    assert schemas[0]['prefix_length'] == 1
    assert schemas[0]['verified_links'] == []
    assert schemas[1]['route_index'] == 2
    assert schemas[1]['rule_index'] == 3
    assert schemas[1]['prefix_length'] == 7
    assert schemas[1]['verified_links'] == [{'slot': 5, 'message_index': 3, 'key': [0, 0]}]
    assert schemas[1]['symbol'] == report['surface_fact_symbol_slots']['State_VerifiedPending']
    assert schemas[1]['owner_atom'] == report['surface_term_symbol_slots']["atom:'Bob'"]


def test_missing_state_transcript_is_not_replaced_by_an_arbitrary_field():
    _, args = fixture()
    routes, rules, blocks, trace = deepcopy(args)
    routes[2]['source_layout'][3] = {'kind': 'message', 'slot': 999}
    result = build_state_fact_schemas(routes, rules, blocks, trace)
    assert result['status'] == 'unsupported'
    assert result['schemas'] == []


def test_ambiguous_verification_producer_does_not_issue_state_schema():
    _, args = fixture()
    routes, rules, blocks, trace = deepcopy(args)
    blocks.append(deepcopy(blocks[1]))
    result = build_state_fact_schemas(routes, rules, blocks, trace)
    assert result['status'] == 'unsupported'
    assert result['schemas'] == []
