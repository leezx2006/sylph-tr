"""Relations describe current objects, never supply new protocol authority."""
from copy import deepcopy
import json

from unit.test_structured_requirement_review import review_request, semantic_proposal, confirm
from unit.test_unified_semantic_analysis import analysis, operation
from unit.test_semantic_action_plan import base_plan
from sylph_tr.requirements.requirement_outline import build_outline
from sylph_tr.requirements.requirement_review_correction import correction_context
from sylph_tr.compiler.semantic_analysis import dependency_neighborhood


def draft(proposal=None):
    return build_outline(review_request(), proposal or semantic_proposal())


def test_declaration_constraints_preserve_trust_state_and_freshness_scope():
    graph = draft()['relation_analysis']
    rows = {n['id']: n for n in graph['nodes']}
    key = rows['authentications/AliceAuthentication']['declared_constraints']
    assert key['verification_trust_source'] == 'registered'
    assert key['key_initialization'] == 'repeatable'
    assert rows['states/PendingChallenge']['declared_constraints']['lifecycle'] == 'linear'
    assert rows['base_values/challenge']['declared_constraints']['source'] == 'fresh'
    # None is intentionally inapplicable for a publicly available identity.
    assert rows['base_values/alice_id']['unknown_fields'] == []
    assert not any(u['path'] == 'base_values/alice_id/source_role' for u in graph['unresolved'])
    assert graph['execution_trace']['bundle_checked'] is False


def test_directed_closure_exhaustively_matches_reachability_with_cycles():
    # All 512 directed graphs on three nodes, including loops and repeated delivery.
    from itertools import product
    names = ['instance-1:0', 'instance-1:1', 'instance-2:0']
    pairs = list(product(names, repeat=2))
    for mask in range(1 << len(pairs)):
        edges = [{'source': a, 'target': b} for i, (a, b) in enumerate(pairs) if mask & (1 << i)]
        matrix = {(a, a) for a in names} | {(e['source'], e['target']) for e in edges}
        for middle in names:
            matrix |= {(a, b) for a in names for b in names if (a, middle) in matrix and (middle, b) in matrix}
        for focus in names:
            result = dependency_neighborhood(names, edges, [focus])
            assert result['backward_inputs'] == sorted(a for a in names if a != focus and (a, focus) in matrix)
            assert result['forward_impact'] == sorted(a for a in names if a != focus and (focus, a) in matrix)
            assert result['proof_authority'] == 'none'


def test_repeated_delivery_and_cycle_are_graph_relations_not_automatic_attack_verdicts():
    ids = ['send', 'receive-1', 'receive-2']
    edges = [{'source': 'send', 'target': r, 'kind': 'declared_message'} for r in ids[1:]]
    assert dependency_neighborhood(ids, edges, ['send'])['forward_impact'] == ids[1:]
    edges.append({'source': 'receive-1', 'target': 'send', 'kind': 'static_control_flow'})
    assert dependency_neighborhood(ids, edges, ['send'])['backward_inputs'] == ['receive-1']
    # No actual communication source, ground substitution or bundle is asserted.
    assert draft()['relation_analysis']['execution_trace']['status'] == 'not_provided'


def test_repair_context_size_bound_is_deterministic_and_explicitly_incomplete():
    row = draft()
    context = correction_context(row, ['transcripts/auth_transcript/components'], max_chars=5000)
    assert len(json.dumps(context, ensure_ascii=False, sort_keys=True)) <= 5000
    assert context == correction_context(row, ['transcripts/auth_transcript/components'], max_chars=5000)
    assert context['omissions']['count'] > 0 and not context['complete']
    assert context['relation_analysis']['complete'] is False
    assert context['immutable_targets'] == []


def test_partial_draft_exposes_typed_goal_to_authentication_dependency():
    row = draft()
    assert 'relation_analysis' in row
    graph = row['relation_analysis']
    assert graph['stage'] == 'requirement_partial'
    assert graph['binding']['candidate_id'] is None
    assert graph['binding']['semantic_plan_sha256'] == row['semantic_plan_sha256']
    assert any(e['kind'] == 'goal_obligation' and e['source'] == 'authentications/AliceAuthentication'
        and e['target'] == 'security_intents/InjectiveAgreement' for e in graph['edges'])
    assert graph['execution_trace']['status'] == 'not_provided'
    assert graph['proof_authority'] == 'none'
    assert not row['accepted']


def test_reference_error_has_bound_diagnostic_and_cross_category_views():
    proposal = semantic_proposal()
    proposal['semantic_plan']['transcripts'][0]['components'][2] = 'not_declared'
    row = draft(proposal)
    issue = next(i for i in row['issues'] if i.get('code') == 'review.reference_unknown')
    assert 'relation_context' in issue
    context = issue['relation_context']
    assert 'authentications/AliceAuthentication' in context['forward_impact']
    assert 'messages/AuthenticationMessage' in context['forward_impact']
    assert 'security_intents/InjectiveAgreement' in context['forward_impact']
    assert context['binding']['semantic_plan_sha256'] == row['semantic_plan_sha256']
    ids = [i['diagnostic_id'] for section in row['sections'].values()
        for obj in section['rows'] for i in obj['diagnostics'] if i.get('code') == 'review.reference_unknown']
    assert len(ids) >= 2 and len(set(ids)) == 1
    goal_row = next(n for n in row['sections']['goals']['rows'] if n['id'] == 'security_intents/InjectiveAgreement')
    assert goal_row['status'] == 'unknown', 'an affected consumer is not itself a proven structural error'
    assert row['status'] == 'extraction_invalid' and not row['accepted']


def test_correction_context_traces_typed_dependencies_not_shared_enum_words():
    proposal = semantic_proposal()
    proposal['semantic_plan']['base_values'].append(
        {'value_id': 'unrelated', 'kind': 'agent', 'source': 'public', 'source_role': None})
    proposal['provenance'].append({'target': 'base_values/unrelated', 'quotes': [review_request()['natural_language']]})
    row = draft(proposal)
    context = correction_context(row, ['transcripts/auth_transcript/components'])
    assert 'relation_analysis' in context
    assert 'security_intents/InjectiveAgreement' in context['related_objects']
    assert 'base_values/unrelated' not in context['related_objects']
    assert context['scope'] != 'one-hop conservative symbol relationships, not execution causality'


def test_unknown_trust_remains_unknown_and_proposal_graph_is_not_authority():
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0]['verification_trust_source'] = None
    row = draft(proposal)
    assert 'relation_analysis' in row
    node = next(n for n in row['relation_analysis']['nodes'] if n['id'] == 'authentications/AliceAuthentication')
    assert 'authentications/AliceAuthentication/verification_trust_source' in node['unknown_fields']
    assert confirm(row)['status'] == 'needs_clarification'
    assert row['sections']['participants']['rows']


def test_resolved_revision_rebuilds_relationships_and_retains_parent_binding():
    row = draft()
    resolved = confirm(row)
    assert 'relation_analysis' in resolved
    assert resolved['relation_analysis']['stage'] == 'requirement_confirmed'
    assert resolved['relation_analysis']['binding']['parent_draft_sha256'] == row['draft_sha256']
    assert not resolved['accepted'] and not resolved['semantic_fidelity_passed']


def test_checked_candidate_marks_static_occurrences_and_verification_edges():
    result = analysis()
    verify = operation(result, 'BobAccept', 'verify_registered_signature')
    commit = operation(result, 'BobAccept', 'emit_commit')
    assert result.get('stage') == 'candidate_static'
    assert verify.get('execution_instance_id', 'missing') is None
    assert verify['identity_kind'] == 'static_operation_occurrence'
    assert any(e['kind'] == 'verification_evidence' and e['source'] == verify['occurrence_id']
        and e['target'] == commit['occurrence_id'] for e in result['edges'])
    assert result['execution_trace']['status'] == 'not_provided'


def test_local_order_uses_checked_schedule_and_does_not_join_role_sessions():
    plan = base_plan()
    consume = plan['steps'][2]['operations'].pop(0)
    plan['steps'][2]['operations'].insert(3, consume)
    result = analysis(plan=plan)
    ordered = [e for e in result['edges'] if e['kind'] == 'local_order']
    assert ordered
    records = {r['occurrence_id']: r for r in result['records']}
    for edge in ordered:
        left, right = records[edge['source']], records[edge['target']]
        assert left['location']['scheduled_step_id'] == right['location']['scheduled_step_id']
        assert left['location']['scheduled_operation_index'] < right['location']['scheduled_operation_index']
    assert not any(e['kind'] == 'actual_communication' for e in result['edges'])


def test_failed_prefix_context_has_separate_ancestor_and_impact_sets():
    plan = base_plan()
    plan['steps'][2]['operations'][3]['key_ref'] = 'alice_sk'
    result = analysis(plan=plan)
    failed = operation(result, 'BobAccept', 'verify_registered_signature')
    commit = operation(result, 'BobAccept', 'emit_commit')
    assert 'repair_context' in result
    context = result['repair_context']
    assert failed['occurrence_id'] in context['focus']
    assert commit['occurrence_id'] in context['forward_impact']
    assert context['rollback'] is None
    assert context['proof_authority'] == 'none'
    assert context['binding'] == result['binding']


def test_relation_output_cannot_be_submitted_as_protocol_fields():
    proposal = semantic_proposal()
    proposal['semantic_plan']['relation_analysis'] = {'accepted': True}
    row = draft(proposal)
    assert row['status'] == 'extraction_invalid' and not row['ready_to_resolve']
