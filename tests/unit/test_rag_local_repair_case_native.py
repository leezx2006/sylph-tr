"""Actual pending K4 cards through native repair retrieval.

The public source/tool artifacts are real; task policies, candidate plans and
confirmed Layer1 handoffs below are explicitly synthetic integration fixtures.
They do not supply human review or target-protocol proof evidence.
"""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from sylph_tr.generation.planning.semantic_action_context import dependency_context
from unit.test_rag_host_checked_source_cases import local_task, OPERATORS

ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / 'knowledge_base/rag_cards/development/candidate-56-local-repair-cases-v1-20261001.json'
LEDGER = ROOT / 'knowledge_base/rag_sources/source_ledger_candidate-56-local-cases-20261001.json'
CASES = [
    ('knowledge-k4-tamarin-vacuity-receiver-state', 'consume_state'),
    ('knowledge-k4-tamarin-fact-signature', 'consume_state'),
    ('knowledge-k4-tamarin-unbound-variable', 'fresh_value'),
]


@pytest.fixture(scope='module')
def admitted_case_cards():
    from sylph_tr.rag.card_index_admission import load_card_snapshot
    snapshot = load_card_snapshot(namespace='development', catalog_path=CATALOG,
        source_ledger=LEDGER, repository_root=ROOT)
    return {c['document_id']: c for c in snapshot.allowed_documents()
            if c['document_id'].startswith('knowledge-k4-')}


def case_inputs(cards, identifier, kind, *, blocked_family=False):
    from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
    from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
    from unit.test_layer1_outline import payload, proposal, response
    card = deepcopy(cards[identifier])
    environment, plan = local_task(kind)
    manifest = {'schema_version': 'sylph-tr.benchmark-rag-policy/1.0',
        'policy_version': 'synthetic-h7-public-case-boundary-fixture', 'family_aliases': {},
        'tasks': {'fixture': {'target_family_ids': [card['family_id'] if blocked_family else 'withheld-family']}},
        'documents': [{'document_id': identifier, 'kind': 'protocol_unit',
            'family_ids': [card['family_id']], 'source_ids': card['source_ids'],
            'content_sha256': canonical_sha256(card), 'derived_from': []}]}
    policy = resolve_benchmark_rag_policy('fixture', host_manifest=manifest)
    request = payload()
    # Layer1's current input contract requires English source text. Chinese
    # retrieval aliases stay on the card, outside the synthetic protocol source.
    query = 'Synthetic repair lookup: ' + ', '.join(
        anchor for anchor in card['knowledge']['retrieval_anchors'] if anchor.isascii()) + '.'
    request['natural_language'] += '\n' + query
    proposed = proposal()
    proposed['sections']['cryptography']['text'] = request['natural_language']
    proposed['sections']['cryptography']['quotes'].append(query)
    draft = build_outline(request, proposed)
    handoff = resolve_outline(draft, response(draft))['generation_input']['layer1_output']
    return card, environment, plan, manifest, policy, handoff


@pytest.mark.parametrize('identifier,kind', CASES)
def test_actual_case_local_action_does_not_resolve_source_conditions(admitted_case_cards, identifier, kind):
    card, environment, plan, _, _, _ = case_inputs(admitted_case_cards, identifier, kind)
    deps = dependency_context(environment, plan=plan, candidate_id='synthetic-h7-public-case',
        failed_step_id='Target', include_operation_bindings=True)
    result = knowledge_eligibility(card, environment, phase='repair', operator_ids=OPERATORS,
        dependency_context=deps)
    check = result['applicability']
    assert result['status'] == 'conditional'
    assert check['state'] == 'unknown' and check['reason'] == 'unresolved_source_conditions'
    assert len(check['premises']) == 1 and check['premises'][0]['state'] == 'ready'
    assert check['premises'][0]['bindings']['operation']['kind'] == kind
    assert len(check['unresolved_conditions']) == 6
    assert check['unresolved_conditions'] == card['knowledge']['unresolved_conditions']
    assert check['execution_authorized'] is False and check['proof_authority'] == 'none'


@pytest.mark.parametrize('identifier,kind', CASES)
def test_actual_case_is_excluded_from_initial_generation(admitted_case_cards, identifier, kind):
    card, environment, plan, _, _, _ = case_inputs(admitted_case_cards, identifier, kind)
    deps = dependency_context(environment, plan=plan, candidate_id='synthetic-h7-public-case',
        failed_step_id='Target', include_operation_bindings=True)
    result = knowledge_eligibility(card, environment, phase='initial', operator_ids=OPERATORS,
        dependency_context=deps)
    assert result['status'] == 'excluded'


@pytest.mark.parametrize('identifier,kind', CASES)
def test_actual_case_crosses_native_layer1_repair_boundary_with_unknowns(admitted_case_cards, identifier, kind):
    from sylph_tr.generation.search.retrieval_search import (
        prepare_retrieval_search_context, validate_retrieval_search_context)
    card, environment, plan, _, policy, handoff = case_inputs(admitted_case_cards, identifier, kind)
    context = prepare_retrieval_search_context(natural_language='synthetic unbound summary',
        candidate_id='synthetic-h7-public-case', phase='repair', failed_step_id='Target',
        rag_enabled=True, requirement_environment=environment, plan=plan,
        trusted_catalog=[card], benchmark_policy=policy, layer1_output=handoff)
    check = context['prompt_context']['knowledge_applicability'][identifier]
    assert check['state'] == 'unknown' and check['reason'] == 'unresolved_source_conditions'
    assert check['premises'][0]['state'] == 'ready'
    assert check['premises'][0]['bindings']['operation']['kind'] == kind
    assert len(check['unresolved_conditions']) == 6
    assert check['execution_authorized'] is False and check['proof_authority'] == 'none'
    validate_retrieval_search_context(context, benchmark_policy=policy)


@pytest.mark.parametrize('identifier,kind', CASES)
def test_case_from_the_withheld_protocol_family_is_not_delivered(admitted_case_cards, identifier, kind):
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context
    card, environment, plan, _, policy, handoff = case_inputs(admitted_case_cards, identifier, kind,
        blocked_family=True)
    context = prepare_retrieval_search_context(natural_language='synthetic unbound summary',
        candidate_id='synthetic-h7-public-case', phase='repair', failed_step_id='Target',
        rag_enabled=True, requirement_environment=environment, plan=plan,
        trusted_catalog=[card], benchmark_policy=policy, layer1_output=handoff)
    assert identifier not in context['prompt_context'].get('knowledge_applicability', {})
    assert identifier not in {row['document_id'] for row in
        context['prompt_context']['retrieved_cross_family_semantics']}
