"""Applicable knowledge needs local witnesses, not similarity or future outputs."""
from copy import deepcopy
import importlib
import importlib.util

import pytest

from sylph_tr.hashing import canonical_sha256
from unit.test_rag_sketch_integration import snapshot, retrieve


def api():
    name = 'sylph_tr.rag.applicability'
    assert importlib.util.find_spec(name), 'four-state applicability is missing'
    return importlib.import_module(name)


def environment():
    return {'roles': [{'id': 'Alice', 'initial_values': ['m', 'n']}],
        'values': [{'id': ref, 'public': False, 'type': {'kind': kind}} for ref, kind in
                   [('m', 'Payload'), ('n', 'Nonce'), ('t', 'Transcript'), ('evidence', 'Verified')]],
        'keys': [{'id': 'pk', 'owner': 'Bob', 'kind': 'verification_public'}], 'states': [],
        'semantic_relations': {'transcripts': {'t': ['m', 'n']}}}


def requirement(ref):
    return {'kind': 'value', 'role': 'Alice', 'ref': ref}


@pytest.mark.parametrize('ref,permission,state', [('m', False, 'ready'), ('t', True, 'needs_dependency'),
                                                 ('t', False, 'unknown'), ('evidence', True, 'unknown')])
def test_four_state_decision_uses_current_values_and_authorized_producers(ref, permission, state):
    result = api().assess_applicability([requirement(ref)], environment=environment(),
                                      allow_dependency_completion=permission)
    assert result['state'] == state
    assert result['execution_authorized'] is False
    if state == 'needs_dependency':
        assert result['dependency_witnesses'][0]['operator'] == 'construct_transcript'
        assert result['dependency_witnesses'][0]['inputs'] == ['m', 'n']


def test_unknown_trust_is_not_a_known_conflict_or_a_constructible_dependency():
    req = {'kind': 'key', 'ref': 'pk', 'property': 'trust_source', 'equals': 'registered'}
    env = environment()
    assert api().assess_applicability([req], environment=env, allow_dependency_completion=True)['state'] == 'unknown'
    env['keys'][0]['trust_source'] = 'untrusted'
    assert api().assess_applicability([req], environment=env)['state'] == 'conflict'


def test_cycle_in_declared_transcripts_cannot_supply_its_own_premise():
    env = environment(); env['semantic_relations']['transcripts']['t'] = ['t', 'n']
    assert api().assess_applicability([requirement('t')], environment=env,
                                    allow_dependency_completion=True)['state'] == 'unknown'


def test_dependency_witness_cannot_violate_the_atomic_operator_input_contract():
    env = environment(); env['semantic_relations']['transcripts']['t'] = ['m']
    assert api().assess_applicability([requirement('t')], environment=env,
                                    allow_dependency_completion=True)['state'] == 'unknown'


def test_candidate_frontier_does_not_borrow_future_output_or_initial_value_after_scope_loss():
    deps = {'candidate_status': 'failed_candidate', 'failed_step_id': 'target',
        'operation_frontiers': [{'step_id': 'target', 'role': 'Alice', 'operation_index': 0,
                                'checked': False, 'before_scope': ['n'], 'before_states': {}},
                               {'step_id': 'future', 'role': 'Alice', 'operation_index': 0,
                                'checked': True, 'before_scope': ['m', 't'], 'after_scope': ['m', 't']}]}
    result = api().assess_applicability([requirement('m')], environment=environment(), dependency_context=deps)
    assert result['state'] == 'unknown'


def test_ranking_excludes_a_contradictory_contract_but_keeps_unknown_as_advice():
    rows, manifest = snapshot()
    rows[1]['knowledge']['requirements'] = [
        {'kind': 'key', 'ref': 'pk', 'property': 'trust_source', 'equals': 'registered'}]
    manifest['documents'][1]['content_sha256'] = canonical_sha256(rows[1])
    env = environment(); env['keys'][0]['trust_source'] = 'untrusted'
    result = retrieve('signature', rows, manifest, requirement_environment=env)
    assert 'fragment' not in result['ranking']['collections']['units']['ordered_ids']
    assert result['ranking']['compatibility']['fragment']['applicability']['state'] == 'conflict'
    del env['keys'][0]['trust_source']
    result = retrieve('signature', rows, manifest, requirement_environment=env)
    assert 'fragment' in result['ranking']['collections']['units']['ordered_ids']
    assert result['ranking']['compatibility']['fragment']['applicability']['state'] == 'unknown'


def test_incomplete_legacy_key_metadata_is_not_misclassified_as_conflicting():
    rows, manifest = snapshot()
    rows[1]['knowledge']['assumptions'] = {'key_kind': 'verification_public', 'trust_source': 'registered'}
    manifest['documents'][1]['content_sha256'] = canonical_sha256(rows[1])
    result = retrieve('signature', rows, manifest, requirement_environment=environment())
    assert 'fragment' in result['ranking']['collections']['units']['ordered_ids']
    assert result['ranking']['compatibility']['fragment']['applicability']['state'] == 'unknown'


def test_selected_advice_delivers_its_applicability_to_the_model():
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
    from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
    rows, manifest = snapshot()
    context = prepare_retrieval_search_context(natural_language='signature', candidate_id='c',
        phase='initial', rag_enabled=True, trusted_catalog=rows,
        benchmark_policy=resolve_benchmark_rag_policy('test', host_manifest=manifest))
    assert 'knowledge_applicability' in context['prompt_context'], 'premise decisions must reach the generator'
    assert context['prompt_context']['knowledge_applicability']['fragment']['state'] == 'unknown'
    validate_retrieval_search_context(context, benchmark_policy=resolve_benchmark_rag_policy('test', host_manifest=manifest))
