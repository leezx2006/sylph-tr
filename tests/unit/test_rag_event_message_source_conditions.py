"""Actual pending source text; host tasks/policies are explicit synthetic fixtures.

Catch missing declaration binding, wrong actor/kind admission, future/multiple
operation guessing, lost source pins and receipt edits. No human review or proof.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from sylph_tr.generation.planning.semantic_action_context import dependency_context
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from unit.test_rag_host_checked_source_cases import local_task
from unit.test_rag_parameterized_premises import task, native_policy
from unit.test_semantic_action_plan import dh_secret_fixture

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / 'knowledge_base/rag_cards/development/candidate-56-source-conditions-v1-20261002.json'
VERSION = 'sylph-tr.public-knowledge/1.4'
BRANCHES = {
    'secret': ('knowledge-tamarin-secrecy-action', 'emit_secret',
        {1: 'secret_event_local_scope', 2: 'secret_session_key_guards'}),
    'commit': ('knowledge-tamarin-authentication-event-role-tuple', 'emit_commit',
        {1: 'commit_declared_verification_guards'}),
    'receive': ('knowledge-tamarin-untrusted-network-io', 'receive_message',
        {1: 'receive_declared_sent_message'}),
}


def source_card(branch):
    identity, kind, checks = BRANCHES[branch]
    card = deepcopy(next(c for c in json.loads(BASE.read_text(encoding='utf-8'))['documents']
        if c['document_id'] == identity))
    metadata = card['knowledge']
    metadata['schema_version'] = VERSION
    metadata['requirements'] = [{'kind': 'host_operation', 'operation_kinds': [kind], 'checked': True}]
    records, unresolved = [], []
    for field in ('preconditions', 'negative_conditions', 'abstractions'):
        for index, text in enumerate(metadata[field]):
            check = {'kind': checks[index]} if field == 'preconditions' and index in checks else None
            records.append({'field_path': f'{field}[{index}]',
                'condition_sha256': hashlib.sha256(text.encode('utf-8')).hexdigest(), 'check': check})
            if check is None and text not in unresolved:
                unresolved.append(text)
    metadata['source_condition_checks'] = records
    metadata['unresolved_conditions'] = unresolved
    return card


def host_task(branch):
    if branch != 'commit':
        return local_task(BRANCHES[branch][1])
    env, plan = task()
    env['security_goals'] = []
    env['events'][1].update(arguments=['auth_transcript'], emitter_roles=['Bob'])
    plan['steps'][0]['operations'].insert(1, {'kind': 'emit_commit', 'event_id': 'BobCommit'})
    return env, plan


def evaluate(branch, *, environment=None, plan=None, deps=None, card=None, step='Target'):
    if environment is None:
        environment, plan = host_task(branch)
    if deps is None:
        deps = dependency_context(environment, plan=plan, candidate_id='synthetic-h9-source-conditions',
            failed_step_id=step, max_chars=40000, include_operation_bindings=True, include_declaration_bindings=True)
    return knowledge_eligibility(card or source_card(branch), environment, phase='repair',
        operator_ids=['emit_secret', 'emit_commit', 'emit_running', 'bind_identity', 'receive', 'send'],
        dependency_context=deps)


@pytest.mark.parametrize('branch,states,ref', [
    ('secret', ['unknown', 'ready', 'ready', 'unknown', 'unknown', 'unknown', 'unknown'], 'LocalSecret'),
    ('commit', ['unknown', 'ready', 'unknown', 'unknown', 'unknown'], 'BobCommit'),
    ('receive', ['unknown', 'ready', 'unknown', 'unknown', 'unknown'], 'ChallengeMessage'),
])
def test_current_unique_declaration_discharges_only_matching_host_conditions(branch, states, ref):
    result = evaluate(branch)
    check = result['applicability']
    conditions = check['source_conditions']['conditions']
    assert [row['state'] for row in conditions] == states
    assert conditions[1]['bindings']['declaration']['resolved_id'] == ref
    assert conditions[1]['bindings']['declaration']['step_id'] == 'Target'
    assert result['status'] == 'conditional' and check['state'] == 'unknown'
    assert check['execution_authorized'] is False and check['proof_authority'] == 'none'
    assert check['source_conditions']['proof_authority'] == 'none'


def test_declaration_projection_is_opt_in_and_preserves_legacy_input_projection():
    env, plan = host_task('receive')
    old = dependency_context(env, plan=plan, candidate_id='x', failed_step_id='Target',
        include_operation_bindings=True)
    new = dependency_context(env, plan=plan, candidate_id='x', failed_step_id='Target',
        include_operation_bindings=True, include_declaration_bindings=True)
    assert old['schema_version'] == 'sylph-tr.semantic-dependency-context/1.1'
    assert 'message_id' not in old['operation_frontiers'][0]['public_operation_bindings']
    assert new['schema_version'] == 'sylph-tr.semantic-dependency-context/1.2'
    assert new['operation_frontiers'][0]['public_operation_bindings']['message_id'] == 'ChallengeMessage'
    assert 'security_goals' not in new and 'output_ref' not in new['operation_frontiers'][0]['public_operation_bindings']
    assert evaluate('receive', environment=env, plan=plan, deps=old)['applicability'][
        'source_conditions']['conditions'][1]['state'] == 'unknown'


@pytest.mark.parametrize('kwargs', [
    {'include_declaration_bindings': True},
    {'include_operation_bindings': True, 'include_declaration_bindings': 1},
])
def test_invalid_declaration_projection_switch_cannot_create_a_partial_new_contract(kwargs):
    env, plan = host_task('receive')
    with pytest.raises(ValueError): dependency_context(env, plan=plan, candidate_id='x', **kwargs)


@pytest.mark.parametrize('change', ['role', 'kind'])
def test_explicit_event_contradiction_excludes_card_instead_of_promoting_unknown(change):
    env, plan = host_task('secret')
    if change == 'role': env['events'][-1]['emitter_roles'] = ['Alice']
    else: env['events'][-1]['kind'] = 'running'
    result = evaluate('secret', environment=env, plan=plan)
    assert result['applicability']['source_conditions']['conditions'][1]['state'] == 'conflict'
    assert result['status'] == 'excluded' and result['applicability']['state'] == 'conflict'


def test_current_receiver_contradiction_excludes_network_advice():
    env, plan = host_task('receive')
    plan['steps'][-1]['role'] = 'Bob'
    result = evaluate('receive', environment=env, plan=plan)
    assert result['applicability']['source_conditions']['conditions'][1]['state'] == 'conflict'
    assert result['status'] == 'excluded'


def test_unsent_message_and_missing_event_argument_stay_unknown():
    env, plan = local_task('receive_message', 'unsent')
    assert evaluate('receive', environment=env, plan=plan)['applicability'][
        'source_conditions']['conditions'][1]['state'] == 'unknown'
    env, plan = host_task('secret')
    env['roles'][1]['initial_values'] = []
    assert evaluate('secret', environment=env, plan=plan)['applicability'][
        'source_conditions']['conditions'][1]['state'] == 'unknown'


def test_secret_session_key_check_reuses_real_compiler_confirmation_and_peer_share_gate():
    for authenticated, wanted in [(False, 'unknown'), (True, 'ready')]:
        env, plan = dh_secret_fixture(authenticate_peer_share=authenticated)
        env['security_goals'] = []
        result = evaluate('secret', environment=env, plan=plan, step='AliceAccept')
        conditions = result['applicability']['source_conditions']['conditions']
        assert conditions[1]['state'] == 'ready'
        assert conditions[2]['state'] == wanted
        assert result['applicability']['state'] == 'unknown'
    env, plan = dh_secret_fixture(authenticate_peer_share=True)
    env['security_goals'] = []
    plan['steps'][-1]['operations'] = [op for op in plan['steps'][-1]['operations'] if op['kind'] != 'confirm_session_key']
    assert evaluate('secret', environment=env, plan=plan, step='AliceAccept')['applicability'][
        'source_conditions']['conditions'][2]['state'] == 'unknown'


def test_commit_cannot_borrow_future_verification_evidence():
    env, plan = host_task('commit')
    operations = plan['steps'][0]['operations']
    operations[0], operations[1] = operations[1], operations[0]
    result = evaluate('commit', environment=env, plan=plan)
    assert result['applicability']['source_conditions']['conditions'][1]['state'] == 'unknown'


@pytest.mark.parametrize('change', ['stale', 'omitted', 'missing', 'duplicate', 'other_failure'])
def test_missing_ambiguous_or_stale_current_bindings_cannot_guess_a_declaration(change):
    env, plan = host_task('secret')
    if change == 'duplicate': plan['steps'][-1]['operations'].insert(1, {'kind': 'emit_secret', 'event_id': 'LocalSecret'})
    if change == 'other_failure': plan['steps'][-1]['operations'].insert(0, {'kind': 'receive_message', 'message_id': 'AuthenticationMessage'})
    deps = dependency_context(env, plan=plan, candidate_id='x', failed_step_id='Target',
        include_operation_bindings=True, include_declaration_bindings=True)
    if change == 'stale': env['events'][-1]['arguments'] = ['bob_id']
    if change == 'omitted': deps['omissions']['ranges']['operation_frontiers'] = {'start_inclusive': 1, 'end_exclusive': 2}
    if change == 'missing': deps['operation_frontiers'][0]['public_operation_bindings'].pop('event_id')
    result = evaluate('secret', environment=env, plan=plan, deps=deps)
    assert result['applicability']['source_conditions']['conditions'][1]['state'] == 'unknown'


@pytest.mark.parametrize('version', ['1.2', '1.3'])
def test_new_source_predicate_cannot_be_smuggled_into_an_old_metadata_version(version):
    card = source_card('secret'); card['knowledge']['schema_version'] = 'sylph-tr.public-knowledge/' + version
    with pytest.raises(ValueError): evaluate('secret', card=card)


def test_changed_source_meaning_cannot_reuse_a_predicate_even_with_a_new_text_digest():
    card = source_card('receive')
    card['knowledge']['preconditions'][1] = 'Receiving a message authenticates its sender.'
    card['knowledge']['source_condition_checks'][1]['condition_sha256'] = hashlib.sha256(
        card['knowledge']['preconditions'][1].encode('utf-8')).hexdigest()
    with pytest.raises(ValueError, match='source.condition'): evaluate('receive', card=card)


@pytest.mark.parametrize('strategy', ['A', 'B', 'C'])
@pytest.mark.parametrize('branch,query', [('secret', 'Tamarin secrecy Secret event'),
    ('commit', 'Tamarin Commit Running actor identity'), ('receive', 'Tamarin In Out untrusted network')])
def test_native_six_module_delivery_retains_scoped_checks_and_detects_receipt_edits(strategy, branch, query):
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
    env, plan = host_task(branch); card = source_card(branch); policy = native_policy(card)
    context = prepare_retrieval_search_context(natural_language=query, candidate_id='synthetic-h9-source-conditions',
        phase='repair', failed_step_id='Target', rag_enabled=True, requirement_environment=env, plan=plan,
        trusted_catalog=[card], benchmark_policy=policy, layer1_output=native_handoff(branch), layer1_query_strategy=strategy)
    check = context['prompt_context']['knowledge_applicability'][card['document_id']]
    assert check['source_conditions']['conditions'][1]['state'] == 'ready'
    assert check['state'] == 'unknown' and check['execution_authorized'] is False
    validate_retrieval_search_context(context, benchmark_policy=policy)
    tampered = deepcopy(context)
    tampered['prompt_context']['knowledge_applicability'][card['document_id']]['source_conditions']['conditions'][0]['state'] = 'ready'
    with pytest.raises(ValueError): validate_retrieval_search_context(tampered, benchmark_policy=policy)


def native_handoff(branch):
    from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
    from unit.test_layer1_outline import payload, proposal, response
    query = {'secret': 'Synthetic reference lookup: Tamarin Secret secrecy event emission.',
        'commit': 'Synthetic reference lookup: Tamarin Commit Running event guards.',
        'receive': 'Synthetic reference lookup: Tamarin In Out untrusted network receive.'}[branch]
    request, proposed = payload(), proposal()
    request['natural_language'] += '\n' + query
    proposed['sections']['cryptography']['text'] = request['natural_language']
    proposed['sections']['cryptography']['quotes'].append(query)
    draft = build_outline(request, proposed)
    return resolve_outline(draft, response(draft))['generation_input']['layer1_output']


def test_cached_snapshot_revalidates_new_declaration_source_pins():
    from sylph_tr.rag.card_index_admission import CardSnapshot
    snapshot = CardSnapshot({'documents': [source_card('secret')]}, None, 'development-fixture')
    snapshot.allowed_documents()
    snapshot.documents[0]['knowledge']['source_condition_checks'][1]['condition_sha256'] = '0' * 64
    with pytest.raises(ValueError, match='source.condition'): snapshot.allowed_documents()


@pytest.mark.parametrize('bindings', [None, [], 'untrusted'])
def test_malformed_current_binding_is_unknown_and_cannot_crash_or_authorize_advice(bindings):
    env, plan = host_task('secret')
    deps = dependency_context(env, plan=plan, candidate_id='x', failed_step_id='Target',
        include_operation_bindings=True, include_declaration_bindings=True)
    deps['operation_frontiers'][0]['public_operation_bindings'] = bindings
    result = evaluate('secret', environment=env, plan=plan, deps=deps)
    assert result['applicability']['source_conditions']['conditions'][1]['state'] == 'unknown'


@pytest.mark.parametrize('mode', ['disabled', 'atomic_only', 'forbidden'])
def test_disabled_or_isolated_cards_do_not_enable_declaration_projection(mode):
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context
    env, plan = host_task('secret'); card = source_card('secret'); policy = native_policy(card)
    if mode == 'forbidden': policy = policy.adding_exclusions((card['family_id'],))
    context = prepare_retrieval_search_context(natural_language='Synthetic Secret lookup',
        candidate_id='x', phase='repair', failed_step_id='Target', rag_enabled=mode != 'disabled',
        atomic_only=mode == 'atomic_only', requirement_environment=env, plan=plan,
        trusted_catalog=[card], benchmark_policy=policy, layer1_output=native_handoff('secret'))
    deps = context['prompt_context']['dependency_context']
    assert deps['schema_version'] == 'sylph-tr.semantic-dependency-context/1.0'
    assert all('public_operation_bindings' not in row for row in deps['operation_frontiers'])
    assert card['document_id'] not in context['prompt_context'].get('knowledge_applicability', {})
