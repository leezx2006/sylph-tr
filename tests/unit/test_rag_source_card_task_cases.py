"""Real pending source cards over explicit synthetic task inputs.

Removing current input binding, residual-condition conservatism, or native
conflict exclusion must fail these cases. Neither the fixtures nor their local
compiler observations are independent reviews or target-protocol proofs.
"""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.generation.planning.semantic_action_context import dependency_context
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from unit.test_rag_parameterized_premises import task, native_policy
from unit.test_semantic_action_plan import base_environment, SEMANTIC_ACTION_PLAN_VERSION

ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / 'knowledge_base/rag_cards/development/candidate-53-typed-premises-v1-20261001.json'
CASE_QUERIES = {
    'knowledge-jws-key-trust': 'JWS signature key origin public key.',
    'knowledge-tamarin-state-resources': 'Tamarin linear state consumption one-time resource.',
    'knowledge-dpop-proof-claims': 'DPoP proof claims htm htu jti.',
    'knowledge-tls13-certificate-verify': 'TLS 1.3 CertificateVerify transcript.',
    'knowledge-tls13-certverify-role-context': 'TLS 1.3 CertificateVerify client context server context.',
    'knowledge-jws-protected-signing-input': 'JWS protected header signing input payload.',
    'knowledge-jws-algorithm-acceptance': 'JWS alg algorithm validation policy.',
    'knowledge-tamarin-keypair-origin-state': 'Tamarin Pk Ltk public key.',
    'knowledge-dpop-issued-nonce-match': 'DPoP issued nonce match proof validation.',
    'knowledge-jws-json-string-comparison': 'JWS JOSE Header string comparison alg.',
}

# Expectations are hand specified, rather than computed from the card metadata.
POSITIVE_CASES = [
    ('knowledge-jws-key-trust', 3),
    ('knowledge-tamarin-state-resources', 1),
    ('knowledge-dpop-proof-claims', 3),
    ('knowledge-tls13-certificate-verify', 3),
    ('knowledge-tls13-certverify-role-context', 2),
    ('knowledge-jws-protected-signing-input', 2),
    ('knowledge-jws-algorithm-acceptance', 3),
    ('knowledge-tamarin-keypair-origin-state', 1),
    ('knowledge-dpop-issued-nonce-match', 2),
    ('knowledge-jws-json-string-comparison', 2),
]
NEGATIVE_CASES = [
    ('knowledge-jws-key-trust', 'untrusted_key', 'conflict', 'excluded'),
    ('knowledge-tamarin-state-resources', 'persistent_state', 'conflict', 'excluded'),
    ('knowledge-dpop-proof-claims', 'missing_message', 'unknown', 'conditional'),
    ('knowledge-tls13-certificate-verify', 'missing_message', 'unknown', 'conditional'),
    ('knowledge-tls13-certverify-role-context', 'wrong_key_kind', 'conflict', 'excluded'),
    ('knowledge-jws-protected-signing-input', 'wrong_key_kind', 'conflict', 'excluded'),
    ('knowledge-jws-algorithm-acceptance', 'missing_message', 'unknown', 'conditional'),
    ('knowledge-tamarin-keypair-origin-state', 'wrong_key_kind', 'conflict', 'excluded'),
    ('knowledge-dpop-issued-nonce-match', 'missing_left', 'unknown', 'conditional'),
    ('knowledge-jws-json-string-comparison', 'missing_left', 'unknown', 'conditional'),
    ('knowledge-tamarin-state-resources', 'missing_state', 'unknown', 'conditional'),
]


def source_card(document_id):
    documents = json.loads(CATALOG.read_text(encoding='utf-8'))['documents']
    return deepcopy(next(row for row in documents if row['document_id'] == document_id))


def source_task(document_id, variant='available'):
    if document_id in {'knowledge-jws-key-trust', 'knowledge-dpop-proof-claims',
                       'knowledge-tls13-certificate-verify', 'knowledge-jws-algorithm-acceptance'}:
        return task('network' if variant == 'untrusted_key' else 'registered',
                    message_initial=variant != 'missing_message')
    env = base_environment()
    env['security_goals'] = []
    role = 'Alice'
    if document_id in {'knowledge-tls13-certverify-role-context', 'knowledge-jws-protected-signing-input'}:
        env['roles'][0]['initial_values'] = ['auth_transcript']
        operation = {'kind': 'sign_registered', 'key_ref': 'alice_pk' if variant == 'wrong_key_kind' else 'alice_sk',
                     'message_ref': 'auth_transcript', 'output_ref': 'alice_signature'}
    elif document_id == 'knowledge-tamarin-keypair-origin-state':
        env['values'].append({'id': 'derived_alice_pk',
                              'type': {'kind': 'VerificationKey', 'owner': 'Alice', 'key_ref': 'alice_sk'},
                              'creator': None, 'public': False})
        operation = {'kind': 'derive_public_key', 'key_ref': 'alice_pk' if variant == 'wrong_key_kind' else 'alice_sk',
                     'output_ref': 'derived_alice_pk'}
    elif document_id == 'knowledge-tamarin-state-resources':
        role = 'Bob'
        env['states'][0].update(initial=variant != 'missing_state',
                                persistent=variant == 'persistent_state', fields=['bob_id'])
        operation = {'kind': 'consume_state', 'state_id': 'PendingChallenge'}
    elif document_id in {'knowledge-dpop-issued-nonce-match', 'knowledge-jws-json-string-comparison'}:
        role = 'Bob'
        operation = {'kind': 'compare_bound_field',
                     'left_ref': 'auth_transcript' if variant == 'missing_left' else 'alice_id',
                     'right_ref': 'bob_id'}
    else:
        raise AssertionError(f'unrecognized source-card fixture: {document_id}')
    plan = {'schema_version': SEMANTIC_ACTION_PLAN_VERSION, 'protocol_id': env['protocol_id'],
            'steps': [{'step_id': 'Target', 'role': role, 'operations': [operation, {'kind': 'terminate'}]}]}
    return env, plan


def source_handoff(document_id):
    """Build an explicitly synthetic, source-bound confirmation; no real reviewer."""
    from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
    from unit.test_layer1_outline import payload, proposal, response
    request = payload()
    request['natural_language'] += '\n' + CASE_QUERIES[document_id]
    proposed = proposal()
    proposed['sections']['cryptography']['text'] = request['natural_language']
    proposed['sections']['cryptography']['quotes'].append(CASE_QUERIES[document_id])
    draft = build_outline(request, proposed)
    return resolve_outline(draft, response(draft))['generation_input']['layer1_output']


def source_decision(document_id, variant='available'):
    value = source_card(document_id)
    env, plan = source_task(document_id, variant)
    deps = dependency_context(env, plan=plan, candidate_id='synthetic-source-case',
                              failed_step_id='Target', include_operation_bindings=True)
    decision = knowledge_eligibility(value, env, phase='repair',
        operator_ids=['verify_signature', 'sign', 'check_equality', 'consume_state', 'derive_public_key',
                      'create_state', 'load_state', 'bind_identity', 'bind_context', 'send',
                      'construct_transcript', 'reconstruct_transcript', 'terminate'],
        dependency_context=deps)
    return value, env, plan, deps, decision


@pytest.mark.parametrize('document_id,premise_count', POSITIVE_CASES)
def test_actual_source_card_checks_local_inputs_without_certifying_unmodeled_conditions(document_id, premise_count):
    value, _, _, deps, decision = source_decision(document_id)
    assert deps['candidate_status'] == 'complete_locally_checked'
    assert decision['status'] == 'conditional'
    check = decision['applicability']
    assert check['state'] == 'unknown' and check['reason'] == 'unresolved_source_conditions'
    assert len(check['premises']) == premise_count
    assert all(row['state'] == 'ready' for row in check['premises'])
    assert check['unresolved_conditions'] == value['knowledge']['unresolved_conditions']
    assert check['execution_authorized'] is False


@pytest.mark.parametrize('document_id,variant,state,status', NEGATIVE_CASES)
def test_actual_source_card_cannot_promote_a_missing_input_or_known_conflict(document_id, variant, state, status):
    _, _, _, _, decision = source_decision(document_id, variant)
    assert decision['status'] == status
    assert decision['applicability']['state'] == state
    assert decision['applicability']['execution_authorized'] is False


@pytest.mark.parametrize('document_id,premise_count', POSITIVE_CASES)
def test_native_six_module_delivery_of_actual_source_card_retains_unknown_and_source_limits(document_id, premise_count):
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
    value = source_card(document_id)
    env, plan = source_task(document_id)
    policy = native_policy(value)
    context = prepare_retrieval_search_context(natural_language=document_id.removeprefix('knowledge-').replace('-', ' '),
        candidate_id='synthetic-source-case', phase='repair', failed_step_id='Target', rag_enabled=True,
        requirement_environment=env, plan=plan, trusted_catalog=[value], benchmark_policy=policy,
        layer1_output=source_handoff(document_id))
    check = context['prompt_context']['knowledge_applicability'][document_id]
    assert check['state'] == 'unknown' and check['reason'] == 'unresolved_source_conditions'
    assert len(check['premises']) == premise_count
    assert all(row['state'] == 'ready' for row in check['premises'])
    assert check['unresolved_conditions'] == value['knowledge']['unresolved_conditions']
    assert check['execution_authorized'] is False
    validate_retrieval_search_context(context, benchmark_policy=policy)


def test_native_current_source_card_key_conflict_is_excluded_before_model_delivery():
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
    from unit.test_layer1_retrieval import bundle
    value = source_card('knowledge-jws-key-trust')
    env, plan = source_task(value['document_id'], 'untrusted_key')
    policy = native_policy(value)
    context = prepare_retrieval_search_context(natural_language='signature key authenticated origin',
        candidate_id='synthetic-source-case', phase='repair', failed_step_id='Target', rag_enabled=True,
        requirement_environment=env, plan=plan, trusted_catalog=[value], benchmark_policy=policy,
        layer1_output=bundle())
    assert context['ranking']['compatibility'][value['document_id']]['applicability']['state'] == 'conflict'
    assert context['prompt_context']['retrieved_cross_family_semantics'] == []
    assert value['document_id'] not in context['prompt_context']['knowledge_applicability']
    validate_retrieval_search_context(context, benchmark_policy=policy)


@pytest.mark.parametrize('strategy', ['B', 'C'])
def test_native_module_query_strategies_preserve_actual_dpop_source_card_limits(strategy):
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
    identifier = 'knowledge-dpop-proof-claims'
    value = source_card(identifier)
    env, plan = source_task(identifier)
    policy = native_policy(value)
    context = prepare_retrieval_search_context(natural_language='unbound summary',
        candidate_id='synthetic-source-case', phase='repair', failed_step_id='Target', rag_enabled=True,
        requirement_environment=env, plan=plan, trusted_catalog=[value], benchmark_policy=policy,
        layer1_output=source_handoff(identifier), layer1_query_strategy=strategy)
    check = context['prompt_context']['knowledge_applicability'][identifier]
    assert check['state'] == 'unknown' and len(check['premises']) == 3
    assert all(row['state'] == 'ready' for row in check['premises'])
    assert check['execution_authorized'] is False
    validate_retrieval_search_context(context, benchmark_policy=policy)


@pytest.mark.parametrize('identifier', ['knowledge-dpop-proof-claims', 'knowledge-tls13-certificate-verify'])
def test_unbound_summary_cannot_inject_a_protocol_missing_from_confirmed_six_modules(identifier):
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
    from unit.test_layer1_retrieval import bundle
    value = source_card(identifier)
    env, plan = source_task(identifier)
    policy = native_policy(value)
    context = prepare_retrieval_search_context(natural_language=CASE_QUERIES[identifier],
        candidate_id='synthetic-source-case', phase='repair', failed_step_id='Target', rag_enabled=True,
        requirement_environment=env, plan=plan, trusted_catalog=[value], benchmark_policy=policy,
        layer1_output=bundle())
    assert context['ranking']['compatibility'][identifier]['reason'] == 'retrieval_anchor_absent'
    assert identifier not in context['prompt_context']['knowledge_applicability']
    validate_retrieval_search_context(context, benchmark_policy=policy)
