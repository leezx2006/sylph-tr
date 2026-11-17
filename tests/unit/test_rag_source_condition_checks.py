"""Real pending JWS text plus explicitly synthetic host tasks and reviews.

The checks must fail if key identification authenticates origin, another step
rescues an unknown key, a source-text change reuses a binding, or receipts trust
an edited assessment. No fixture supplies independent review or target proof.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.planning.semantic_action_context import dependency_context, public_requirement_environment
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from unit.test_rag_parameterized_premises import task, native_policy

ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / 'knowledge_base/rag_cards/development/candidate-56-local-repair-cases-v1-20261001.json'
VERSION = 'sylph-tr.public-knowledge/1.3'


def source_card():
    value = deepcopy(json.loads(CATALOG.read_text(encoding='utf-8'))['documents'][0])
    assert value['document_id'] == 'knowledge-jws-key-trust'
    metadata = value['knowledge']
    metadata['schema_version'] = VERSION
    records = []
    for field in ('preconditions', 'negative_conditions', 'abstractions'):
        for index, text in enumerate(metadata[field]):
            records.append({'field_path': f'{field}[{index}]',
                'condition_sha256': hashlib.sha256(text.encode('utf-8')).hexdigest(),
                'check': {'kind': 'verification_key_identified'} if field == 'preconditions' and index == 0 else None})
    metadata['source_condition_checks'] = records
    metadata['unresolved_conditions'] = metadata['unresolved_conditions'][1:]
    return value


def evaluate(value=None, environment=None, plan=None, dependencies=None):
    if environment is None:
        environment, plan = task()
    if dependencies is None:
        dependencies = dependency_context(environment, plan=plan, candidate_id='synthetic-h8-condition',
            failed_step_id='Target', include_operation_bindings=True)
    return knowledge_eligibility(value or source_card(), environment, phase='repair',
        operator_ids=['verify_signature', 'check_equality'], dependency_context=dependencies)


def test_identified_current_key_discharges_only_identification_and_keeps_origin_unknown():
    result = evaluate()
    check = result['applicability']
    conditions = check['source_conditions']['conditions']
    assert result['status'] == 'conditional' and check['state'] == 'unknown'
    assert [row['state'] for row in conditions] == ['ready', 'unknown', 'unknown', 'unknown', 'unknown']
    assert conditions[0]['field_path'] == 'preconditions[0]'
    assert conditions[0]['bindings']['key']['resolved_id'] == 'alice_pk'
    assert conditions[0]['bindings']['key']['step_id'] == 'Target'
    assert conditions[0]['bindings']['key']['role'] == 'Bob'
    assert conditions[1]['reason'] == 'source_condition_not_host_encoded'
    assert len(check['unresolved_conditions']) == 4
    assert check['execution_authorized'] is False and check['proof_authority'] == 'none'
    assert check['source_conditions']['execution_authorized'] is False


def test_missing_current_key_restores_identification_to_unknown_without_guessing_another_key():
    env, plan = task()
    plan['steps'][0]['operations'][0]['key_ref'] = 'not_declared'
    plan['steps'].append({'step_id': 'Future', 'role': 'Bob', 'operations': [
        {'kind': 'verify_registered_signature', 'key_ref': 'alice_pk', 'message_ref': 'auth_transcript',
            'signature_ref': 'alice_signature', 'output_ref': 'verified_auth'}]})
    check = evaluate(environment=env, plan=plan)['applicability']
    condition = check['source_conditions']['conditions'][0]
    assert condition['state'] == 'unknown' and condition['bindings'] == {}
    assert len(check['unresolved_conditions']) == 5


def test_stale_environment_cannot_reuse_a_key_identification_witness():
    env, plan = task()
    deps = dependency_context(env, plan=plan, candidate_id='synthetic-h8-condition',
        failed_step_id='Target', include_operation_bindings=True)
    env['keys'][1]['trust_source'] = 'network'
    check = evaluate(environment=env, plan=plan, dependencies=deps)['applicability']
    assert check['source_conditions']['conditions'][0]['state'] == 'unknown'
    assert check['source_conditions']['conditions'][0]['bindings'] == {}
    # A stale frontier supplies no current object binding, so it is unknown.
    assert check['state'] == 'unknown'


def test_current_network_key_is_identified_but_cannot_override_a_trust_conflict():
    env, plan = task(trust='network')
    check = evaluate(environment=env, plan=plan)['applicability']
    assert check['source_conditions']['conditions'][0]['state'] == 'ready'
    assert check['source_conditions']['conditions'][1]['state'] == 'unknown'
    assert check['state'] == 'conflict' and check['execution_authorized'] is False


def test_duplicate_public_object_id_cannot_identify_a_unique_key():
    env, plan = task()
    deps = dependency_context(env, plan=plan, candidate_id='synthetic-h8-condition',
        failed_step_id='Target', include_operation_bindings=True)
    public = public_requirement_environment(env)
    public['keys'].append(deepcopy(public['keys'][1]))
    deps['declared_public_requirement_sha256'] = canonical_sha256(public)
    result = evaluate(environment=public, plan=plan, dependencies=deps)
    assert result['applicability']['source_conditions']['conditions'][0]['state'] == 'unknown'


@pytest.mark.parametrize('change', ['hash', 'missing', 'duplicate', 'extra', 'kind', 'origin', 'negative', 'unresolved'])
def test_changed_or_incomplete_source_binding_is_rejected(change):
    value = source_card()
    metadata = value['knowledge']
    records = metadata['source_condition_checks']
    if change == 'hash': records[0]['condition_sha256'] = '0' * 64
    elif change == 'missing': records.pop()
    elif change == 'duplicate': records.append(deepcopy(records[0]))
    elif change == 'extra': records[0]['reviewed'] = True
    elif change == 'kind': records[0]['check']['kind'] = 'authenticated_key_origin'
    elif change == 'origin':
        records[0]['check'] = None
        records[1]['check'] = {'kind': 'verification_key_identified'}
    elif change == 'negative':
        records[0]['check'] = None
        records[2]['check'] = {'kind': 'verification_key_identified'}
    elif change == 'unresolved': metadata['unresolved_conditions'] = []
    with pytest.raises(ValueError, match='source.condition'):
        evaluate(value)


@pytest.mark.parametrize('version', ['1.0', '1.1', '1.2'])
def test_older_metadata_version_cannot_silently_accept_source_checks(version):
    value = source_card()
    value['knowledge']['schema_version'] = 'sylph-tr.public-knowledge/' + version
    with pytest.raises(ValueError): evaluate(value)


@pytest.mark.parametrize('strategy', ['A', 'B', 'C'])
def test_six_module_delivery_retains_the_condition_witness_and_unknown_limits(strategy):
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
    from unit.test_layer1_retrieval import bundle
    env, plan = task()
    value = source_card()
    policy = native_policy(value)
    context = prepare_retrieval_search_context(natural_language='signature public key origin',
        candidate_id='synthetic-h8-condition', phase='repair', failed_step_id='Target', rag_enabled=True,
        requirement_environment=env, plan=plan, trusted_catalog=[value], benchmark_policy=policy,
        layer1_output=bundle(), layer1_query_strategy=strategy)
    check = context['prompt_context']['knowledge_applicability'][value['document_id']]
    assert [item['state'] for item in check['source_conditions']['conditions']] == [
        'ready', 'unknown', 'unknown', 'unknown', 'unknown']
    assert check['state'] == 'unknown' and check['execution_authorized'] is False
    validate_retrieval_search_context(context, benchmark_policy=policy)
    tampered = deepcopy(context)
    tampered['prompt_context']['knowledge_applicability'][value['document_id']]['source_conditions'][
        'conditions'][1]['state'] = 'ready'
    with pytest.raises(ValueError): validate_retrieval_search_context(tampered, benchmark_policy=policy)


def test_source_check_semantics_require_new_claim_review_not_an_old_review_digest():
    from sylph_tr.rag.knowledge_claim_review import card_claims
    claims = card_claims(source_card())
    assert any(item['field_path'] == '/knowledge/source_condition_checks/0/check/kind'
        and item['text'] == 'verification_key_identified' for item in claims)


def test_cached_snapshot_revalidates_source_condition_pins_before_returning_cards():
    from sylph_tr.rag.card_index_admission import CardSnapshot
    snapshot = CardSnapshot({'documents': [source_card()]}, None, 'development-only-ledger')
    snapshot.allowed_documents()
    snapshot.documents[0]['knowledge']['source_condition_checks'][0]['condition_sha256'] = '0' * 64
    with pytest.raises(ValueError, match='source.condition'): snapshot.allowed_documents()


def test_index_loader_rejects_invalid_source_checks_before_touching_the_model(tmp_path):
    from sylph_tr.rag.card_index_admission import CardSnapshot, open_card_index
    value = source_card()
    value['knowledge']['source_condition_checks'][0]['condition_sha256'] = '0' * 64
    snapshot = CardSnapshot({'documents': [value]}, None, 'development-only-ledger')
    with pytest.raises(ValueError, match='source.condition'):
        open_card_index(snapshot=snapshot, namespace='development', index_dir=tmp_path / 'missing-index',
            model_cache=tmp_path / 'missing-model')
