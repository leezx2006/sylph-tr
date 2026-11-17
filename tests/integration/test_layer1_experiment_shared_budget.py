"""One host lineage owns production and isolated-experiment repair slots."""
import importlib
from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api.layer1_workflow import reserve_repair, budget_count
from sylph_tr.runtime.api.layer1_workflow import _stage
from tests.layer1_constraint_cases import wire_case
from tests.unit.test_layer1_semantic_experiment import case, patch as fixture_patch, PATH


def api():
    return importlib.import_module('sylph_tr.runtime.api.layer1_experiment_workflow')


@pytest.fixture
def saved(tmp_path):
    source, candidate = case(); request, _ = wire_case()
    request.update(natural_language=source, intent='extract_protocol_requirements', task_mode='model_existing',
                   provider='deepseek', model='deepseek-chat', confirm_model_calls=True)
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    with patch.object(runtime, '_call_generation_chat', return_value=_completion(candidate)):
        draft = runtime.prepare_requirement_clarification(request)
    yield runtime, draft['clarification_id'], source, candidate
    runtime.close()


def selection(runtime, identity, previous=None):
    view = api().preview_experiment_subject(runtime, identity, previous_experiment_id=previous)
    item = next(r for r in view['review_items']['items']
                if r['code'] == 'language_relation.field_binding_missing'
                and any('functional_facts/0' in p for p in r['candidate_paths']))
    return {'item_id': item['item_id'], 'review_items_sha256': view['review_items']['report_sha256'],
        'parent_candidate_sha256': view['candidate_sha256'], 'allowed_paths': [PATH],
        **({'previous_experiment_id': previous} if previous else {})}


def test_two_production_rounds_block_a_fresh_experiment_branch(saved):
    runtime, identity, _, _ = saved
    reserve_repair(runtime, identity, 'a'*24); reserve_repair(runtime, identity, 'b'*24)
    chosen = selection(runtime, identity)
    with pytest.raises(ValueError, match='limit'):
        api().prepare_semantic_experiment(runtime, identity, chosen)
    assert budget_count(runtime, identity) == 2


def test_experiment_and_production_consume_the_same_root_budget(saved):
    runtime, identity, _, _ = saved
    prepared = api().prepare_semantic_experiment(runtime, identity, selection(runtime, identity))
    assert prepared['global_budget_slot'] == 1
    assert reserve_repair(runtime, identity, 'b'*24) == 2
    with pytest.raises(ValueError, match='limit'):
        reserve_repair(runtime, identity, 'c'*24)
    same = api().prepare_semantic_experiment(runtime, identity, selection(runtime, identity))
    assert same == prepared and budget_count(runtime, identity) == 2


def test_source_patch_produces_only_an_isolated_child_and_preserves_production_parent(saved):
    runtime, identity, source, candidate = saved
    prepared = api().prepare_semantic_experiment(runtime, identity, selection(runtime, identity))
    result = api().submit_semantic_experiment(runtime, identity, prepared['operation_id'],
        fixture_patch(source, prepared['context']))
    assert result['status'] == 'applied_isolated'
    assert result['candidate']['structure']['modules']['goals']['functional_facts'][0]['fields']['when']['value'] == 'the signature is valid'
    assert result['handoff_authorized'] is False and result['semantic_fidelity_passed'] is False
    assert result['global_budget_slot'] == 1
    assert runtime.get_requirement_clarification(identity)['revision_editor']['candidate'] == candidate
    assert budget_count(runtime, identity) == 1


def test_invalid_patch_is_saved_and_cannot_be_replaced_under_one_reservation(saved):
    runtime, identity, source, candidate = saved
    prepared = api().prepare_semantic_experiment(runtime, identity, selection(runtime, identity))
    bad = fixture_patch(source, prepared['context']); bad['edits'][0]['path'] = '/structure/modules/goals/functional_facts/0'
    result = api().submit_semantic_experiment(runtime, identity, prepared['operation_id'], bad)
    assert result['status'] == 'rejected' and result['parent_candidate_sha256'] == canonical_sha256(candidate)
    with pytest.raises(ValueError, match='binding'):
        api().submit_semantic_experiment(runtime, identity, prepared['operation_id'], fixture_patch(source, prepared['context']))
    assert budget_count(runtime, identity) == 1


def test_model_execution_requires_explicit_call_permission_and_saves_the_actual_response(saved):
    runtime, identity, source, candidate = saved
    prepared = api().prepare_semantic_experiment(runtime, identity, selection(runtime, identity))
    with pytest.raises(ValueError, match='authorization'):
        api().execute_semantic_experiment(runtime, identity, prepared['operation_id'], confirm_model_calls=False)
    calls = []
    def provider(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        assert body['parent_candidate'] == candidate
        assert body['source_context'] == source
        assert runtime._model_call_context.model_call_budget == 1
        calls.append(1)
        return _completion(fixture_patch(source, prepared['context']))
    with patch.object(runtime, '_call_generation_chat', side_effect=provider):
        result = api().execute_semantic_experiment(runtime, identity, prepared['operation_id'], confirm_model_calls=True)
        repeated = api().execute_semantic_experiment(runtime, identity, prepared['operation_id'], confirm_model_calls=True)
    assert len(calls) == 1 and result == repeated
    assert result['origin'] == 'provider_response'
    assert result['status'] == 'applied_isolated' and result['model_calls_observed_by_wrapper'] == 1


def test_partial_scope_cannot_be_widened_to_an_entire_operation(saved):
    runtime, identity, _, _ = saved
    chosen = selection(runtime, identity)
    chosen['allowed_paths'] = ['/structure/modules/cryptography/facts/0']
    with pytest.raises(ValueError, match='scope|permission'):
        api().prepare_semantic_experiment(runtime, identity, chosen)
    assert budget_count(runtime, identity) == 0


def test_production_round_then_isolated_round_exhausts_budget_across_store_reload(saved):
    from types import SimpleNamespace
    from sylph_tr.acceptance.host_contracts import HostContractStore
    runtime, identity, source, _ = saved
    reserve_repair(runtime, identity, 'd'*24)
    prepared = api().prepare_semantic_experiment(runtime, identity, selection(runtime, identity))
    assert prepared['global_budget_slot'] == 2
    api().submit_semantic_experiment(runtime, identity, prepared['operation_id'], fixture_patch(source, prepared['context']))
    chosen = selection(runtime, identity, prepared['operation_id'])
    with pytest.raises(ValueError, match='limit'):
        api().prepare_semantic_experiment(runtime, identity, chosen)
    store = runtime._contract_store
    reloaded = SimpleNamespace(_contract_store=HostContractStore(store.root, store.registry))
    assert budget_count(reloaded, identity) == 2
    with pytest.raises(ValueError, match='limit'):
        reserve_repair(reloaded, identity, 'e'*24)


def test_uncertain_model_request_does_not_overwrite_a_later_durable_result(saved):
    runtime, identity, source, _ = saved
    prepared = api().prepare_semantic_experiment(runtime, identity, selection(runtime, identity))
    op = prepared['operation_id']; store = runtime._contract_store
    checkpoint = {'operation_id': op, 'arguments_sha256': canonical_sha256(prepared['model_request'])}
    store.save_clarification(identity, _stage(op, 'generation-request'), checkpoint)
    unknown = api().execute_semantic_experiment(runtime, identity, op, confirm_model_calls=True)
    assert unknown['status'] == 'result_unknown' and unknown['model_result_uncertain'] is True
    assert store.load_clarification(identity, f'semantic-experiment-{op}-result') is None
    raw = _completion(fixture_patch(source, prepared['context']))
    store.save_clarification(identity, _stage(op, 'generation-result'), {
        'operation_id': op, 'raw_response': raw, 'error': None,
        'request_sha256': canonical_sha256(checkpoint), 'raw_response_sha256': canonical_sha256(raw)})
    recovered = api().execute_semantic_experiment(runtime, identity, op, confirm_model_calls=True)
    assert recovered['status'] == 'applied_isolated' and budget_count(runtime, identity) == 1


def test_public_action_reaches_isolated_apply_without_creating_a_production_draft(saved):
    runtime, identity, source, candidate = saved
    prepared = runtime.resolve_requirement_clarification(identity,
        {'action': 'prepare_semantic_experiment', **selection(runtime, identity)})
    result = runtime.resolve_requirement_clarification(identity, {
        'action': 'submit_semantic_experiment', 'operation_id': prepared['operation_id'],
        'patch': fixture_patch(source, prepared['context'])})
    assert result['status'] == 'applied_isolated' and result['handoff_authorized'] is False
    assert runtime.get_requirement_clarification(identity)['revision_editor']['candidate'] == candidate


def test_provider_accounting_includes_the_experimental_request_without_counting_a_stub_as_real_evidence(saved):
    from sylph_tr.runtime.api.layer1_workflow import provider_call_accounting
    runtime, identity, source, _ = saved
    prepared = api().prepare_semantic_experiment(runtime, identity, selection(runtime, identity))
    with patch.object(runtime, '_call_generation_chat', return_value=_completion(fixture_patch(source, prepared['context']))):
        api().execute_semantic_experiment(runtime, identity, prepared['operation_id'], confirm_model_calls=True)
    report = provider_call_accounting(runtime, identity)
    assert any(row['call_stage'] == 'content_repair'
               and row['workflow_id'] == 'layer1-experiment-'+prepared['operation_id']
               for row in report['unverified_request_stages'])
    assert report['observed_provider_attempts'] == 0  # Only fixtures ran.


@pytest.mark.parametrize('changed_module', ['layer1_review_items.py', 'layer1_statement_generation.py'])
def test_changed_review_or_accounting_rules_reject_saved_task_before_any_provider_call(saved, changed_module):
    runtime, identity, _, _ = saved
    prepared = api().prepare_semantic_experiment(runtime, identity, selection(runtime, identity))
    original_read = Path.read_bytes
    def changed(path):
        data = original_read(path)
        return data+b'\n# simulated rule revision\n' if path.name == changed_module else data
    with patch.object(Path, 'read_bytes', changed), patch.object(runtime, '_call_generation_chat') as provider:
        with pytest.raises(ValueError, match='binding'):
            api().execute_semantic_experiment(runtime, identity, prepared['operation_id'], confirm_model_calls=True)
        provider.assert_not_called()


def test_codex_without_explicit_model_keeps_provider_default_at_patch_call_boundary(tmp_path):
    source, candidate = case(); request, _ = wire_case()
    request.update(natural_language=source, intent='extract_protocol_requirements',
                   task_mode='model_existing', provider='codex_app_cli', confirm_model_calls=True)
    request.pop('model', None)
    runtime = _runtime(tmp_path)
    runtime.codex_model = 'codex-test-model'
    runtime.deepseek_model = 'deepseek-test-model'
    try:
        with patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), \
             patch.object(runtime, '_call_generation_chat', return_value=_completion(candidate)):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        prepared = runtime.resolve_requirement_clarification(identity, {
            'action': 'prepare_semantic_experiment', **selection(runtime, identity)})
        assert prepared['model_request']['model'] == 'codex-test-model'
        def provider(**kwargs):
            assert kwargs['model'] == 'codex-test-model'
            assert runtime._model_call_context.provider == 'codex_app_cli'
            return _completion(fixture_patch(source, prepared['context']))
        with patch.object(runtime, '_call_generation_chat', side_effect=provider):
            result = runtime.resolve_requirement_clarification(identity, {
                'action': 'execute_semantic_experiment', 'operation_id': prepared['operation_id'],
                'confirm_model_calls': True})
        assert result['status'] == 'applied_isolated'
        assert result['handoff_authorized'] is False
        assert runtime.get_requirement_clarification(identity)['revision_editor']['candidate'] == candidate
    finally:
        runtime.close()
