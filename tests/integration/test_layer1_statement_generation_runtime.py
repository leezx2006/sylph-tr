"""Exercise the real host request/store; only the external provider is replaced."""
import json
from unittest.mock import patch

from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from tests.layer1_constraint_cases import wire_case
from tests.unit.test_layer1_statement_generation import response


def test_first_generation_receives_complete_plan_and_saves_untrusted_field_accounting(tmp_path, monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'off')
    request, candidate = wire_case()
    request.update(intent='extract_protocol_requirements', task_mode='model_existing',
                   provider='deepseek', model='deepseek-chat', confirm_model_calls=True)
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    observed = []
    def provider(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        plan = body.get('statement_generation_plan')
        assert plan and plan['statements'], 'The real generation request needs the source-led plan.'
        assert kwargs['response_schema']['properties']['schema_version']['const'] == 'sylph-tr.layer1-statement-generation-output/1.0'
        observed.append(plan['plan_sha256'])
        return _completion(response(plan, candidate))
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=provider):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first['candidate'] == candidate
        assert first['review_items']['raw_diagnostics']
        assert first['review_items']['handoff_authorized'] is False
        accounting = runtime._contract_store.load_clarification(identity, 'statement-generation-accounting')
        assert accounting['report']['accounting_available'] is True
        assert accounting['report']['plan_sha256'] == observed[0]
        assert accounting['report']['handoff_authorized'] is False
        raw = runtime._contract_store.load_clarification(identity, 'extraction-raw')
        assert 'statement_accounting' in raw['original_response']['choices'][0]['message']['content']
        current = runtime.get_requirement_clarification(identity)
        assert current['review_items']['candidate_sha256'] == first['candidate_sha256']
    finally:
        runtime.close()


def test_plain_historical_shape_remains_readable_but_missing_accounting_is_saved(tmp_path):
    request, candidate = wire_case()
    request.update(intent='extract_protocol_requirements', task_mode='model_existing',
                   provider='deepseek', model='deepseek-chat', confirm_model_calls=True)
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(candidate)):
            draft = runtime.prepare_requirement_clarification(request)
        accounting = runtime._contract_store.load_clarification(draft['clarification_id'], 'statement-generation-accounting')
        assert accounting is not None
        assert accounting['report']['missing_statement_ids']
        assert accounting['report']['accounting_available'] is False
        assert runtime._contract_store.load_extraction_attempt(draft['clarification_id'], 0)['candidate'] == candidate
    finally:
        runtime.close()
