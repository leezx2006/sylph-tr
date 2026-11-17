"""Real host entry with only the external provider replaced by fixtures."""
import json
from unittest.mock import patch

from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from tests.layer1_constraint_cases import wire_case
from tests.layer1_cases import known, unknown


def test_generation_receives_contract_and_saves_default_field_inspection(tmp_path, monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'off')
    request, candidate = wire_case()
    request.update(intent='extract_protocol_requirements', task_mode='model_existing',
                   provider='deepseek', model='deepseek-chat', confirm_model_calls=True)
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []
    def provider(**kwargs):
        calls.append(kwargs)
        body = json.loads(kwargs['messages'][1]['content'])
        assert body['semantic_contracts']['operations']['sign'] == 'sign(data, private_key)'
        return _completion(candidate)
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=provider):
            draft = runtime.prepare_requirement_clarification(request)
        assert len(calls) == 1
        attempt = runtime._contract_store.load_extraction_attempt(draft['clarification_id'], 0)
        assert attempt['inspection']['language_alignment']['field_bindings']
        assert attempt['inspection']['semantic_fidelity_passed'] is False
    finally:
        runtime.close()


def test_production_repair_rechecks_formula_after_atomic_parameter_patch(tmp_path):
    request, candidate = wire_case()
    request.update(intent='extract_protocol_requirements', task_mode='model_existing',
                   provider='deepseek', model='deepseek-chat', confirm_model_calls=True)
    fields = candidate['structure']['modules']['cryptography']['facts'][0]['fields']
    fields.update(primitive=known('hash'), composition=known('sig := H(m)'),
                  inputs=known(['sig']), outputs=known(['m']), key=unknown(status='not_applicable'))
    calls = []
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    def provider(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return _completion(candidate)
        ctx = json.loads(kwargs['messages'][1]['content'])['repair_context']
        assert ctx['operation_contracts']['operations']['hash'] == 'H(data)'
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
            'context_sha256': ctx['context_sha256'], 'decision': 'patch', 'reason': 'Host development fixture',
            'edits': [{'op': 'replace_cell', 'path': '/structure/modules/cryptography/facts/0/fields/' + field,
                       'value': known(refs), 'source_segment_ids': ['source_0001'],
                       'reason': 'Match declared formula'} for field, refs in [('inputs', ['m']), ('outputs', ['sig'])]]})
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=provider):
            draft = runtime.prepare_requirement_clarification(request)
        assert len(calls) == 2
        first = runtime._contract_store.load_extraction_attempt(draft['clarification_id'], 0)
        repaired = runtime._contract_store.load_extraction_attempt(draft['clarification_id'], 1)
        assert first['candidate'] == candidate
        assert any(d['code'] == 'crypto.formula_inputs' for d in first['inspection']['diagnostics'])
        assert not repaired['inspection']['structural_conflicts']
        assert repaired['inspection']['language_alignment']['candidate_sha256'] == repaired['candidate_sha256']
    finally:
        runtime.close()
