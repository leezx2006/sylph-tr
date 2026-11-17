"""Audit regressions exercise the production extraction/repair/store boundary."""
import json
from unittest.mock import patch
import pytest
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from unit.test_layer1_audit_repair import case, key_edit, entity_edit


@pytest.mark.parametrize('name', ['wrong_kind_cross_sentence_key', 'missing_key_and_statement_mapping', 'missing_key_and_relation_typo'])
def test_source_bound_audit_errors_repair_through_runtime_and_keep_first_pass(tmp_path, name):
    request, candidate = case(name)
    runtime = _runtime(tmp_path)
    calls=[]
    def model(**kwargs):
        calls.append(kwargs['schema_name'])
        body = json.loads(kwargs['messages'][1]['content'])
        if 'repair_context' not in body:
            return _completion(candidate)
        context = body['repair_context']
        edits = [key_edit(cross=name == 'wrong_kind_cross_sentence_key')]
        if name == 'missing_key_and_statement_mapping':
            edits.append(entity_edit(context, '/structure/statements/1/fact_ids', ['fact_sign'], ['source_0002'], 'statement_sign'))
        if name == 'missing_key_and_relation_typo':
            edits.append(entity_edit(context, '/structure/relations/0/to_id', 'fact_check', ['source_0003'], 'relation_order'))
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
            'context_sha256': context['context_sha256'], 'decision': 'patch', 'reason': 'Correct only cited references.', 'edits': edits})
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            result = runtime.prepare_requirement_clarification(request)
        assert len(calls) == 2
        first = runtime._contract_store.load_extraction_attempt(result['clarification_id'], 0)
        assert first['candidate'] == candidate and first['draft_created'] is False
        assert result['extraction']['repair_rounds'] == 1
        assert not result['extraction']['first_pass_is_repair_success']
        assert not result['semantic_fidelity_passed']
    finally:
        runtime.close()
