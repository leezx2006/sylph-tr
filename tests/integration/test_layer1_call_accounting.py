"""Provider attempts are counted from persisted evidence across a candidate lineage."""

import json

from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api.layer1_workflow import provider_call_accounting
from sylph_tr.runtime.providers.call_evidence import seal_model_call_record


def _deepseek(artifacts_root, workflow_id, call_id, *, node, attempt=1, seconds=0.1):
    folder = artifacts_root / 'model-calls' / workflow_id / call_id
    folder.mkdir(parents=True)
    record = seal_model_call_record({
        'schema_version': 'sylph-tr.model-call-evidence/2.0',
        'model_call_id': call_id, 'workflow_id': workflow_id,
        'langgraph_node': node, 'provider_attempt': attempt,
        'provider_called': True, 'success': attempt == 1,
        'duration_seconds': seconds})
    (folder / 'evidence.json').write_text(json.dumps(record), encoding='utf-8')


def _codex(artifacts_root, workflow_id, call_id, *, retry_of=None):
    folder = artifacts_root / 'generation-model-calls' / workflow_id / ('call-01-' + call_id)
    folder.mkdir(parents=True)
    record = {'schema_version': 'sylph-tr.codex-cli-call/1.0', 'workflow_id': workflow_id,
        'call_id': call_id, 'node': 'requirement_outline', 'provider_called': True,
        'duration_seconds': 0.3, 'observed_sampling_retries': 1,
        **({'format_retry_of': retry_of} if retry_of else {})}
    record['record_sha256'] = canonical_sha256(record)
    (folder / 'call-record.json').write_text(json.dumps(record), encoding='utf-8')


def test_provider_attempts_and_retries_follow_parent_child_lineage(tmp_path):
    runtime = _runtime(tmp_path)
    root, child = 'rootcall123', 'childcall123'
    try:
        runtime._contract_store.save_extraction_attempt(root, 0, {'request': {'provider': 'deepseek'},
            'original_response': {'choices': []}})
        runtime._contract_store.save_extraction_attempt(child, 0, {'parent_clarification_id': root,
            'request': {'provider': 'codex_app_cli'}, 'original_response': {'choices': []}})
        _deepseek(runtime.artifacts_root, 'outline-' + root, 'first', node='requirement_outline')
        _deepseek(runtime.artifacts_root, 'outline-' + root, 'screen1',
                  node='requirement_source_agreement', attempt=1)
        _deepseek(runtime.artifacts_root, 'outline-' + root, 'screen2',
                  node='requirement_source_agreement', attempt=2)
        _codex(runtime.artifacts_root, 'outline-' + child, 'child1', retry_of='first')
        result = provider_call_accounting(runtime, child)
        assert result['candidate_lineage'] == [root, child]
        assert result['observed_provider_attempts'] == 4
        assert result['by_stage']['extraction'] == 2
        assert result['by_stage']['source_screen'] == 2
        assert result['transport_retry_attempts'] == 1
        assert result['format_retry_attempts'] == 1
        assert result['sampling_retry_lower_bound'] == 1
        assert result['elapsed_seconds'] == 0.6
        assert result['unverified_workflow_ids'] == []
    finally:
        runtime.close()


def test_tampered_provider_evidence_cannot_be_counted(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        _deepseek(runtime.artifacts_root, 'outline-tamper123', 'first', node='requirement_outline')
        path = runtime.artifacts_root / 'model-calls/outline-tamper123/first/evidence.json'
        record = json.loads(path.read_text(encoding='utf-8'))
        record['provider_attempt'] = 2
        path.write_text(json.dumps(record), encoding='utf-8')
        import pytest
        with pytest.raises(ValueError, match='evidence'):
            provider_call_accounting(runtime, 'tamper123')
    finally:
        runtime.close()


def test_object_proposal_evidence_does_not_hide_missing_extraction_evidence(tmp_path):
    runtime = _runtime(tmp_path)
    identity = 'mixedcall123'
    workflow = 'outline-' + identity
    try:
        runtime._contract_store.save_clarification(identity,
            'registry-proposal-request', {'request_sha256': 'a' * 64})
        runtime._contract_store.save_clarification(identity,
            'extraction-request', {'request_sha256': 'b' * 64})
        _deepseek(runtime.artifacts_root, workflow, 'proposal',
                  node='requirement_objects')

        result = provider_call_accounting(runtime, identity)
        assert result['schema_version'] == 'sylph-tr.layer1-provider-call-accounting/1.1'
        assert result['observed_provider_attempts'] == 1
        assert result['by_stage']['object_registry'] == 1
        assert result['by_stage']['extraction'] == 0
        assert {'candidate_id': identity, 'workflow_id': workflow,
                'request_stage': 'extraction-request', 'call_stage': 'extraction'} in (
                    result['unverified_request_stages'])
        assert not any(row['request_stage'] == 'registry-proposal-request'
                       for row in result['unverified_request_stages'])
    finally:
        runtime.close()


def test_registry_repair_request_matches_its_outline_workflow_evidence(tmp_path):
    runtime = _runtime(tmp_path)
    identity, operation = 'registrycall123', 'a' * 24
    try:
        runtime._contract_store.save_clarification(identity,
            f'repair-op-{operation}-intent', {
                'operation_id': operation, 'action': 'repair_registry'})
        runtime._contract_store.save_clarification(identity,
            f'repair-op-{operation}-generation-request', {
                'operation_id': operation, 'arguments_sha256': 'a' * 64})
        _deepseek(runtime.artifacts_root, 'outline-' + identity, 'repair',
                  node='requirement_object_repair')

        result = provider_call_accounting(runtime, identity)
        assert result['by_stage']['object_registry'] == 1
        assert result['unverified_workflow_ids'] == []
        assert result['unverified_request_stages'] == []
    finally:
        runtime.close()


def test_two_registry_repair_reservations_need_two_provider_attempts(tmp_path):
    runtime = _runtime(tmp_path)
    identity = 'tworepairs123'
    try:
        for operation in ('a' * 24, 'b' * 24):
            runtime._contract_store.save_clarification(identity,
                f'repair-op-{operation}-intent', {
                    'operation_id': operation, 'action': 'repair_registry'})
            runtime._contract_store.save_clarification(identity,
                f'repair-op-{operation}-generation-request', {
                    'operation_id': operation, 'arguments_sha256': operation})
        _deepseek(runtime.artifacts_root, 'outline-' + identity, 'one-repair',
                  node='requirement_object_repair')

        result = provider_call_accounting(runtime, identity)
        assert {'workflow_id': 'outline-' + identity,
                'call_stage': 'object_registry', 'saved_request_count': 2,
                'observed_attempt_count': 1,
                'minimum_unverified_requests': 1} in result['stage_request_deficits']
    finally:
        runtime.close()
