"""Real host confirmation/storage boundaries; model and user replies are fixtures.

The regression catches a structured job losing its host review ID between
admission and use. No validator, retrieval implementation or store is replaced.
External generation and the job scheduler remain disabled by existing fixtures.
"""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_layer1_runtime import prepare
from integration.test_requirement_clarification_runtime import isolate_host_configuration, queue
from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.runtime.api.runtime_clarification import validate_workflow_clarification
from sylph_tr.runtime.providers.layer2_prompt import structured_layer2_messages


@pytest.fixture
def synthetic_confirmed_job(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        job = queue(runtime, prepare(runtime))
        validate_workflow_clarification(runtime, job)
        yield runtime, job
    finally:
        runtime.close()


def messages_for(job, node='generate'):
    packet = {'protocol_id': 'SignedChallenge'}
    if node in {'requirement_semantic_plan_repair', 'requirement_semantic_plan_cross_layer_repair'}:
        packet.update(previous_candidate={'schema_version': 'sylph-tr.requirement-semantic-plan/1.0',
            'protocol_id': 'SignedChallenge', 'messages': []},
            host_diagnostic={'code': 'semantic.field', 'path': 'messages[0]'})
    return [{'role': 'system', 'content': 'Generate or repair using the host contract.'},
            {'role': 'user', 'content': json.dumps(packet)}]


def test_missing_host_review_id_cannot_validate_structured_workflow(synthetic_confirmed_job):
    runtime, job = synthetic_confirmed_job
    job.payload.clarification_id = None
    with pytest.raises(ValueError, match='clarification.host_binding'):
        validate_workflow_clarification(runtime, job)


@pytest.mark.parametrize('phase', ['initial', 'retry', 'repair'])
@pytest.mark.parametrize('rag_enabled', [False, True])
def test_missing_host_review_cannot_build_retrieval(synthetic_confirmed_job, phase, rag_enabled):
    runtime, job = synthetic_confirmed_job
    job.payload.text_rag_enabled = rag_enabled
    job.payload.clarification_id = None
    with pytest.raises(ValueError, match='clarification.host_binding'):
        runtime._build_workflow_retrieval(job, phase=phase, natural_language=job.natural_language,
            requirement_environment=job.requirement_environment, atomic_only=True)
    assert runtime._retrieval_search_audit.get(job.workflow_id, []) == []


@pytest.mark.parametrize('node', ['generate', 'semantic_action_repair',
    'requirement_semantic_plan_repair', 'requirement_semantic_plan_cross_layer_repair'])
def test_missing_host_review_cannot_project_provider_input(synthetic_confirmed_job, node):
    runtime, job = synthetic_confirmed_job
    runtime._model_call_context.workflow_id = job.workflow_id
    runtime._model_call_context.node = node
    original = messages_for(job, node)
    # The same packet really projects with the stored confirmation, including repairs.
    projected = structured_layer2_messages(runtime, original, {'type': 'object'})
    assert json.loads(projected[-1]['content'])['layer1_output']['binding']['protocol_id'] == 'SignedChallenge'
    job.payload.clarification_id = None
    with pytest.raises(ValueError, match='clarification.host_binding'):
        structured_layer2_messages(runtime, original, {'type': 'object'})


@pytest.mark.parametrize('consumer', ['context', 'guidance'])
def test_owned_cached_retrieval_loses_authority_when_host_review_disappears(synthetic_confirmed_job, consumer):
    runtime, job = synthetic_confirmed_job
    packet = runtime._build_workflow_retrieval(job, phase='initial', natural_language=job.natural_language,
        requirement_environment=job.requirement_environment, atomic_only=True)
    assert runtime._workflow_retrieval_context(job, packet)['binding']['layer1_output_sha256'] == job.layer1_output['content_sha256']
    job.payload.clarification_id = None
    consume = runtime._workflow_retrieval_context if consumer == 'context' else runtime._workflow_prompt_guidance
    with pytest.raises(ValueError, match='clarification.host_binding'):
        consume(job, packet)


@pytest.mark.parametrize('consumer', ['validation', 'retrieval', 'provider', 'retry'])
def test_restart_preserves_history_but_refuses_structured_input_without_host_review(tmp_path, consumer):
    runtime = _runtime(tmp_path)
    try:
        job = queue(runtime, prepare(runtime))
        workflow_id = job.workflow_id
        bundle = deepcopy(job.layer1_output)
        snapshot_path = runtime._workflow_job_dir(workflow_id) / 'workflow.json'
    finally:
        runtime.close()
    # An isolated test snapshot simulates loss of metadata, never an active project artifact.
    snapshot = json.loads(snapshot_path.read_text(encoding='utf-8'))
    snapshot['input'].pop('clarification_id')
    snapshot_path.write_text(json.dumps(snapshot, ensure_ascii=False), encoding='utf-8')
    restored = _runtime(tmp_path)
    try:
        job = restored.get_generation_workflow(workflow_id)
        assert job.clarification_id is None
        assert job.public_dict()['input']['layer1_output'] == bundle
        restored._model_call_context.workflow_id = workflow_id
        restored._model_call_context.node = 'generate'
        with pytest.raises(ValueError, match='clarification.host_binding'):
            if consumer == 'validation':
                validate_workflow_clarification(restored, job)
            elif consumer == 'retrieval':
                restored._build_workflow_retrieval(job, phase='repair', natural_language=job.natural_language,
                    requirement_environment=job.requirement_environment, atomic_only=True)
            elif consumer == 'provider':
                structured_layer2_messages(restored, messages_for(job), {'type': 'object'})
            else:
                with patch.object(restored, '_require_capability'), patch.object(restored._task_executor, 'submit'):
                    restored.retry_generation_workflow(workflow_id)
        assert restored.get_generation_workflow(workflow_id).public_dict()['input']['layer1_output'] == bundle
    finally:
        restored.close()


def test_stored_confirmation_preserves_full_six_modules_and_unknown_facts(synthetic_confirmed_job):
    runtime, job = synthetic_confirmed_job
    structure_before = deepcopy(job.layer1_output['structure'])
    sources_before = deepcopy(job.layer1_output['source_documents'])
    unresolved_before = deepcopy(job.layer1_output['unresolved_items'])
    runtime._model_call_context.workflow_id = job.workflow_id
    runtime._model_call_context.node = 'generate'
    projected = structured_layer2_messages(runtime, messages_for(job), {'type': 'object'})
    packet = json.loads(projected[-1]['content'])
    assert set(packet['layer1_output']['sections']) == {
        'participants', 'cryptography', 'initial_trust', 'interaction', 'state_and_threat', 'goals'}
    assert packet['layer1_output']['structure'] == structure_before
    assert packet['source_context']['documents'] == sources_before
    assert packet['layer1_output']['unresolved_items'] == unresolved_before
    assert any(item['id'] == 'key_a/trust_basis' for item in packet['layer1_output']['unresolved_items'])
    assert packet['retrieval_context']['authority'] == 'advisory_knowledge_cannot_override_reviewed_requirements'


def test_legacy_workflow_without_structured_handoff_does_not_require_new_review(synthetic_confirmed_job):
    runtime, _ = synthetic_confirmed_job
    legacy = queue(runtime, {'generation_input': {'natural_language': 'Alice sends a public message to Bob.'},
        'clarification_id': None})
    assert legacy.layer1_output is None
    validate_workflow_clarification(runtime, legacy)
    runtime._model_call_context.workflow_id = legacy.workflow_id
    original = [{'role': 'user', 'content': 'Legacy input'}]
    assert structured_layer2_messages(runtime, original, {'type': 'object'}) == original
