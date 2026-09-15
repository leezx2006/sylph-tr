"""Task mode and source contract cannot be changed by a candidate or retry."""
from copy import deepcopy
import pytest
from sylph_tr.acceptance.host_contracts import HostContractStore
from unit.test_canonical_strict_authority import complete_host_task
from integration.test_frozen_document_model_workflow import frozen_payload
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan


def existing_task():
    request = frozen_payload()
    projection = compile_semantic_action_plan(request['fixed_semantic_action_plan'], request['requirement_environment'])
    task = {**{key: request[key] for key in ('natural_language', 'requirement_environment', 'document_contract', 'task_mode')},
            'threat_model': {'network': 'hostile', 'compromise': 'none'},
            'property_ast': projection['compiled_protocol']['property_ast'],
            'interpretation_status': 'needs_review', 'review_scope': ['source', 'properties']}
    return task, request


@pytest.mark.parametrize('boundary', ['freeze', 'resolve'])
@pytest.mark.parametrize('field', ['task_mode', 'document_contract'])
def test_candidate_cannot_change_host_modeling_mode_or_source_contract(tmp_path, boundary, field):
    task, source = existing_task()
    store = HostContractStore(tmp_path, {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {'task': task}})
    if field == 'task_mode':
        source[field] = 'synthesize_new'
    else:
        source[field]['assumptions'][0]['description'] = 'weakened assumption'
    with pytest.raises(ValueError, match='frozen host'):
        if boundary == 'freeze':
            store.freeze('job', 'task', source)
        else:
            store.resolve_input('task', source)


def test_retry_resolves_from_immutable_parent_not_edited_registry(tmp_path):
    task, source = existing_task()
    store = HostContractStore(tmp_path, {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {'task': task}})
    parent = store.freeze('parent', 'task', source)
    store.registry['tasks']['task']['task_mode'] = 'synthesize_new'
    assert store.resolve_input('task', source, parent_workflow_id='parent') == source['requirement_environment']
    child = store.inherit('child', 'parent')
    assert child['document_contract'] == parent['document_contract']
    assert child['task_mode'] == 'model_existing'
    wrong = {**source, 'task_mode': 'synthesize_new'}
    with pytest.raises(ValueError, match='frozen host'):
        store.resolve_input('task', wrong, parent_workflow_id='parent')


def test_legacy_contract_is_readable_without_becoming_a_modeling_contract(tmp_path):
    task, _ = complete_host_task()
    store = HostContractStore(tmp_path, {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {'task': task}})
    stored = store.freeze('job', 'task', task)
    assert 'task_mode' not in stored
    assert store.load('job') == stored


def test_registered_entry_supplies_public_mode_and_document_without_hidden_goals(tmp_path):
    from integration.test_semantic_action_server_adapter import _runtime
    from unittest.mock import patch
    task, request = existing_task()
    runtime = _runtime(tmp_path)
    runtime._contract_store.registry['tasks']['task'] = deepcopy(task)
    try:
        # Missing public values ask the host to resolve them; no implicit design mode.
        payload = {key: request[key] for key in ('natural_language', 'fixed_semantic_action_plan')}
        payload['host_task_id'] = 'task'
        with patch.object(runtime, '_require_capability'), patch.object(runtime._task_executor, 'submit'):
            job = runtime.start_semantic_action_workflow(payload)
        assert job.task_mode == 'model_existing'
        assert job.document_contract == task['document_contract']
        assert job.requirement_environment == task['requirement_environment']
        assert 'property_ast' not in job.public_dict()['input']
    finally:
        runtime.close()


def test_changed_mode_is_rejected_before_prover_after_resume_or_repair(tmp_path):
    from integration.test_semantic_action_server_adapter import _runtime
    from unittest.mock import patch
    task, request = existing_task()
    runtime = _runtime(tmp_path)
    runtime._contract_store.registry['tasks']['task'] = deepcopy(task)
    try:
        with patch.object(runtime, '_require_capability'), patch.object(runtime._task_executor, 'submit'):
            job = runtime.start_semantic_action_workflow({**request, 'host_task_id': 'task'})
        job.payload.task_mode = 'synthesize_new'
        from sylph_tr.runtime.workflow.semantic_action_pipeline import SemanticActionPipelineConfig
        with patch('sylph_tr.benchmark.server.run_semantic_action_pipeline', side_effect=AssertionError('prover invoked after identity changed')):
            with pytest.raises(ValueError, match='frozen host task_mode'):
                runtime._run_bound_semantic_pipeline(job, run_id='candidate',
                    requirement_environment=job.requirement_environment,
                    semantic_action_plan=job.fixed_semantic_action_plan,
                    config=SemanticActionPipelineConfig(tamarin=runtime.tamarin, artifact_dir=tmp_path/'runs'))
    finally:
        runtime.close()


@pytest.mark.parametrize('change', ['wrong_hash', 'unknown_parent', 'self_parent', 'wrong_mode'])
def test_host_design_revision_requires_authenticated_parent_lineage(tmp_path, change):
    from sylph_tr.hashing import canonical_sha256
    task, request = existing_task()
    store = HostContractStore(tmp_path, {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {'task': task}})
    parent = store.freeze('parent', 'task', request)
    child = deepcopy(task)
    child['task_mode'] = child['document_contract']['task_mode'] = 'synthesize_new'
    child['authorized_revision'] = {'parent_workflow_id': 'parent', 'parent_contract_sha256': canonical_sha256(parent)}
    if change == 'wrong_hash': child['authorized_revision']['parent_contract_sha256'] = '0' * 64
    if change == 'unknown_parent': child['authorized_revision']['parent_workflow_id'] = 'missing'
    if change == 'self_parent': child['authorized_revision']['parent_workflow_id'] = 'child'
    if change == 'wrong_mode': child['task_mode'] = child['document_contract']['task_mode'] = 'model_existing'
    store.registry['tasks']['revision'] = child
    with pytest.raises(ValueError, match='authorized_revision'):
        store.freeze('child', 'revision', child)


def test_authorized_revision_is_a_new_frozen_contract_not_mutation_of_parent(tmp_path):
    from sylph_tr.hashing import canonical_sha256
    task, request = existing_task()
    store = HostContractStore(tmp_path, {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {'task': task}})
    parent = store.freeze('parent', 'task', request)
    revision = deepcopy(task)
    revision['task_mode'] = revision['document_contract']['task_mode'] = 'synthesize_new'
    revision['authorized_revision'] = {'parent_workflow_id': 'parent', 'parent_contract_sha256': canonical_sha256(parent)}
    store.registry['tasks']['revision'] = revision
    child = store.freeze('child', 'revision', revision)
    assert child['authorized_revision']['parent_contract_sha256'] == canonical_sha256(parent)
    assert store.load('parent') == parent
    assert child['workflow_id'] != parent['workflow_id']
    assert canonical_sha256(child) != canonical_sha256(parent)
