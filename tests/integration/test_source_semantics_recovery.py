"""Old hash-bound plans stay visible without inheriting new semantic authority."""
from copy import deepcopy
import json

import pytest

from integration.test_requirement_clarification_runtime import isolate_host_configuration  # noqa: F401
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_structured_requirement_review_runtime import extract, resolve, queue
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.runtime.storage.runtime_recovery import _restore_requirement_checkpoint


@pytest.mark.parametrize('missing', ['message_occurrences', 'initialization_scope'])
def test_old_requirement_checkpoint_is_blocked_for_review_instead_of_lost(tmp_path, missing):
    runtime = _runtime(tmp_path)
    confirmed = resolve(runtime, extract(runtime))
    job = queue(runtime, confirmed)
    runtime._update_workflow_job(job.workflow_id, state='succeeded', result={
        'status': 'verified', 'accepted': True, 'semantic_fidelity_passed': True,
        'executability_proved': True, 'security_goal_proved': True})
    snapshot = runtime.artifacts_root / 'generation-workflows' / job.workflow_id / 'workflow.json'
    runtime.close()
    record = json.loads(snapshot.read_text(encoding='utf-8'))
    source = record['input']['natural_language']
    old_plan = deepcopy(confirmed['semantic_plan'])
    env = record['input']['requirement_environment']
    if missing == 'message_occurrences':
        old_plan['behavior_constraints'] = [r for r in old_plan['behavior_constraints'] if r['kind'] != 'message_occurrence']
        env['source_semantics']['schema_version'] = 'sylph-tr.source-semantics/1.0'
        env['source_semantics'].pop('secrecy_contexts')
        env['source_semantics']['behavior_constraints'] = deepcopy(old_plan['behavior_constraints'])
        for value in env['values']: value.pop('source', None)
        for message in env['messages']: message.pop('receive_fields')
    else:
        old_plan['states'][0].update(initial=True, initialization='repeatable')
        env['states'][0].update(initial=True, initialization='repeatable')
    env['provenance']['requirement_semantic_plan_sha256'] = canonical_sha256(old_plan)
    checkpoint = dict(schema_version='sylph-tr.requirement-checkpoint/1.0',
        natural_language_sha256=text_sha256(source), requirement_semantic_plan=old_plan,
        requirement_semantic_plan_sha256=canonical_sha256(old_plan), requirement_environment_sha256=canonical_sha256(env))
    record['input']['requirement_checkpoint'] = checkpoint
    snapshot.write_text(json.dumps(record, ensure_ascii=False), encoding='utf-8')
    original = snapshot.read_bytes()
    restored = _runtime(tmp_path)
    try:
        visible = restored.get_generation_workflow(job.workflow_id)
        assert visible.state == 'blocked'
        assert visible.result['legacy_semantics_review']['prior_proofs_reusable'] is False
        assert visible.requirement_checkpoint == checkpoint
        assert not any(visible.public_dict()[k] for k in ('accepted', 'semantic_fidelity_passed', 'executability_proved', 'security_goal_proved'))
        with pytest.raises(ValueError, match='needs_clarification'):
            restored.retry_generation_workflow(job.workflow_id)
        assert snapshot.read_bytes() == original
    finally:
        restored.close()


def test_legacy_review_fallback_still_requires_actual_source_plan_environment_hashes():
    from sylph_tr.generation.planning.semantic_action_types import SemanticActionError
    def obsolete(*args, **kwargs):
        raise SemanticActionError('requirement_plan.message_coverage_unknown', 'behavior_constraints', 'new declarations missing')
    environment = {'protocol_id': 'Old'}
    plan = {'protocol_id': 'Old'}
    checkpoint = dict(natural_language_sha256=text_sha256('original'), requirement_semantic_plan=plan,
        requirement_semantic_plan_sha256=canonical_sha256(plan), requirement_environment_sha256='0' * 64)
    with pytest.raises(ValueError, match='binding mismatch'):
        _restore_requirement_checkpoint(obsolete, checkpoint, 'original', environment)


def test_action_candidate_restore_and_retry_recheck_policy_without_copying_evidence(tmp_path):
    """Actual runtime persistence/retry, blocked provider and executor seams."""
    from unittest.mock import patch
    from fixtures.action_planning import signed_fixture
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
    from sylph_tr.runtime.api.server import _make_semantic_action_checkpoint
    from sylph_tr.compiler.semantic_action_policy import ACTION_PLANNING_POLICY_VERSION
    source='Explicit development signed challenge model.'
    env, plan=signed_fixture()
    projection=compile_semantic_action_plan(plan,env)
    runtime=_runtime(tmp_path)
    try:
        with patch.object(runtime,'_require_capability'), patch.object(runtime._task_executor,'submit'), patch.object(runtime,'_codex_app_readiness',return_value={'ready':True}):
            original=runtime.start_semantic_action_workflow(dict(natural_language=source,protocol_id='SignedChallenge',
                requirement_environment=env,provider='codex_app_cli',
                semantic_action_checkpoint=_make_semantic_action_checkpoint(plan,env,source_text=source)))
        old_ir=deepcopy(projection['typed_action_ir'])
        old_ir.pop('planning_policy_version')
        old_ir['typed_action_ir_sha256']=canonical_sha256({k:v for k,v in old_ir.items() if k!='typed_action_ir_sha256'})
        historical={**dict(original.result or {}), 'typed_action_ir':old_ir,'semantic_action_plan':plan,
            'status':'verified','accepted':True,'semantic_fidelity_passed':True,
            'executability_proved':True,'security_goal_proved':True,
            'requirement_stage':{'mode':'external_environment','protocol_id':'SignedChallenge'},
            'old_proof_marker':'history-only'}
        runtime._update_workflow_job(original.workflow_id,state='failed',result=historical)
        snapshot=runtime.artifacts_root/'generation-workflows'/original.workflow_id/'workflow.json'
        frozen=snapshot.read_bytes()
    finally: runtime.close()
    restored=_runtime(tmp_path)
    try:
        with patch.object(restored,'_call_generation_chat',side_effect=AssertionError('restore/retry must not call a model')):
            visible=restored.get_generation_workflow(original.workflow_id)
            public=visible.public_dict()
            assert not any(public[k] for k in ('accepted','semantic_fidelity_passed','executability_proved','security_goal_proved'))
            assert visible.result['old_proof_marker']=='history-only'
            with patch.object(restored,'_require_capability'), patch.object(restored._task_executor,'submit'), patch.object(restored,'_codex_app_readiness',return_value={'ready':True}):
                retried=restored.retry_generation_workflow(original.workflow_id)
        assert retried.retry_of==original.workflow_id and retried.workflow_id!=original.workflow_id
        assert retried.semantic_action_checkpoint['semantic_action_plan']==plan
        assert not (retried.result or {}).get('old_proof_marker')
        assert not retried.public_dict()['accepted']
        current=compile_semantic_action_plan(retried.semantic_action_checkpoint['semantic_action_plan'],retried.requirement_environment)
        assert current['typed_action_ir']['planning_policy_version']==ACTION_PLANNING_POLICY_VERSION
        assert snapshot.read_bytes()==frozen
    finally: restored.close()


def test_old_partial_review_is_readable_but_revalidation_rechecks_known_unsupported_fields(tmp_path):
    from unittest.mock import patch
    from unit.test_structured_requirement_review import semantic_proposal
    from sylph_tr.runtime.api.runtime_clarification import bind_clarification
    runtime = _runtime(tmp_path)
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0]['verification_trust_source'] = None
    proposal['semantic_plan']['shared_keys'] = [dict(key_id='K1', owners=['Alice', 'Bob'], kind='initial',
        initialization='at_most_once', instance_scope='session')]
    proposal['provenance'].append(dict(target='shared_keys/K1', quotes=[proposal['provenance'][0]['quotes'][0]]))
    draft = extract(runtime, proposal)
    legacy = deepcopy(draft)
    legacy['clarification_id'] = 'e' * 24
    legacy['diagnostic_policy_version'] = 'sylph-tr.review-diagnostics/10.0'
    legacy['issues'] = [i for i in legacy['issues'] if i['kind'] != 'unsupported_semantics']
    legacy['draft_sha256'] = canonical_sha256({k: v for k, v in legacy.items()
        if k not in ('clarification_id', 'draft_sha256', 'extraction')})
    runtime._contract_store.save_clarification(legacy['clarification_id'], 'draft', legacy)
    runtime.close()
    restored = _runtime(tmp_path)
    try:
        with patch.object(restored, '_call_generation_chat', side_effect=AssertionError('revalidation is offline')):
            visible = restored.get_requirement_clarification(legacy['clarification_id'])
            assert visible['status'] == 'needs_revalidation' and visible['generation_input'] is None
            with pytest.raises(ValueError, match='needs_revalidation'):
                bind_clarification(restored, dict(clarification_id=legacy['clarification_id']))
            current = restored.prepare_requirement_clarification(dict(intent='revalidate_structured_review',
                clarification_id=legacy['clarification_id']))
            assert current['status'] == 'unsupported_semantics'
            assert current['semantic_plan']['authentications'][0]['verification_trust_source'] is None
            assert current['semantic_plan']['shared_keys'][0]['instance_scope'] == 'session'
            assert any(i['kind'] == 'unsupported_semantics' and i['target'] == 'shared_keys/K1/instance_scope'
                       for i in current['issues'])
            assert not current['ready_to_resolve'] and not current['accepted']
            with pytest.raises(ValueError, match='unsupported_semantics'):
                resolve(restored, current)
            assert restored._contract_store.load_clarification(legacy['clarification_id'], 'draft') == legacy
    finally:
        restored.close()
