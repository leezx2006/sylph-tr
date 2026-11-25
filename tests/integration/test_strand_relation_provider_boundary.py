"""Fixed transport only; real runtime, provider wire, revision and host checks."""
from copy import deepcopy
import json

from integration.test_review_provider_boundary_recovery import (
    host, request, inline_proposal, correction_request, patch_content)
from sylph_tr.hashing import canonical_sha256
from current_requirements import current_import_fixture
from pathlib import Path
import pytest
import threading
from unittest.mock import patch


@pytest.mark.parametrize('relative', ['requirements/requirement_relation_analysis.py', 'compiler/semantic_analysis.py'])
def test_relation_implementation_participates_in_runtime_identity(relative, monkeypatch):
    from sylph_tr.runtime.api import server
    target = (server.PACKAGE_ROOT / relative).resolve()
    original = server._sha256_file
    original_read = Path.read_bytes
    before = server._generation_runtime_code_sha256(), server._verification_semantics_sha256()
    monkeypatch.setattr(server, '_sha256_file', lambda p: 'b' * 64 if Path(p).resolve() == target else original(p))
    monkeypatch.setattr(Path, 'read_bytes', lambda p: original_read(p) + (b'\n#changed\n' if p.resolve() == target else b''))
    assert server._generation_runtime_code_sha256() != before[0]
    assert server._verification_semantics_sha256() != before[1]


def test_correction_wire_contains_transitive_host_relations_and_rebinds_child(host):
    runtime, http = host
    wire_proposal = inline_proposal()
    wire_proposal['semantic_plan']['transcripts'][0]['components'] = ['not_declared']
    http.enqueue(wire_proposal)
    parent = request(runtime)
    before = deepcopy(parent)
    assert parent['status'] == 'extraction_invalid'
    target = 'transcripts/auth_transcript/components'
    http.enqueue(patch_content(target, ['alice_id', 'bob_id', 'challenge']))
    child = correction_request(runtime, parent, [target])
    sent = json.loads(http.requests[-1]['messages'][-1]['content'])
    context = sent['dependency_context']
    assert 'security_intents/InjectiveAgreement' in context['related_objects']
    assert 'authentications/AliceAuthentication' in context['related_objects']
    assert context['relation_analysis']['binding']['parent_draft_sha256'] == parent['draft_sha256']
    assert context['relation_analysis']['claim'] == 'conservative_related_range_not_root_cause'
    assert context['immutable_targets'] == []
    assert sent['allowed_targets'] == [target]
    assert child['parent_draft_sha256'] == parent['draft_sha256']
    assert parent == before
    assert child['status'] == 'needs_outline_confirmation', child['issues']
    assert child['relation_analysis']['binding']['semantic_plan_sha256'] == canonical_sha256(child['semantic_plan'])
    assert child['relation_analysis']['binding'] != parent['relation_analysis']['binding']
    assert not child['accepted'] and not child['semantic_fidelity_passed']
    assert len(http.requests) == 2
    # Public fixtures contain no oracle/reference model. The serialized wire is the evidence.
    root = runtime.artifacts_root / 'strand-boundary'
    root.mkdir()
    (root / 'correction-wire.json').write_text(json.dumps(http.requests[-1], indent=2), encoding='utf-8')
    (root / 'parent-and-child.json').write_text(json.dumps({'parent': parent, 'child': child}, indent=2), encoding='utf-8')


def test_generation_and_candidate_repair_use_current_host_analysis_at_provider_wire(host):
    from unit.test_semantic_action_plan import base_environment, base_plan
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
    from sylph_tr.runtime.api import server
    runtime, http = host
    env, good = base_environment(), base_plan()
    env['security_goals'][0]['id'] = 'PRIVATE_HOST_GOAL_SENTINEL'
    source = 'Alice signs identities and the challenge. Bob verifies once.'
    env = current_import_fixture(env, source)
    # Rename the explicit source-goal references together with the goal itself.
    env['source_semantics']['goal_contexts'][0]['goal_id'] = 'PRIVATE_HOST_GOAL_SENTINEL'
    env['source_semantics']['behavior_constraints'][0]['goal_id'] = 'PRIVATE_HOST_GOAL_SENTINEL'
    bad = deepcopy(good)
    bad['steps'][-1]['operations'][3]['key_ref'] = 'alice_sk'
    http.enqueue(good)
    http.enqueue({'schema_version': 'sylph-tr.semantic-action-plan-patch/1.0',
        'protocol_id': good['protocol_id'], 'step_id': good['steps'][-1]['step_id'],
        'operations': good['steps'][-1]['operations']})
    compiled = []
    def evaluate(**kwargs):
        try:
            compile_semantic_action_plan(kwargs['semantic_action_plan'], kwargs['requirement_environment'])
        except SemanticActionError as error:
            return {'status': 'semantic_action_rejected', 'accepted': False, 'diagnostic': error.to_data()}
        compiled.append(deepcopy(kwargs['semantic_action_plan']))
        return {'status': 'semantic_fidelity_required', 'accepted': False, 'semantic_fidelity_passed': False,
            'executability_proved': False, 'security_goal_proved': False, 'proofs': []}
    payload = {'natural_language': source,
            'requirement_environment': env, 'provider': 'deepseek', 'model': 'public-fixture-model',
            'model_timeout_seconds': 90, 'task_mode': 'synthesize_new', 'text_rag_enabled': False,
            'executable_operator_mode': False, 'signature_goal_mode': False, 'confirm_model_calls': True}
    with patch.object(runtime, '_require_capability'), patch.object(runtime._task_executor, 'submit'):
        job = runtime.start_semantic_action_workflow(payload)
    with patch.object(server, 'run_semantic_action_pipeline', side_effect=evaluate):
        runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    # Independently seeded invalid checkpoint tests the actual repair interface;
    # it is not evidence that this provider generated the invalid plan.
    checkpoint = server._make_semantic_action_checkpoint(bad, job.requirement_environment, source_text=payload['natural_language'])
    with patch.object(runtime, '_require_capability'), patch.object(runtime._task_executor, 'submit'):
        job = runtime.start_semantic_action_workflow(payload, semantic_action_checkpoint=checkpoint)
    with patch.object(server, 'run_semantic_action_pipeline', side_effect=evaluate):
        runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    final = runtime.get_generation_workflow(job.workflow_id)
    assert len(http.requests) == 2, (final.error, final.result)
    assert compiled == [good, good], (final.error, final.result)
    first, repair = [json.loads(w['messages'][-1]['content']) for w in http.requests]
    assert first['dependency_context']['semantic_analysis']['status'] == 'not_run'
    context = repair['dependency_context']['semantic_analysis']
    assert context['stage'] == 'candidate_static'
    assert context['binding']['candidate_sha256'] == canonical_sha256(bad)
    assert context['repair_context']['focus']
    assert context['execution_trace']['status'] == 'not_provided'
    assert context['repair_context']['rollback'] is None
    assert repair['repair_authority']['binding']['parent_candidate_sha256'] == canonical_sha256(bad)
    assert 'PRIVATE_HOST_GOAL_SENTINEL' not in json.dumps(http.requests)
    assert not final.public_dict()['accepted']
    (runtime.artifacts_root / 'generation-repair-wire.json').write_text(json.dumps(http.requests, indent=2), encoding='utf-8')
