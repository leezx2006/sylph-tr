"""Confirmed existing protocols enter the canonical action path, not design search."""
from copy import deepcopy
import json
import os
from pathlib import Path
import threading
import pytest
from integration.test_review_provider_boundary_recovery import host
from integration.test_review_provenance_transport import inline_proposal as _inline_proposal
from unit.test_structured_requirement_review import review_request as _review_request, semantic_proposal as _semantic_proposal, SOURCE as _SOURCE
from unit.test_semantic_action_plan import base_plan
from sylph_tr.requirements.structured_requirement_review import build_review, resolve_review
from sylph_tr.requirements.protocol_document_contract import check_document_obligations
from sylph_tr.runtime.api.runtime_clarification import bind_clarification

SOURCE = _SOURCE + ' Bob explicitly reconstructs the signed transcript from his local identities and session challenge, and compares it with the received transcript before accepting.'


def review_request():
    return {**_review_request(), 'natural_language': SOURCE}


def semantic_proposal():
    result = _semantic_proposal()
    result['semantic_plan']['transcripts'].append(dict(transcript_id='auth_transcriptLocalAtBob', components=['alice_id', 'bob_id', 'challenge']))
    result['semantic_plan']['behavior_constraints'].append(dict(constraint_id='BobExplicitComparison', kind='compare',
        role='Bob', left_ref='auth_transcriptLocalAtBob', right_ref='auth_transcript',
        acceptance_id='BobAcceptance', input_message_id='AuthenticationMessage'))
    for row in result['provenance']: row['quotes'] = [SOURCE]
    result['provenance'].extend(dict(target=target, quotes=[SOURCE]) for target in
        ('transcripts/auth_transcriptLocalAtBob', 'behavior_constraints/BobExplicitComparison'))
    from current_requirements import source_atomic_groups
    result['semantic_plan']['atomic_groups']=source_atomic_groups(model_plan(),
        [r for r in result['semantic_plan']['behavior_constraints'] if r['kind']=='compare'])
    return result


def inline_proposal():
    return _inline_proposal(semantic_proposal())


def model_plan():
    """Hand-authored external response, never a production/reference-model shortcut."""
    plan = base_plan()
    for step in plan['steps']:
        for op in step['operations']:
            if op.get('key_ref') == 'alice_sk': op['key_ref'] = 'AliceAuthenticationSigningPrivateKey'
            if op.get('key_ref') == 'alice_pk': op['key_ref'] = 'AliceAuthenticationVerificationKey'
            if op.get('event_id') == 'AliceRunning': op['event_id'] = 'InjectiveAgreementRunning'
            if op.get('event_id') == 'BobCommit': op['event_id'] = 'InjectiveAgreementCommit'
    operations = plan['steps'][2]['operations']
    operations[2]['output_ref'] = 'auth_transcriptLocalAtBob'
    operations[3]['message_ref'] = 'auth_transcriptLocalAtBob'
    operations.insert(3, {'kind': 'compare_bound_field',
        'left_ref': 'auth_transcriptLocalAtBob', 'right_ref': 'auth_transcript'})
    return plan


def confirmed(runtime, http):
    http.enqueue(inline_proposal())
    draft = runtime.prepare_requirement_clarification({**review_request(),
        'task_mode': 'model_existing', 'provider': 'deepseek', 'model': 'public-fixture-model'})
    return runtime.resolve_requirement_clarification(draft['clarification_id'],
        {'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})


def test_existing_review_pins_structure_without_claiming_fidelity():
    draft = build_review({**review_request(), 'task_mode': 'model_existing'}, semantic_proposal())
    result = resolve_review(draft, {'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})
    wire = result['generation_input']
    assert wire is not None, result['issues']
    assert wire['task_mode'] == 'model_existing'
    assert wire['executable_operator_mode'] is False
    assert wire['operator_cegis_enabled'] is False
    assert wire['fixed_semantic_action_plan'] is None
    assert not result['accepted'] and not result['semantic_fidelity_passed']
    contract = wire['document_contract']
    assert contract['holes'] == []
    report = check_document_obligations(contract, source_text=SOURCE,
        artifacts={'requirement_environment': wire['requirement_environment']})
    assert report['constraints_satisfied']
    changed = deepcopy(wire['requirement_environment'])
    changed['messages'][1]['fields'] = ['challenge']
    assert not check_document_obligations(contract, source_text=SOURCE,
        artifacts={'requirement_environment': changed})['constraints_satisfied']


def test_handoff_supplies_only_local_reconstruction_names_not_new_protocol_choices():
    draft = build_review({**review_request(), 'task_mode': 'model_existing'}, semantic_proposal())
    result = resolve_review(draft, {'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})
    base = result['elaboration']['requirement_environment']
    derived = result['generation_input']['requirement_environment']
    assert derived['semantic_relations']['transcripts'].get('auth_transcriptLocalAtBob') == ['alice_id', 'bob_id', 'challenge']
    local = next(v for v in derived['values'] if v['id'] == 'auth_transcriptLocalAtBob')
    assert local['public'] is False and local['creator'] is None
    for field in ('messages', 'states', 'keys', 'events', 'security_goals', 'roles', 'provenance'):
        assert derived[field] == base[field]


@pytest.mark.parametrize('change', ['mode', 'contract', 'environment', 'operator', 'fixed', 'cegis'])
def test_client_cannot_change_confirmed_existing_handoff(host, change):
    runtime, http = host
    result = confirmed(runtime, http)
    assert result['generation_input'] is not None
    payload = {'clarification_id': result['clarification_id']}
    if change == 'mode': payload['task_mode'] = 'synthesize_new'
    if change == 'contract': payload['document_contract'] = None
    if change == 'environment': payload['requirement_environment'] = {}
    if change == 'operator': payload['executable_operator_mode'] = True
    if change == 'fixed': payload['fixed_semantic_action_plan'] = model_plan()
    if change == 'cegis': payload['operator_cegis_enabled'] = True
    with pytest.raises(ValueError, match='binding'):
        bind_clarification(runtime, payload)


def test_existing_review_reaches_actual_action_provider_and_bound_pipeline(host, monkeypatch, tmp_path):
    runtime, http = host
    result = confirmed(runtime, http)
    assert result['generation_input'] is not None
    # Only queue dispatch and external tools are substituted; admission, stored
    # receipt verification, compilation and document checking remain real.
    monkeypatch.setattr(runtime, '_require_capability', lambda *args: None)
    monkeypatch.setattr(runtime._task_executor, 'submit', lambda *args: None)
    job = runtime.start_semantic_action_workflow({'clarification_id': result['clarification_id'],
        'provider': 'deepseek', 'model': 'public-fixture-model', 'text_rag_enabled': False,
        'model_timeout_seconds': 90})
    assert job.task_mode == 'model_existing'
    assert job.fixed_semantic_action_plan is None
    seen = []
    def verify(**kwargs):
        from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
        compiled = compile_semantic_action_plan(kwargs['semantic_action_plan'], kwargs['requirement_environment'])
        report = check_document_obligations(kwargs['document_contract'], source_text=kwargs['source_text'],
            artifacts={'requirement_environment': kwargs['requirement_environment'],
                       'semantic_action_plan': kwargs['semantic_action_plan'],
                       'protocol_dsl': compiled['protocol_dsl']})
        assert report['constraints_satisfied']
        seen.append(compiled)
        return {'status': 'semantic_fidelity_required', 'accepted': False,
                'semantic_fidelity_passed': False, 'executability_proved': False, 'security_goal_proved': False}
    from sylph_tr.runtime.api import server
    monkeypatch.setattr(server, 'run_semantic_action_pipeline', verify)
    def no_design(*args, **kwargs): raise AssertionError('Existing protocol must not enter design search')
    monkeypatch.setattr(runtime, '_search_workflow_candidate', no_design)
    http.enqueue(model_plan())
    runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    final = runtime.get_generation_workflow(job.workflow_id)
    assert seen, final.error or final.result
    assert len(http.requests) == 2  # one extraction, one action generation; no reinterpretation
    request = json.loads(http.requests[-1]['messages'][-1]['content'])
    assert request['task_mode'] == 'model_existing'
    assert request['public_requirement_environment']['messages'][1]['fields'] == ['auth_transcript', 'alice_signature']
    assert 'security_goals' not in request['public_requirement_environment']
    assert not final.public_dict()['accepted']
    (tmp_path / 'provider-requests.json').write_text(json.dumps(http.requests, indent=2), encoding='utf8')
    retried = runtime.retry_generation_workflow(job.workflow_id)
    assert retried.retry_of == job.workflow_id
    assert retried.task_mode == 'model_existing' and retried.clarification_id == result['clarification_id']
    assert retried.document_contract == job.document_contract
    assert retried.requirement_environment == job.requirement_environment
    assert retried.executable_operator_mode is False and retried.operator_cegis_enabled is False
    from sylph_tr.runtime.api.runtime_clarification import validate_workflow_clarification
    validate_workflow_clarification(runtime, retried)
    runtime._update_workflow_job(retried.workflow_id, executable_operator_mode=True)
    with pytest.raises(ValueError, match='binding'):
        validate_workflow_clarification(runtime, retried)


def test_unconfirmed_existing_input_cannot_use_action_generation(host, monkeypatch):
    runtime, http = host
    monkeypatch.setattr(runtime, '_require_capability', lambda *args: None)
    monkeypatch.setattr(runtime._task_executor, 'submit', lambda *args: None)
    job = runtime.start_semantic_action_workflow({**review_request(), 'task_mode': 'model_existing',
        'provider': 'deepseek', 'model': 'public-fixture-model', 'text_rag_enabled': False})
    runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    assert job.result['status'] == 'source_requirement_rejected'
    assert not http.requests


def test_unknown_existing_requirement_still_blocks_generation():
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0]['verification_trust_source'] = None
    draft = build_review({**review_request(), 'task_mode': 'model_existing'}, proposal)
    result = resolve_review(draft, {'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})
    assert result['status'] == 'needs_clarification' and result['generation_input'] is None


def test_internal_alias_collision_allocates_fresh_name_without_overwriting_input():
    proposal = _semantic_proposal()
    declaration = 'A public payload named auth_transcriptLocalAtBob is present.'
    request = {**review_request(), 'natural_language': SOURCE + ' ' + declaration, 'task_mode': 'model_existing'}
    proposal['semantic_plan']['base_values'].append({'value_id':'auth_transcriptLocalAtBob',
        'kind':'payload','source':'public','source_role':None})
    proposal['provenance'].append({'target':'base_values/auth_transcriptLocalAtBob','quotes':[declaration]})
    unknown = deepcopy(proposal)
    unknown['provenance'][-1]['quotes'] = [SOURCE]
    unknown_draft = build_review({**review_request(), 'task_mode': 'model_existing'}, unknown)
    rejected = resolve_review(unknown_draft, {'draft_sha256': unknown_draft['draft_sha256'], 'confirmed': True, 'patches': []})
    # Evidence policy 3.0 permits explicitly reviewed lexical gaps, while
    # preserving the gap and all independent acceptance requirements.
    assert rejected['status'] == 'resolved_requires_fidelity_review' and rejected['generation_input']
    assert not rejected['accepted'] and not rejected['semantic_fidelity_passed']
    assert any(i['kind']=='review_hint' and not i['blocking'] for i in rejected['issues'])
    assert rejected['provenance']['base_values/auth_transcriptLocalAtBob']['evidence_review']['missing_concepts'] == ['value_subject']
    draft = build_review(request, proposal)
    result = resolve_review(draft, {'draft_sha256':draft['draft_sha256'],'confirmed':True,'patches':[]})
    assert result['status'] == 'resolved_requires_fidelity_review', result['issues']
    assert result['generation_input'] is not None
    env = result['generation_input']['requirement_environment']
    original = next(v for v in env['values'] if v['id']=='auth_transcriptLocalAtBob')
    assert original['type']['kind']=='Payload' and original['public'] is True
    assert env['semantic_relations']['transcripts']['auth_transcriptLocalAtBob2'] == ['alice_id','bob_id','challenge']
    assert result == resolve_review(draft, {'draft_sha256':draft['draft_sha256'],'confirmed':True,'patches':[]})


@pytest.mark.skipif(os.environ.get('SYLPH_THREE_FIX_REAL') != '1', reason='opt-in isolated real prover run')
def test_existing_review_generated_actions_through_real_canonical_tamarin(host, monkeypatch, tmp_path):
    runtime, http = host
    runtime.tamarin = str(Path('tools/environment/tamarin-wsl.cmd').resolve())
    result = confirmed(runtime, http)
    monkeypatch.setattr(runtime, '_require_capability', lambda *args: None)
    monkeypatch.setattr(runtime._task_executor, 'submit', lambda *args: None)
    job = runtime.start_semantic_action_workflow({'clarification_id': result['clarification_id'],
        'provider': 'deepseek', 'model': 'public-fixture-model', 'text_rag_enabled': False,
        'model_timeout_seconds': 90, 'proof_timeout_seconds': 180,
        'rule_seal_timeout_seconds': 120, 'static_timeout_seconds': 120})
    http.enqueue(model_plan())
    runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    final = runtime.get_generation_workflow(job.workflow_id)
    report = {'confirmation': result, 'job': final.public_dict(), 'result': final.result,
        'provider_requests': http.requests, 'real_llm_calls': 0, 'fixed_provider_responses': 2}
    (tmp_path / 'existing-review-real.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf8')
    assert final.result.get('rule_seal_report', {}).get('passed'), final.error or final.result
    assert final.result.get('executability_proved'), final.result
    assert final.result.get('security_goal_proved'), final.result
    assert not final.result.get('semantic_fidelity_passed')
    assert not final.public_dict()['accepted']
    assert len(http.requests) == 2
