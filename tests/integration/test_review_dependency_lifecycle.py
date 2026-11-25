from unit.test_source_semantics import mac_requirements
from sylph_tr.requirements.requirement_relation_analysis import review_relation_analysis
from sylph_tr.hashing import text_sha256
"""Typed review dependencies and real host lifecycle regression controls.

Hand-authored inputs; provider/executor work is blocked; no security proof.
"""
from copy import deepcopy
from pathlib import Path
import json
import os
import socket
from unittest.mock import patch

import pytest

from unit.test_structured_requirement_review import semantic_proposal, review_request, SOURCE, confirm
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.structured_requirement_review import build_review, inherit_name_resolutions
from sylph_tr.requirements.requirement_relation_analysis import related_requirement_context
from sylph_tr.requirements.requirement_review_correction import correction_context
from sylph_tr.requirements.review_choice_policy import verification_dependency_sha256
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_structured_requirement_review_runtime import extract, resolve, queue
from integration.test_review_decision_flow import decision_payload, CONTEXT, GOAL
from integration.test_requirement_clarification_runtime import isolate_host_configuration  # noqa: F401

def record(name, value):
    directory = Path(os.environ['_DEPENDENCY_TEST_EVIDENCE'])
    (directory/(name+'.json')).write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf-8')


@pytest.fixture(autouse=True)
def evidence_directory(tmp_path, monkeypatch):
    monkeypatch.setenv('_DEPENDENCY_TEST_EVIDENCE', str(tmp_path))


@pytest.fixture(autouse=True)
def offline_only(monkeypatch):
    from sylph_tr.runtime.api.server import BenchmarkApiRuntime
    monkeypatch.setattr(BenchmarkApiRuntime, '_call_generation_chat',
                        lambda *a, **kw: pytest.fail('Unexpected real model dispatch'))
    original_connect = socket.socket.connect
    def connect(sock, address):
        if isinstance(address, tuple) and address[0] not in ('127.0.0.1', 'localhost', '::1'):
            pytest.fail('Unexpected non-loopback connection')
        return original_connect(sock, address)
    monkeypatch.setattr(socket.socket, 'connect', connect)


def review(p=None):
    return build_review(review_request(), p or semantic_proposal())


def test_atomic_nested_operation_dependencies_are_visible():
    d = review()
    graph, reach, _ = related_requirement_context(d, ['base_values/challenge/kind'])
    record('atomic-nested-edges', dict(graph=graph, reach=reach))
    assert 'atomic_groups/BobChallengeAtomic' in reach['forward_impact'], (
        'fresh_value/create_state/send_message refs are inside operations, but graph only reads top-level fields')


def test_receive_occurrence_changes_invalidate_goal_confirmation():
    parent = confirm(review())
    p = semantic_proposal()
    occurrence = next(r for r in p['semantic_plan']['behavior_constraints']
                      if r['constraint_id'] == 'AuthenticationMessageReceive')
    occurrence['occurrence'] = 'optional'
    child = review(p)
    inherit_name_resolutions(parent, child)
    _, reach, _ = related_requirement_context(child, ['behavior_constraints/AuthenticationMessageReceive/occurrence'])
    record('receive-goal-impact', dict(parent_status=parent['status'], child_status=child['status'],
        issues=child['issues'], impact=child['confirmation_impact'], reach=reach))
    assert 'security_intents/InjectiveAgreement' in child['confirmation_impact']['needs_reconfirmation']


def test_atomic_scope_change_invalidates_affected_goal_confirmation():
    parent = confirm(review())
    p = semantic_proposal()
    group = p['semantic_plan']['atomic_groups'][-1]
    operation = group['operations'].pop(0)
    p['semantic_plan']['atomic_groups'].append(dict(group_id='SeparatedConsume', role='Bob', operations=[operation]))
    p['provenance'].append(dict(target='atomic_groups/SeparatedConsume', quotes=[SOURCE]))
    child = review(p)
    inherit_name_resolutions(parent, child)
    record('atomic-confirmation-impact', dict(status=child['status'], issues=child['issues'],
        impact=child['confirmation_impact'], semantic_plan=child['semantic_plan']))
    assert 'security_intents/InjectiveAgreement' in child['confirmation_impact']['needs_reconfirmation']


def test_initial_shared_holders_are_dependencies():
    p = semantic_proposal()
    p['semantic_plan']['roles'].append(dict(role_id='Charlie'))
    p['semantic_plan']['base_values'].append(dict(value_id='seed', kind='payload', source='initial', source_role='Alice',
        initialization=dict(policy='at_most_once', instance_scope='global', holders=['Alice', 'Charlie'])))
    extra = ' Charlie is a participant. Alice initially provides seed as a payload shared with Charlie; the initial value uses at_most_once registration with global instance scope.'
    p['provenance'] += [dict(target=t, quotes=[extra.strip()]) for t in ('roles/Charlie', 'base_values/seed')]
    d = build_review({**review_request(), 'natural_language':SOURCE+extra}, p)
    assert not d['issues'], d['issues']
    _, reach, _ = related_requirement_context(d, ['roles/Charlie'])
    record('nested-holder-impact', dict(status=d['status'], issues=d['issues'], reach=reach, graph=d['relation_analysis']))
    assert 'base_values/seed' in reach['forward_impact']


def test_threat_policy_has_graph_node_and_correction_context():
    d = review()
    context = correction_context(d, ['threat_model'])
    record('threat-graph-context', dict(graph=d['relation_analysis'], context=context))
    assert context['relation_analysis']['focus'], 'A selectable correction field produces an empty graph focus'


def test_enum_word_does_not_create_confirmation_dependency():
    p = semantic_proposal()
    source = SOURCE + ' A public request payload is available.'
    request = {**review_request(), 'natural_language': source}
    p['semantic_plan']['base_values'].append(dict(value_id='linear', kind='payload', source='public', source_role=None))
    p['provenance'].append(dict(target='base_values/linear', quotes=['A public request payload is available.']))
    parent = confirm(build_review(request, p))
    assert parent['status'] == 'resolved_requires_fidelity_review'
    p['semantic_plan']['base_values'][-1]['kind'] = 'request'
    child = build_review(request, p)
    inherit_name_resolutions(parent, child)
    _, reach, _ = related_requirement_context(child, ['base_values/linear'])
    record('enum-collision', dict(parent_status=parent['status'], child_status=child['status'],
        impact=child['confirmation_impact'], graph_reach=reach))
    assert 'states/PendingChallenge' in child['confirmation_impact']['unchanged']


def test_enum_word_does_not_change_verification_choice_hash():
    p = semantic_proposal()['semantic_plan']
    p['base_values'].append(dict(value_id='linear', kind='payload', source='public', source_role=None))
    a = verification_dependency_sha256(p, GOAL+'/verified_ref', 'verified_auth')
    p['base_values'][-1]['kind'] = 'request'
    b = verification_dependency_sha256(p, GOAL+'/verified_ref', 'verified_auth')
    record('enum-choice-hash', dict(before=a, after=b))
    assert a == b


def test_changed_source_citation_drops_its_historical_confirmation():
    parent = confirm(review())
    p = semantic_proposal()
    target = 'authentications/AliceAuthentication'
    next(r for r in p['provenance'] if r['target'] == target)['quotes'] = ["Bob trusts Alice's registered key."]
    child = review(p)
    inherit_name_resolutions(parent, child)
    record('provenance-confirmation', dict(old=parent['provenance'][target], new=child['provenance'][target],
        issues=child['issues'], impact=child['confirmation_impact']))
    assert target in child['confirmation_impact']['needs_reconfirmation']


@pytest.mark.parametrize('restart', [False, True])
def test_local_changed_choice_can_be_reconfirmed_in_real_host(tmp_path, restart):
    runtime = _runtime(tmp_path)
    try:
        p = semantic_proposal()
        p['semantic_plan']['security_intents'][0]['verified_ref'] = None
        parent = extract(runtime, p)
        linked = runtime.prepare_requirement_clarification(decision_payload(parent, GOAL+'/verified_ref', 'verified_auth', context=CONTEXT))
        reason = 'Explicitly change key registration to at most once.'
        child = runtime.prepare_requirement_clarification(dict(intent='patch_structured_review',
            clarification_id=linked['clarification_id'], draft_sha256=linked['draft_sha256'], supplement=reason,
            patches=[dict(target='authentications/AliceAuthentication/key_initialization', value='at_most_once',
                          source_quotes=[], supplement_quotes=[reason])]))
        assert any(i['code'] == 'review.choice_dependency_changed' for i in child['issues'])
        if restart:
            runtime.close()
            runtime = _runtime(tmp_path)
            child = runtime.get_requirement_clarification(child['clarification_id'])
        refreshed = runtime.prepare_requirement_clarification(decision_payload(child, GOAL+'/verified_ref', 'verified_auth', context=CONTEXT))
        record('real-host-choice-reconfirmation-'+str(restart), dict(linked=linked, child=child, refreshed=refreshed))
        assert not refreshed.get('correction_failed'), refreshed['issues']
        assert not any(i['code'] == 'review.choice_dependency_changed' for i in refreshed['issues'])
        assert len(refreshed['issue_decisions']) == 1
        assert refreshed['issue_decision_history'][-1]['dependency_sha256'] == linked['issue_decisions'][0]['dependency_sha256']
        assert refreshed['issue_decisions'][0]['dependency_sha256'] != linked['issue_decisions'][0]['dependency_sha256']
        completed = resolve(runtime, refreshed)
        assert completed['generation_input'] is not None
        assert completed['issue_decision_history'] == refreshed['issue_decision_history']
        assert runtime.get_requirement_clarification(linked['clarification_id']) == linked

    finally:
        runtime.close()


def test_saved_graph_rule_update_is_not_silently_current(tmp_path, monkeypatch):
    import sylph_tr.requirements.requirement_relation_analysis as relations
    runtime = _runtime(tmp_path)
    draft = extract(runtime)
    old_graph = draft['relation_analysis']
    runtime.close()
    monkeypatch.setattr(relations, 'RELATION_RULE_VERSION', old_graph['binding']['analysis_rule_version'] + '-audit-update')
    restored = _runtime(tmp_path)
    try:
        visible = restored.get_requirement_clarification(draft['clarification_id'])
        fresh_graph, _, _ = related_requirement_context(visible, ['base_values/challenge'])
        record('restored-graph-policy', dict(visible_status=visible['status'],
            visible_graph_version=visible['relation_analysis']['binding']['analysis_rule_version'],
            current_graph_version=fresh_graph['binding']['analysis_rule_version']))
        assert (visible['status'] == 'needs_revalidation' or
            visible['relation_analysis']['binding']['analysis_rule_version'] == relations.RELATION_RULE_VERSION)
    finally:
        restored.close()


def test_saving_restoring_new_draft_never_inherits_execution_authority(tmp_path):
    runtime = _runtime(tmp_path)
    draft = extract(runtime)
    parent = resolve(runtime, draft)
    revised = runtime.prepare_requirement_clarification(dict(intent='revise_structured_review', clarification_id=parent['clarification_id']))
    reason = 'Replace the source quote with the exact key statement.'
    index = next(i for i, r in enumerate(revised['proposal']['provenance']) if r['target'] == 'authentications/AliceAuthentication')
    child = runtime.prepare_requirement_clarification(dict(intent='patch_structured_review',
        clarification_id=revised['clarification_id'], draft_sha256=revised['draft_sha256'],
        patches=[dict(target=f'provenance/{index}/quotes', value=["Bob trusts Alice's registered key."], source_quotes=[SOURCE], supplement_quotes=[])]))
    runtime.close()
    restored = _runtime(tmp_path)
    try:
        from sylph_tr.runtime.api.runtime_clarification import bind_clarification
        visible = restored.get_requirement_clarification(child['clarification_id'])
        record('restore-unconfirmed-child', dict(status=visible['status'], impact=visible.get('confirmation_impact'), issues=visible['issues']))
        assert visible['status'] != 'resolved_requires_fidelity_review'
        with pytest.raises(ValueError):
            bind_clarification(restored, dict(clarification_id=child['clarification_id']))
        assert restored.get_requirement_clarification(parent['clarification_id']) == parent
    finally:
        restored.close()


def test_changed_candidate_is_blocked_on_restore_retry_and_execution(tmp_path):
    from sylph_tr.runtime.api.runtime_clarification import validate_workflow_clarification
    runtime = _runtime(tmp_path)
    resolved = resolve(runtime, extract(runtime))
    job = queue(runtime, resolved)
    runtime._update_workflow_job(job.workflow_id, state='failed', result={
        'status':'verified', 'accepted':True, 'semantic_fidelity_passed':True,
        'executability_proved':True, 'security_goal_proved':True})
    path = runtime.artifacts_root/'generation-workflows'/job.workflow_id/'workflow.json'
    runtime.close()
    payload = json.loads(path.read_text(encoding='utf-8'))
    payload['input']['requirement_environment']['states'][0]['access_roles'] = []
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding='utf-8')
    original = path.read_bytes()
    restored = _runtime(tmp_path)
    try:
        visible = restored.get_generation_workflow(job.workflow_id)
        record('revoked-state-restore', visible.public_dict())
        assert not visible.public_dict()['accepted']
        assert visible.state == 'blocked'
        with pytest.raises(ValueError):
            validate_workflow_clarification(restored, visible)
        with pytest.raises(ValueError):
            restored.retry_generation_workflow(job.workflow_id)
        assert path.read_bytes() == original
    finally:
        restored.close()


def test_unchanged_current_retry_starts_without_old_evidence(tmp_path):
    runtime = _runtime(tmp_path)
    resolved = resolve(runtime, extract(runtime))
    job = queue(runtime, resolved)
    runtime._update_workflow_job(job.workflow_id, state='failed', result={
        'status':'verified', 'accepted':True, 'semantic_fidelity_passed':True,
        'executability_proved':True, 'security_goal_proved':True, 'old_audit_marker':'must-not-copy'})
    runtime.close()
    restored = _runtime(tmp_path)
    try:
        with patch.object(restored, '_require_capability'), patch.object(restored, '_codex_app_readiness', return_value={'ready':True}), patch.object(restored._task_executor,'submit'):
            retried = restored.retry_generation_workflow(job.workflow_id)
        record('clean-retry', dict(prior=restored.get_generation_workflow(job.workflow_id).public_dict(), new=retried.public_dict()))
        assert retried.workflow_id != job.workflow_id
        assert retried.clarification_id == resolved['clarification_id']
        assert not retried.public_dict()['accepted']
        assert 'old_audit_marker' not in json.dumps(retried.result)
    finally:
        restored.close()


def test_state_permission_and_threat_change_drop_dependent_confirmation():
    parent = confirm(review())
    p = semantic_proposal()
    p['semantic_plan']['states'][0]['access_roles'] = []
    child = review(p)
    inherit_name_resolutions(parent, child)
    assert 'security_intents/InjectiveAgreement' in child['confirmation_impact']['needs_reconfirmation']
    p = semantic_proposal()
    p['semantic_plan']['modeling_abstractions'].append('An explicitly added audit assumption.')
    global_child = review(p)
    inherit_name_resolutions(parent, global_child)
    assert global_child['confirmation_impact']['unchanged'] == []
    record('positive-confirmation-controls', dict(permission=child['confirmation_impact'], global_change=global_child['confirmation_impact']))


def test_full_source_fingerprint_covers_dependency_policy(monkeypatch):
    from sylph_tr.runtime.api import server
    target = Path('src/sylph_tr/requirements/review_choice_policy.py').resolve()
    a = dict(runtime=server._generation_runtime_code_sha256(), verification=server._verification_semantics_sha256(),
        full=server._server_source_identity(Path.cwd()))
    original_hash, original_read = server._sha256_file, Path.read_bytes
    monkeypatch.setattr(server, '_sha256_file', lambda p: 'b'*64 if Path(p).resolve()==target else original_hash(p))
    monkeypatch.setattr(Path, 'read_bytes', lambda p: original_read(p)+(b'\n# audit code delta\n' if p.resolve()==target else b''))
    b = dict(runtime=server._generation_runtime_code_sha256(), verification=server._verification_semantics_sha256(),
        full=server._server_source_identity(Path.cwd()))
    record('identity-defense', dict(before=a, after=b))
    assert a['runtime'] != b['runtime']
    assert a['verification'] != b['verification']
    assert not b['full']['matches_repository']
    assert a['full']['repository_source_fingerprint'] != b['full']['repository_source_fingerprint']


def test_shared_signature_key_registration_affects_both_relations():
    p = semantic_proposal()
    auth = p['semantic_plan']['authentications'][0]
    auth['key_pair_id'] = 'SharedPair'
    other = deepcopy(auth)
    other.update(authentication_id='SecondAuth', evidence_ref='signature2', verified_ref='verified2')
    p['semantic_plan']['authentications'].append(other)
    p['provenance'].append(dict(target='authentications/SecondAuth', quotes=[SOURCE]))
    d = review(p)
    assert not d['issues']
    _, reach, _ = related_requirement_context(d, ['authentications/AliceAuthentication/key_initialization'])
    p['semantic_plan']['authentications'][0]['key_initialization'] = 'at_most_once'
    changed = review(p)
    record('asymmetric-shared-key-alias', dict(graph=d['relation_analysis'], reach=reach, changed_issues=changed['issues']))
    assert any(i['code'] == 'requirement_plan.key_initialization_conflict' for i in changed['issues'])
    assert 'authentications/SecondAuth' in reach['forward_impact']


def test_partial_receive_bindings_do_not_hide_known_substitutions():
    from integration.test_semantic_action_server_adapter import explicit_operator_requirement_plan
    p = semantic_proposal()
    p['semantic_plan'] = explicit_operator_requirement_plan()
    # Same source fixture plus citations for its explicitly authored comparison.
    for group, identity in [('transcripts','transcript_id'), ('behavior_constraints','constraint_id')]:
        known = {r['target'] for r in p['provenance']}
        p['provenance'] += [dict(target=f'{group}/{r[identity]}', quotes=[SOURCE])
            for r in p['semantic_plan'][group] if f'{group}/{r[identity]}' not in known]
    d = review(p)
    graph, reach, _ = related_requirement_context(d, ['behavior_constraints/AuthenticationMessageReceive/receive_fields'])
    record('receive-binding-context', dict(status=d['status'], issues=d['issues'], graph=graph, reach=reach))
    assert 'behavior_constraints/CompareExpectedPayload' in reach['forward_impact']


def test_valid_snapshot_edit_and_rehashed_checkpoint_cannot_reuse_old_authority(tmp_path):
    from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
    from sylph_tr.runtime.api.runtime_clarification import validate_workflow_clarification
    from sylph_tr.hashing import text_sha256
    runtime = _runtime(tmp_path)
    resolved = resolve(runtime, extract(runtime))
    job = queue(runtime, resolved)
    runtime._update_workflow_job(job.workflow_id, state='failed', result={'status':'verified',
        'accepted':True, 'semantic_fidelity_passed':True, 'executability_proved':True, 'security_goal_proved':True})
    path = runtime.artifacts_root/'generation-workflows'/job.workflow_id/'workflow.json'
    runtime.close()
    payload = json.loads(path.read_text(encoding='utf-8'))
    plan = deepcopy(resolved['semantic_plan'])
    plan['authentications'][0]['key_initialization'] = 'at_most_once'
    changed_env = elaborate_requirement_semantic_plan(plan, source_text=SOURCE)['requirement_environment']
    payload['input']['requirement_environment'] = changed_env
    payload['input']['requirement_checkpoint'] = dict(schema_version='sylph-tr.requirement-checkpoint/1.0',
        natural_language_sha256=text_sha256(SOURCE), requirement_semantic_plan=plan,
        requirement_semantic_plan_sha256=canonical_sha256(plan), requirement_environment_sha256=canonical_sha256(changed_env))
    if payload.get('_semantic_action_result'):
        # Even recomputing the ordinary result hash must grant no host authority.
        payload['_semantic_action_result']['sha256'] = canonical_sha256(payload['_semantic_action_result']['result'])
    path.write_text(json.dumps(payload,ensure_ascii=False),encoding='utf-8')
    raw = path.read_bytes()
    restored = _runtime(tmp_path)
    try:
        visible = restored.get_generation_workflow(job.workflow_id)
        assert visible is not None
        with pytest.raises(ValueError):
            validate_workflow_clarification(restored, visible)
        assert not visible.public_dict()['accepted']
        with patch.object(restored,'_require_capability'), patch.object(restored,'_codex_app_readiness',return_value={'ready':True}), patch.object(restored._task_executor,'submit'):
            retried = restored.retry_generation_workflow(job.workflow_id)
        record('valid-rehashed-checkpoint', dict(changed_checkpoint=payload['input']['requirement_checkpoint'],
            restored=visible.public_dict(), retried=retried.public_dict()))
        assert retried.requirement_environment == resolved['generation_input']['requirement_environment']
        assert not retried.public_dict()['accepted']
        assert path.read_bytes() == raw
    finally:
        restored.close()



def test_public_revision_does_not_allow_confirmed_complete_semantics_to_change(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        original = resolve(runtime, extract(runtime))
        revised = runtime.prepare_requirement_clarification(dict(intent='revise_structured_review',
            clarification_id=original['clarification_id']))
        patched = runtime.prepare_requirement_clarification(dict(intent='patch_structured_review',
            clarification_id=revised['clarification_id'], draft_sha256=revised['draft_sha256'],
            patches=[dict(target='atomic_groups/BobAcceptAtomic/operations', value=[], source_quotes=[SOURCE], supplement_quotes=[])]))
        assert patched['correction_failed']
        assert patched['semantic_plan'] == original['semantic_plan']
        assert runtime.get_requirement_clarification(original['clarification_id']) == original
        out=Path(os.environ['_DEPENDENCY_TEST_EVIDENCE'])
        out.mkdir(exist_ok=True)
        (out/'public-revision-guard.json').write_text(json.dumps(dict(original=original, revised=revised, rejected=patched),ensure_ascii=False,indent=2),encoding='utf-8')
    finally:
        runtime.close()


def test_mac_shared_key_identity_edges_remain_distinct():
    plan = mac_requirements(reuse=False)
    graph = review_relation_analysis(plan, {}, [], source_sha256=text_sha256('Explicit offline audit'),
        task_mode='synthesize_new', protocol_id=plan['protocol_id'])
    for key_id, auth in [('K1','AliceAuthentication'), ('K2','SecondMac')]:
        assert any(e['source']=='shared_keys/'+key_id and e['target']=='authentications/'+auth
                   and e['path'].endswith('/shared_key_id') for e in graph['edges'])
    assert not any(e['source']=='shared_keys/K1' and e['target']=='authentications/SecondMac' for e in graph['edges'])


@pytest.fixture
def invalidated_choice(tmp_path):
    runtime = _runtime(tmp_path)
    p = semantic_proposal()
    p['semantic_plan']['security_intents'][0]['verified_ref'] = None
    linked = runtime.prepare_requirement_clarification(decision_payload(
        extract(runtime, p), GOAL+'/verified_ref', 'verified_auth', context=CONTEXT))
    reason = 'Explicitly change the registration policy to at_most_once.'
    child = runtime.prepare_requirement_clarification(dict(intent='patch_structured_review',
        clarification_id=linked['clarification_id'], draft_sha256=linked['draft_sha256'], supplement=reason,
        patches=[dict(target='authentications/AliceAuthentication/key_initialization',value='at_most_once',
                      source_quotes=[],supplement_quotes=[reason])]))
    assert any(i['code']=='review.choice_dependency_changed' for i in child['issues'])
    try:
        yield runtime, linked, child
    finally:
        runtime.close()


def test_reconfirmation_does_not_expand_model_or_generic_patch_authority(invalidated_choice):
    from sylph_tr.requirements.requirement_review_correction import apply_correction, correction_fields
    runtime, linked, child = invalidated_choice
    payload = decision_payload(child, GOAL+'/verified_ref', 'verified_auth', context=CONTEXT)
    assert not any(f['target']==GOAL+'/verified_ref' for f in correction_fields(child))
    with pytest.raises(ValueError, match='scope'):
        apply_correction(child,dict(patches=payload['patches']),[GOAL+'/verified_ref'],payload['supplement'])
    ordinary = {k:v for k,v in payload.items() if k!='issue_decisions'}
    rejected = runtime.prepare_requirement_clarification(ordinary)
    assert rejected['correction_failed'] and rejected['semantic_plan']==child['semantic_plan']
    stale = deepcopy(payload); stale['draft_sha256']=linked['draft_sha256']
    with pytest.raises(ValueError, match='binding'):
        runtime.prepare_requirement_clarification(stale)
    forged = deepcopy(payload); forged['issue_decisions'][0]['dependency_sha256']='0'*64
    failed = runtime.prepare_requirement_clarification(forged)
    assert failed['correction_failed']
    renewed = runtime.prepare_requirement_clarification(payload)
    assert not renewed.get('correction_failed')
    assert runtime.get_requirement_clarification(child['clarification_id']) == child


def test_verification_choice_binds_evidence_and_atomic_scope_without_enum_aliases():
    d = review()
    p = deepcopy(d['semantic_plan'])
    target = GOAL+'/verified_ref'
    before = verification_dependency_sha256(p,target,'verified_auth',d['provenance'])
    evidence = deepcopy(d['provenance'])
    evidence['authentications/AliceAuthentication']['source_spans']=[dict(start=0,end=1,quote='B')]
    assert verification_dependency_sha256(p,target,'verified_auth',evidence) != before
    operation=p['atomic_groups'][-1]['operations'].pop(0)
    p['atomic_groups'].append(dict(group_id='SeparateConsume',role='Bob',operations=[operation]))
    assert verification_dependency_sha256(p,target,'verified_auth',d['provenance']) != before


def test_previous_diagnostic_and_dependency_records_require_offline_revalidation(tmp_path):
    from sylph_tr.runtime.api.runtime_clarification import bind_clarification
    runtime = _runtime(tmp_path)
    d = extract(runtime)
    legacy = deepcopy(d)
    legacy['clarification_id']='e'*24
    legacy['diagnostic_policy_version']='sylph-tr.review-diagnostics/11.0'
    legacy['draft_sha256']=canonical_sha256({k:v for k,v in legacy.items() if k not in ('clarification_id','draft_sha256','extraction')})
    runtime._contract_store.save_clarification(legacy['clarification_id'],'draft',legacy)
    runtime.close()
    restored = _runtime(tmp_path)
    try:
        historical=restored.get_requirement_clarification(legacy['clarification_id'])
        assert historical['status']=='needs_revalidation'
        with pytest.raises(ValueError,match='needs_revalidation'):
            bind_clarification(restored,dict(clarification_id=legacy['clarification_id']))
        current=restored.prepare_requirement_clarification(dict(intent='revalidate_structured_review',clarification_id=legacy['clarification_id']))
        assert current['diagnostic_policy_version']=='sylph-tr.review-diagnostics/19.0'
        assert current['semantic_plan']==legacy['semantic_plan']
        assert not current.get('generation_input') and not current['accepted']
        assert restored._contract_store.load_clarification(legacy['clarification_id'],'draft')==legacy
    finally:
        restored.close()


@pytest.mark.parametrize('field,bad', [('kind',{}),('message_id',[]),('occurrence',{}),('receive_fields',{})])
def test_malformed_known_behaviour_fields_are_diagnostics_not_graph_crashes(field,bad):
    p=semantic_proposal()
    p['semantic_plan']['behavior_constraints'][-1][field]=bad
    d=review(p)
    assert d['status']=='extraction_invalid' and not d['ready_to_resolve']
    assert d.get('generation_input') is None and not d['accepted']


@pytest.mark.parametrize('fault', ['old_policy', 'previous_lexical_policy', 'intermediate_policy', 'previous_source_policy', 'previous_role_policy', 'missing_audit', 'forged_assessment'])
def test_source_audit_restore_rejects_old_or_rehashed_assessments(tmp_path, fault):
    """Real host persistence; queued provider fixture, no model or executor run."""
    from sylph_tr.runtime.api.runtime_clarification import bind_clarification
    runtime=_runtime(tmp_path)
    draft=extract(runtime)
    resolved=resolve(runtime,draft)
    identity='d'*24
    saved_d,saved_r=deepcopy(draft),deepcopy(resolved)
    saved_d['clarification_id']=saved_r['clarification_id']=identity
    if fault=='old_policy':
        saved_r['diagnostic_policy_version']='sylph-tr.review-diagnostics/12.0'
        saved_r['relation_analysis']['binding']['evidence_policy_version']='sylph-tr.relation-evidence/1.0'
    elif fault=='previous_lexical_policy':
        saved_r['diagnostic_policy_version']='sylph-tr.review-diagnostics/13.0'
        saved_r['relation_analysis']['binding']['evidence_policy_version']='sylph-tr.relation-evidence/2.0'
    elif fault=='intermediate_policy':
        saved_r['diagnostic_policy_version']='sylph-tr.review-diagnostics/14.0'
    elif fault=='previous_source_policy':
        saved_r['relation_analysis']['binding']['evidence_policy_version']='sylph-tr.relation-evidence/3.0'
    elif fault=='previous_role_policy':
        saved_r['diagnostic_policy_version']='sylph-tr.review-diagnostics/18.0'
        saved_r['relation_analysis']['binding']['evidence_policy_version']='sylph-tr.relation-evidence/3.1'
    elif fault=='missing_audit': saved_r.pop('semantic_audit')
    else:
        audit=saved_r['semantic_audit']
        audit['plan_to_source'][0]['structure']['status']='contradicted'
        audit['audit_sha256']=canonical_sha256({k:v for k,v in audit.items()if k!='audit_sha256'})
    graph=saved_r['relation_analysis']
    graph['analysis_sha256']=canonical_sha256({k:v for k,v in graph.items()if k!='analysis_sha256'})
    saved_r['resolution_sha256']=canonical_sha256({k:v for k,v in saved_r.items()if k not in ('resolution_sha256','clarification_id')})
    runtime._contract_store.save_clarification(identity,'draft',saved_d)
    runtime._contract_store.save_clarification(identity,'resolution',saved_r)
    runtime.close()
    restored=_runtime(tmp_path)
    try:
        old=restored.get_requirement_clarification(identity)
        assert old['status']=='needs_revalidation' and old['generation_input'] is None
        with pytest.raises(ValueError,match='needs_revalidation'):
            bind_clarification(restored,dict(clarification_id=identity))
        fresh=restored.prepare_requirement_clarification(dict(intent='revalidate_structured_review',clarification_id=identity))
        assert fresh['semantic_plan']==resolved['semantic_plan']
        assert fresh['semantic_audit']['binding']['evidence_policy_version']=='sylph-tr.relation-evidence/3.2'
        assert not fresh.get('generation_input') and not fresh['accepted']
        assert restored._contract_store.load_clarification(identity,'resolution')==saved_r
    finally:restored.close()


def test_source_audit_rule_upgrade_blocks_retry_without_copying_old_success(tmp_path,monkeypatch):
    """Controlled rule-version simulation; executor and readiness are doubles."""
    from sylph_tr.requirements import review_semantic_audit as audit
    runtime=_runtime(tmp_path)
    resolved=resolve(runtime,extract(runtime))
    job=queue(runtime,resolved)
    runtime._update_workflow_job(job.workflow_id,state='failed',result={
        'accepted':True,'semantic_fidelity_passed':True,'status':'verified','old_marker':'must-not-copy'})
    runtime.close()
    restored=_runtime(tmp_path)
    try:
        monkeypatch.setattr(audit,'SEMANTIC_AUDIT_VERSION',audit.SEMANTIC_AUDIT_VERSION+'-controlled-upgrade')
        with patch.object(restored,'_require_capability'),patch.object(restored,'_codex_app_readiness',return_value={'ready':True}),patch.object(restored._task_executor,'submit') as submit:
            with pytest.raises(ValueError,match='needs_revalidation|clarification'):
                restored.retry_generation_workflow(job.workflow_id)
            submit.assert_not_called()
    finally:restored.close()
