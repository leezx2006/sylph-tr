"""Offline projection invariants; these are not model-quality measurements."""
from copy import deepcopy
import json

import pytest

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.repair_prompt import budget_repair_messages


def fixture():
    source = 'A sends n. B saves n with context c. Independent message M10 carries x.'
    plan = dict(protocol_id='Example', schema_version='test',
        roles=[dict(role_id='A'), dict(role_id='B')],
        base_values=[dict(value_id=n, source='public', source_role=None) for n in ('n', 'c', 'x')],
        messages=[dict(message_id='M1', sender='A', receiver='B', fields=['n']),
                  dict(message_id='M10', sender='A', receiver='B', fields=['x'])],
        states=[dict(state_id='S', owner='B', fields=['n', 'c'])],
        threat_assumptions=['Public network'])
    parent = dict(semantic_plan=plan, draft_sha256='a' * 64, source_sha256=text_sha256(source),
        input=dict(natural_language=source, task_mode='model_existing'), inherited_user_targets=[])
    payload = dict(natural_language_requirement=source, task_mode='model_existing',
        parent_draft_sha256=parent['draft_sha256'], allowed_targets=['base_values/n/source'],
        editable_fields=[dict(target='base_values/n/source', value='public', value_schema={'type': 'string'})],
        dependency_context={}, diagnostics=[], provenance=[], user_supplement_for_proposal='')
    return parent, payload


def run(payload, parent=None, **kwargs):
    messages = [{'role': 'system', 'content': 'Only authorized source-bound patches.'},
                {'role': 'user', 'content': json.dumps(payload, ensure_ascii=False)}]
    result, audit = budget_repair_messages(messages, {}, parent=parent, **kwargs)
    return json.loads(result[1]['content']), audit


def test_forward_effects_include_their_other_inputs_without_shared_role_fanout():
    parent, payload = fixture()
    before = deepcopy(parent), deepcopy(payload)
    sent, audit = run(payload, parent)
    objects = sent['dependency_context']['related_objects']
    assert {'base_values/n', 'base_values/c', 'messages/M1', 'states/S', 'roles/A', 'roles/B',
            'threat_assumptions'} <= objects.keys()
    assert 'messages/M10' not in objects and 'base_values/x' not in objects
    assert audit['selection_audit']['mode'] == 'typed_dependency_slice'
    assert (parent, payload) == before
    assert sent['natural_language_requirement'] == payload['natural_language_requirement']
    assert sent['allowed_targets'] == payload['allowed_targets']


def test_address_components_and_blocking_constraints_are_preserved():
    parent, payload = fixture()
    payload['allowed_targets'] = ['messages/M1/fields']
    payload['diagnostics'] = [dict(target='messages/M10/fields', code='independent', blocking=False),
        dict(target='messages/M1/fields', code='current', blocking=True)]
    sent, audit = run(payload, parent)
    assert [d['code'] for d in sent['diagnostics']] == ['current']
    assert audit['archived_omissions'][0]['reason'] == 'outside_declared_dependency_slice'
    payload['diagnostics'][0]['blocking'] = True
    sent, _ = run(payload, parent)
    assert len(sent['diagnostics']) == 2
    assert 'base_values/x' in sent['dependency_context']['related_objects']


@pytest.mark.parametrize('change', ['missing_ref', 'malformed_group', 'metadata_target', 'unknown_diagnostic', 'extension'])
def test_incomplete_dependencies_widen_instead_of_silently_pruning(change):
    parent, payload = fixture()
    if change == 'missing_ref': parent['semantic_plan']['messages'][0]['fields'] = ['undeclared']
    if change == 'malformed_group': parent['semantic_plan']['states'] = [{'owner': 'B'}]
    if change == 'metadata_target': payload['allowed_targets'] = ['provenance/add']
    if change == 'unknown_diagnostic': payload['diagnostics'] = [dict(target='unknown', blocking=False)]
    if change == 'extension': parent['semantic_plan']['new_constraint'] = {'must_keep': True}
    sent, audit = run(payload, parent)
    assert audit['selection_audit']['mode'] == 'full_available_plan'
    assert 'messages/M10' in sent['dependency_context']['related_objects']
    assert sent['dependency_context']['complete'] is False
    if change == 'malformed_group':
        assert sent['dependency_context']['unresolved_plan_fragments']['states'] == [{'owner': 'B'}]
    if change == 'extension':
        assert sent['dependency_context']['unresolved_plan_fragments']['new_constraint'] == {'must_keep': True}


def test_shared_graph_replaces_only_bound_derived_fields_and_retains_source_evidence():
    parent, payload = fixture()
    relation = dict(focus=['base_values/n'], backward_inputs=['roles/A'], forward_impact=['messages/M1'],
        binding=dict(semantic_plan_sha256=canonical_sha256(parent['semantic_plan']), source_sha256=parent['source_sha256']),
        source_spans=[dict(start=0, end=9, quote='A sends n')], complete=False,
        edit_authority='none', future_constraint={'keep': True})
    diagnostic = dict(target='base_values/n/source', code='wrong_source', blocking=True, relation_context=relation)
    payload['diagnostics'] = [diagnostic, deepcopy(diagnostic), {**diagnostic, 'question': 'Different question'}]
    sent, audit = run(payload, parent)
    assert len(sent['diagnostics']) == 2  # Same code/target does not merge different questions.
    projected = sent['diagnostics'][0]['relation_context']
    assert projected['source_spans'] == relation['source_spans']
    assert projected['future_constraint'] == relation['future_constraint']
    assert projected['edit_authority'] == 'none' and projected['complete'] is False
    assert 'binding' not in projected and projected['relations_source'] == 'dependency_context'
    assert audit['archived_context']['diagnostics'] == payload['diagnostics']
    assert audit['input_measurements']['provider_tokens_after'] is None
    payload['diagnostics'][0]['relation_context']['binding']['source_sha256'] = 'stale'
    sent, _ = run(payload, parent)
    assert sent['diagnostics'][0]['relation_context']['binding']['source_sha256'] == 'stale'


def test_budget_cannot_remove_required_failure_or_dependency_to_fit():
    parent, payload = fixture()
    payload['diagnostics'] = [dict(target='base_values/n/source', blocking=True, question='q' * 9000)]
    with pytest.raises(ValueError, match='required source, dependencies, diagnostics'):
        run(payload, parent, max_bytes=5000)
    payload['diagnostics'] = []
    parent['semantic_plan']['states'][0]['source_quotes'] = ['s' * 9000]
    with pytest.raises(ValueError, match='context_budget_exceeded'):
        run(payload, parent, max_bytes=5000)


def test_optional_case_can_be_omitted_without_losing_previous_failure():
    _, payload = fixture()
    payload['case_guidance'] = dict(retrieval=dict(selected={'text': 'x' * 10000}), previous_failure={'code': 'wrong_patch'})
    sent, audit = run(payload, max_bytes=5000)
    assert sent['case_guidance']['retrieval']['selected'] is None
    assert sent['case_guidance']['previous_failure'] == {'code': 'wrong_patch'}
    assert audit['archived_omissions'][-1]['reason'] == 'optional_case_exceeds_budget'


def test_prompt_and_parent_binding_must_match():
    parent, payload = fixture()
    payload['parent_draft_sha256'] = 'stale'
    with pytest.raises(ValueError, match='context_binding_mismatch'):
        run(payload, parent)


def test_cycles_terminate_and_immutable_dependencies_survive():
    parent, payload = fixture()
    parent['semantic_plan']['pairs'] = [dict(output_ref='p', left_ref='q', right_ref='n'),
                                       dict(output_ref='q', left_ref='p', right_ref='c')]
    parent['inherited_user_targets'] = ['messages/M10/fields']
    sent, _ = run(payload, parent)
    assert {'pairs/p', 'pairs/q', 'base_values/c', 'base_values/x'} <= sent['dependency_context']['related_objects'].keys()
    assert sent['dependency_context']['immutable_targets'] == parent['inherited_user_targets']


def test_prompt_policy_change_invalidates_saved_repair_binding(monkeypatch):
    from sylph_tr.requirements import repair_prompt
    from sylph_tr.requirements.review_auto_repair import policy_binding
    from unit.test_structured_requirement_review import semantic_proposal, review_request
    from sylph_tr.requirements.structured_requirement_review import build_review
    parent = build_review(review_request(), semantic_proposal())
    before = policy_binding(parent, ['messages/ChallengeMessage/fields'])
    monkeypatch.setattr(repair_prompt, 'PROMPT_POLICY_VERSION', 'future-policy')
    after = policy_binding(parent, ['messages/ChallengeMessage/fields'])
    assert before != after and after['prompt_policy_version'] == 'future-policy'
