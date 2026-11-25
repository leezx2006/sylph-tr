"""Two-stage route through real provider accounting with scripted HTTP only."""
import json

import pytest

from integration.test_review_provider_boundary_recovery import host, request
from integration.test_review_provenance_transport import inline_proposal
from sylph_tr.requirements.requirement_outline import SECTIONS
from sylph_tr.verification.model_call_evidence import verify_model_call_directory
from unit.test_structured_requirement_review import SOURCE, review_request


def skeleton():
    return dict(sections={name: dict(text=SOURCE if name == 'interaction' else '',
        quotes=[SOURCE] if name == 'interaction' else [],
        question='' if name == 'interaction' else 'Read this part against the original source.') for name in SECTIONS})


def user_body(request):
    return json.loads(next(m['content'] for m in request['messages'] if m['role'] == 'user'))


def test_skeleton_then_details_uses_two_accounted_calls_and_the_same_source(host):
    runtime, http = host
    http.enqueue(skeleton())
    http.enqueue(inline_proposal())
    draft = request(runtime, generation_path='skeleton_then_details')
    assert len(http.requests) == 2, draft
    assert draft['status'] == 'needs_outline_confirmation', draft
    assert draft['extraction']['model_call_budget'] == 2
    ledger = runtime._model_ledger_snapshot(draft['extraction']['model_call_identity'])
    assert ledger['model_usage_summary']['total_tokens'] == 400
    assert [r['purpose'] for r in ledger['model_call_records']] == [
        'extract_protocol_skeleton', 'extract_public_source_for_human_review']
    assert [r['round'] for r in ledger['model_call_records']] == [0, 1]
    first, second = map(user_body, http.requests)
    assert first['natural_language_requirement'] == second['natural_language_requirement'] == SOURCE
    assert 'source_skeleton' not in first['context']
    assert second['context']['source_skeleton']['sections']['goals']['status'] == 'unknown'
    assert second['context']['source_skeleton']['authority'] == 'unconfirmed_model_reading_aid'
    assert draft['generation_trace']['skeleton']['goals']['question']
    assert not draft['accepted'] and not draft['semantic_fidelity_passed']
    assert runtime.get_requirement_clarification(draft['clarification_id'])['generation_trace'] == draft['generation_trace']
    directories = list((runtime.artifacts_root/'model-calls'/draft['extraction']['model_call_identity']).glob('*'))
    assert len(directories) == 2
    assert all(verify_model_call_directory(d)['passed'] for d in directories)


@pytest.mark.parametrize('failure', ['quote', 'schema', 'length', 'empty'])
def test_bad_skeleton_stops_before_details_and_keeps_spent_usage(host, failure):
    runtime, http = host
    output = skeleton()
    if failure == 'quote': output['sections']['interaction']['quotes'] = ['Invented statement.']
    if failure == 'schema': output['confirmed'] = True
    if failure == 'empty':
        output['sections']['interaction'].update(text='', quotes=[])
    http.enqueue(output, finish_reason='length' if failure == 'length' else 'stop')
    draft = request(runtime, generation_path='skeleton_then_details')
    assert len(http.requests) == 1
    assert draft['status'] == 'extraction_invalid' and not draft['accepted']
    assert runtime._model_ledger_snapshot(draft['extraction']['model_call_identity'])['model_usage_summary']['total_tokens'] == 200


def test_existing_direct_route_remains_single_call(host):
    runtime, http = host
    http.enqueue(inline_proposal())
    draft = request(runtime)
    assert len(http.requests) == 1 and draft['extraction']['model_call_budget'] == 1
    assert 'generation_trace' not in draft and 'source_skeleton' not in user_body(http.requests[0]).get('context', {})


def test_hierarchical_path_cannot_be_used_to_regenerate_a_correction_parent(host):
    runtime, http = host
    http.enqueue(inline_proposal())
    parent = request(runtime)
    with pytest.raises(ValueError, match='only available for new extraction'):
        request(runtime, generation_path='skeleton_then_details', correction_of=parent['clarification_id'],
            correction_draft_sha256=parent['draft_sha256'], correction_targets=['messages/ChallengeMessage/fields'])
    assert len(http.requests) == 1


def test_invalid_path_is_rejected_before_any_call(host):
    runtime, http = host
    with pytest.raises(ValueError, match='generation_path'):
        request(runtime, generation_path='unbounded_agent')
    assert not http.requests


def test_cancellation_after_skeleton_never_dispatches_details():
    from types import SimpleNamespace
    from threading import Event
    from sylph_tr.execution.control import TaskCancelledError
    from sylph_tr.requirements.hierarchical_generation import add_source_skeleton
    event = Event()
    context = SimpleNamespace(node='requirement_outline', purpose='extract', round_index=0)
    seen = []
    def call(**kwargs):
        seen.append(kwargs)
        event.set()
        return dict(choices=[dict(message=dict(content=json.dumps(skeleton())), finish_reason='stop')])
    runtime = SimpleNamespace(_call_generation_chat=call, _model_call_context=context,
        _extract_deepseek_result=lambda r: json.loads(r['choices'][0]['message']['content']))
    messages = [dict(role='system', content='existing'), dict(role='user', content='{}')]
    with pytest.raises(TaskCancelledError):
        add_source_skeleton(runtime, review_request(), messages, model='fixture', cancel_event=event)
    assert len(seen) == 1 and context.node == 'requirement_outline'
