"""Untrusted whole-draft import cannot create confirmation or invoke a model."""
from copy import deepcopy

import pytest

from unit.test_review_correction_flow import runtime_with_parent
from unit.test_structured_requirement_review import semantic_proposal, SOURCE
from integration.test_review_provenance_transport import inline_proposal
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api.runtime_clarification import prepare_requirement_clarification, _review_failure


def request(parent, wire=None):
    return dict(intent='import_structured_review', clarification_id=parent['clarification_id'],
                draft_sha256=parent['draft_sha256'], source_sha256=parent['source_sha256'],
                wire_proposal=wire or inline_proposal())


def test_import_recovers_empty_failed_parent_without_confirmation_or_overwrite():
    runtime, original = runtime_with_parent()
    parent = _review_failure(original['input'], 'extraction_invalid', 'invalid JSON')
    parent['clarification_id'] = original['clarification_id']
    runtime._contract_store.records[parent['clarification_id'], 'draft'] = deepcopy(parent)
    child = prepare_requirement_clarification(runtime, request(parent))
    assert child['status'] == 'needs_outline_confirmation'
    assert child['semantic_plan']['messages'][0]['fields'] == ['challenge']
    assert child['parent_clarification_id'] == parent['clarification_id']
    assert child['import_audit']['authority'] == 'untrusted_import_not_confirmation'
    assert child['import_audit']['wire_sha256'] == canonical_sha256(inline_proposal())
    assert not child['accepted'] and not child['semantic_fidelity_passed']
    assert not child.get('resolution_sha256') and not child.get('generation_input')
    assert runtime._contract_store.load_clarification(parent['clarification_id'], 'draft') == parent
    assert runtime._contract_store.load_clarification(child['clarification_id'], 'draft') == child


def test_anchored_import_resolves_against_bound_parent_source_without_confirmation():
    runtime, parent = runtime_with_parent()
    wire = inline_proposal()
    for value in wire['semantic_plan'].values():
        if isinstance(value, list):
            for row in value:
                if isinstance(row, dict) and 'source_quotes' in row:
                    row.pop('source_quotes')
                    row['source_citation_ids'] = ['source_0001']
    wire['assumption_citation_ids'] = {key: ['source_0001'] for key in wire.pop('assumption_quotes')}
    child = prepare_requirement_clarification(runtime, request(parent, wire))
    assert child['source_interpretation']['mappings']
    spans = child['provenance']['roles/Alice']['source_spans']
    assert spans[0]['citation_id'] == 'source_0001'
    assert parent['input']['natural_language'][spans[0]['start']:spans[0]['end']] == spans[0]['quote']
    assert not child['accepted'] and not child.get('generation_input')
    for bad in ({**wire, 'assumption_quotes': {}}, {**wire, 'accepted': True}):
        with pytest.raises(ValueError, match='source_anchor.invalid_response_shape'):
            prepare_requirement_clarification(runtime, request(parent, bad))


@pytest.mark.parametrize('bad', ['stale', 'source', 'confirmed', 'confirmed_revision', 'supplement', 'extra', 'authority', 'protocol', 'version'])
def test_import_rejects_invalid_identity_or_trust_escalation(bad):
    runtime, parent = runtime_with_parent()
    payload = request(parent)
    if bad == 'stale': payload['draft_sha256'] = '0' * 64
    if bad == 'source': payload['source_sha256'] = '0' * 64
    if bad == 'confirmed': runtime._contract_store.records[parent['clarification_id'], 'resolution'] = parent
    if bad in ('confirmed_revision', 'supplement'):
        parent['parent_resolution_sha256' if bad == 'confirmed_revision' else 'supplement_proposals'] = 'protected'
        parent['draft_sha256'] = canonical_sha256({k:v for k,v in parent.items() if k not in ('clarification_id','draft_sha256','extraction')})
        runtime._contract_store.records[parent['clarification_id'], 'draft'] = parent
        payload = request(parent)
    if bad == 'extra': payload['confirmed'] = True
    if bad == 'authority': payload['wire_proposal']['accepted'] = True
    if bad == 'protocol': payload['wire_proposal']['semantic_plan']['protocol_id'] = 'Other'
    if bad == 'version': payload['wire_proposal']['review_version'] = 'unknown'
    before = deepcopy(runtime._contract_store.records)
    with pytest.raises(ValueError): prepare_requirement_clarification(runtime, payload)
    assert runtime._contract_store.records == before


@pytest.mark.parametrize('bad', ['quote', 'reference', 'duplicate'])
def test_semantic_errors_remain_visible_and_cannot_become_accepted(bad):
    runtime, parent = runtime_with_parent()
    wire = inline_proposal()
    if bad == 'quote': wire['semantic_plan']['roles'][0]['source_quotes'] = ['fabricated source']
    if bad == 'reference': wire['semantic_plan']['messages'][0]['fields'] = ['missing']
    if bad == 'duplicate': wire['semantic_plan']['roles'].append(deepcopy(wire['semantic_plan']['roles'][0]))
    result = prepare_requirement_clarification(runtime, request(parent, wire))
    assert result['status'] == 'extraction_invalid'
    assert result['sections']['interaction']['rows']
    assert not result['ready_to_resolve'] and not result['accepted']


def test_import_cannot_silently_discard_parent_questions():
    proposal = semantic_proposal()
    proposal['issues'] = [dict(target='states',kind='unsupported_semantics',question='Unresolved lifecycle',quotes=[SOURCE])]
    runtime, parent = runtime_with_parent(proposal)
    result = prepare_requirement_clarification(runtime, request(parent))
    assert any(i['question'] == 'Unresolved lifecycle' for i in result['issues'])
    assert not result.get('issue_decisions') and not result.get('inherited_user_targets')


def test_existing_protocol_mode_is_never_changed_by_import():
    runtime, parent = runtime_with_parent()
    parent['input']['task_mode'] = 'model_existing'
    parent['draft_sha256'] = canonical_sha256({k:v for k,v in parent.items() if k not in ('clarification_id','draft_sha256','extraction')})
    runtime._contract_store.records[parent['clarification_id'], 'draft'] = deepcopy(parent)
    result = prepare_requirement_clarification(runtime, request(parent))
    assert result['input']['task_mode'] == 'model_existing'
    assert not result.get('generation_input')


def test_oversized_import_and_tampered_parent_are_rejected_without_a_child():
    runtime, parent = runtime_with_parent()
    large = request(parent)
    large['wire_proposal']['issues'] = ['x' * 256000]
    before = deepcopy(runtime._contract_store.records)
    with pytest.raises(ValueError, match='review.import.size'):
        prepare_requirement_clarification(runtime, large)
    assert runtime._contract_store.records == before
    runtime._contract_store.records[parent['clarification_id'], 'draft']['semantic_plan']['roles'] = []
    with pytest.raises(ValueError, match='review.import.binding'):
        prepare_requirement_clarification(runtime, request(parent))
    assert len(runtime._contract_store.records) == 1
