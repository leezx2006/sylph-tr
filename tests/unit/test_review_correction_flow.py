"""Real review API with an in-memory store and a fixed external model response.

No repository catalogs, server processes, credentials or proof queues are used.
"""
from copy import deepcopy
import json
from types import SimpleNamespace
import threading

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.workflow.task_runtime import BoundedTaskExecutor
from sylph_tr.runtime.api.runtime_clarification import (
    prepare_requirement_clarification, resolve_requirement_clarification,
)
from sylph_tr.requirements.structured_requirement_review import build_review, IDS
from sylph_tr.generation.json_schema import validate_json_schema
from unit.test_structured_requirement_review import semantic_proposal, review_request, SOURCE


class MemoryStore:
    def __init__(self):
        self.records = {}

    def save_clarification(self, identity, kind, record):
        if (identity, kind) in self.records:
            raise FileExistsError(identity)
        self.records[identity, kind] = deepcopy(record)

    def load_clarification(self, identity, kind):
        return deepcopy(self.records.get((identity, kind)))


def runtime_with_parent(proposal=None):
    store = MemoryStore()
    parent = build_review(review_request(), proposal or semantic_proposal())
    parent['clarification_id'] = 'abc123' * 4
    store.save_clarification(parent['clarification_id'], 'draft', parent)
    runtime = SimpleNamespace(_contract_store=store, _model_call_context=threading.local(),
        _lock=threading.RLock(), codex_model='fixture', deepseek_model='fixture', deepseek_api_key='fixture',
        _task_executor=BoundedTaskExecutor(max_workers=1, max_queue=2),
        _model_ledger_snapshot=lambda _identity: {},
        _codex_app_readiness=lambda: {'ready': True},
        _extract_deepseek_result=lambda result: json.loads(result['choices'][0]['message']['content']))
    return runtime, parent


def patch_row(target, value, *, quotes=None, supplement_quotes=None):
    return dict(target=target, value=value, source_quotes=[SOURCE] if quotes is None else quotes,
                supplement_quotes=supplement_quotes or [])


def correct(runtime, parent, patches, *, targets=None, supplement=None, seen=None, bad_hash=False):
    def provider(**kwargs):
        if seen is not None:
            seen.append(deepcopy(kwargs))
        return {'choices': [{'message': {'content': json.dumps({'patches': patches})}, 'finish_reason': 'stop'}]}
    runtime._call_generation_chat = provider
    request = {**review_request(), 'correction_of': parent['clarification_id'],
        'correction_draft_sha256': '0' * 64 if bad_hash else parent['draft_sha256'],
        'correction_targets': targets or [p['target'] for p in patches]}
    if supplement is not None:
        request['supplement'] = supplement
    return prepare_requirement_clarification(runtime, request)


def test_model_can_replace_wrong_unconfirmed_reference_with_source_bound_patch():
    proposal = semantic_proposal()
    proposal['semantic_plan']['messages'][0]['fields'] = ['not_declared']
    runtime, parent = runtime_with_parent(proposal)
    seen = []
    fixed = correct(runtime, parent, [patch_row('messages/ChallengeMessage/fields', ['challenge'])], seen=seen)
    assert fixed['status'] == 'needs_outline_confirmation', fixed['issues']
    assert fixed['semantic_plan']['messages'][0]['fields'] == ['challenge']
    assert fixed['semantic_plan']['messages'][1] == parent['semantic_plan']['messages'][1]
    assert fixed['parent_draft_sha256'] == parent['draft_sha256']
    assert runtime._contract_store.load_clarification(parent['clarification_id'], 'draft') == parent
    assert not fixed['accepted'] and not fixed['semantic_fidelity_passed']
    assert not validate_json_schema({'patches': [patch_row('messages/ChallengeMessage/fields', ['challenge'])]}, seen[0]['response_schema'])['violations']


@pytest.mark.parametrize('group', ['transcripts', 'authentications'])
def test_model_adds_missing_relation_and_binds_its_new_source_evidence(group):
    proposal = semantic_proposal()
    missing = proposal['semantic_plan'][group].pop()
    target = f'{group}/{missing[IDS[group]]}'
    proposal['provenance'] = [p for p in proposal['provenance'] if p['target'] != target]
    runtime, parent = runtime_with_parent(proposal)
    seen = []
    fixed = correct(runtime, parent, [patch_row(group, [missing])], seen=seen)
    assert fixed['status'] == 'needs_outline_confirmation', fixed['issues']
    assert fixed['semantic_plan'][group] == [missing]
    assert fixed['provenance'][target]['source_spans']
    assert fixed['provenance'][target]['review_status'] == 'proposed'
    assert not validate_json_schema({'patches': [patch_row(group, [missing])]}, seen[0]['response_schema'])['violations']


def test_model_can_append_to_existing_collection_without_replacing_it():
    runtime, parent = runtime_with_parent()
    row = {'transcript_id': 'extra_transcript', 'components': ['challenge']}
    fixed = correct(runtime, parent, [patch_row('transcripts', [row])])
    assert fixed['semantic_plan']['transcripts'] == [*parent['semantic_plan']['transcripts'], row]
    assert not fixed['accepted']


@pytest.mark.parametrize('quotes', [[], ['not in the original source']])
def test_changed_relation_cannot_inherit_old_evidence_or_fabricate_quotes(quotes):
    runtime, parent = runtime_with_parent()
    result = correct(runtime, parent, [patch_row('messages/ChallengeMessage/fields', ['alice_id'], quotes=quotes)])
    assert result['status'] == 'extraction_invalid'
    assert not result['ready_to_resolve']
    assert result['parent_clarification_id'] == parent['clarification_id']
    assert result['semantic_plan'] == parent['semantic_plan']
    assert result['recovery']['can_retry_parent']


def test_model_can_repair_issue_address_without_deleting_question():
    proposal = semantic_proposal()
    proposal['issues'] = [{'target': 'bad_address', 'kind': 'needs_clarification',
        'question': 'Which key is trusted?', 'quotes': [SOURCE]}]
    runtime, parent = runtime_with_parent(proposal)
    fixed = correct(runtime, parent, [patch_row('issues/0/target', 'authentications/AliceAuthentication')])
    assert fixed['status'] == 'needs_outline_confirmation', fixed['issues']
    assert fixed['proposal']['issues'][0]['question'] == 'Which key is trusted?'
    assert fixed['proposal']['issues'][0]['target'] == 'authentications/AliceAuthentication'
    assert any(i['authority'] == 'model_proposal' for i in fixed['issues'])


def test_model_repairs_bad_quote_instead_of_repeating_old_provenance():
    proposal = semantic_proposal()
    proposal['provenance'][0]['quotes'] = ['fabricated']
    runtime, parent = runtime_with_parent(proposal)
    fixed = correct(runtime, parent, [patch_row('provenance/0/quotes', [SOURCE])])
    assert fixed['status'] == 'needs_outline_confirmation', fixed['issues']


def test_supplement_stays_proposed_until_explicit_confirmation():
    proposal = semantic_proposal()
    target = 'authentications/AliceAuthentication/verification_trust_source'
    proposal['semantic_plan']['authentications'][0]['verification_trust_source'] = None
    runtime, parent = runtime_with_parent(proposal)
    text = 'Use an authenticated registration of Alice\'s public key.'
    fixed = correct(runtime, parent, [patch_row(target, 'registered', quotes=[], supplement_quotes=[text])], supplement=text)
    assert fixed['status'] == 'needs_outline_confirmation', fixed['issues']
    assert fixed['correction_audit'][0]['review_status'] == 'proposed'
    assert fixed['correction_audit'][0]['origin'] == 'supplement_proposal'
    assert not fixed['accepted']
    result = resolve_requirement_clarification(runtime, fixed['clarification_id'], {
        'draft_sha256': fixed['draft_sha256'], 'confirmed': True, 'patches': []})
    assert result['status'] == 'resolved_requires_fidelity_review', result['issues']
    assert not result['semantic_fidelity_passed']


def test_stale_parent_is_rejected_before_provider():
    runtime, parent = runtime_with_parent()
    seen = []
    with pytest.raises(ValueError, match='binding|stale'):
        correct(runtime, parent, [patch_row('messages/ChallengeMessage/fields', ['challenge'])], seen=seen, bad_hash=True)
    assert seen == []


def test_confirmed_parent_cannot_be_corrected_in_place():
    runtime, parent = runtime_with_parent()
    resolve_requirement_clarification(runtime, parent['clarification_id'], {
        'draft_sha256': parent['draft_sha256'], 'confirmed': True, 'patches': []})
    with pytest.raises(ValueError):
        correct(runtime, parent, [patch_row('messages/ChallengeMessage/fields', ['alice_id'])])


def test_failed_correction_keeps_parent_and_cannot_be_confirmed():
    runtime, parent = runtime_with_parent()
    bad = correct(runtime, parent, [patch_row('messages', [])], targets=['transcripts'])
    assert bad['parent_clarification_id'] == parent['clarification_id']
    assert bad['parent_draft_sha256'] == parent['draft_sha256']
    assert bad['semantic_plan'] == parent['semantic_plan']
    assert bad['recovery']['can_retry_parent']
    with pytest.raises(ValueError):
        resolve_requirement_clarification(runtime, bad['clarification_id'], {
            'draft_sha256': bad['draft_sha256'], 'confirmed': True, 'patches': []})


def test_metadata_patch_stays_bound_to_original_row_when_semantic_evidence_changes():
    runtime, parent = runtime_with_parent()
    fixed = correct(runtime, parent, [
        patch_row('base_values/alice_id/source', 'public'),
        patch_row('provenance/3/quotes', ['Both identities are public.']),
    ])
    citations = {row['target']: row['quotes'] for row in fixed['proposal']['provenance']}
    assert citations['base_values/bob_id'] == ['Both identities are public.']
    assert citations['base_values/challenge'] == [SOURCE]


def test_revalidation_preserves_confirmed_ancestry_and_cannot_reopen_model_permissions():
    runtime, parent = runtime_with_parent()
    resolve_requirement_clarification(runtime, parent['clarification_id'], {
        'draft_sha256': parent['draft_sha256'], 'confirmed': True, 'patches': []})
    revised = prepare_requirement_clarification(runtime, {'intent': 'revise_structured_review',
        'clarification_id': parent['clarification_id']})
    checked = prepare_requirement_clarification(runtime, {'intent': 'revalidate_structured_review',
        'clarification_id': revised['clarification_id']})
    assert checked['parent_resolution_sha256'] == revised['parent_resolution_sha256']
    assert 'messages/ChallengeMessage/fields' not in {r['target'] for r in checked['correction_fields']}


def test_failed_patch_requires_return_to_parent_not_revalidation_of_failed_child():
    runtime, parent = runtime_with_parent()
    failed = correct(runtime, parent, [patch_row('messages/ChallengeMessage/fields', ['challenge'], quotes=[])])
    with pytest.raises(ValueError, match='parent'):
        prepare_requirement_clarification(runtime, {'intent': 'revalidate_structured_review',
            'clarification_id': failed['clarification_id']})


@pytest.mark.parametrize('fault', ['duplicate_id', 'dangling', 'erase_messages', 'erase_goal', 'no_supplement'])
def test_adversarial_patches_do_not_authorize_generation(fault):
    runtime, parent = runtime_with_parent()
    row = patch_row('transcripts', [{'transcript_id': 'auth_transcript', 'components': ['challenge']}])
    if fault == 'dangling':
        row = patch_row('messages/ChallengeMessage/fields', ['missing'])
    elif fault == 'erase_messages':
        row = patch_row('messages/ChallengeMessage/fields', [])
    elif fault == 'erase_goal':
        row = patch_row('security_intents', [])
    elif fault == 'no_supplement':
        row = patch_row('authentications/AliceAuthentication/verification_trust_source', 'initial',
                        quotes=[], supplement_quotes=['An invented user instruction.'])
    result = correct(runtime, parent, [row])
    assert result['status'] == 'extraction_invalid', result['issues']
    assert not result['ready_to_resolve'] and not result['accepted']
    assert result.get('generation_input') is None


def test_unknown_trust_correction_stays_unknown_and_cannot_enter_generation():
    runtime, parent = runtime_with_parent()
    fixed = correct(runtime, parent, [patch_row('authentications/AliceAuthentication/verification_trust_source', None)])
    assert fixed['semantic_plan']['authentications'][0]['verification_trust_source'] is None
    result = resolve_requirement_clarification(runtime, fixed['clarification_id'], {
        'draft_sha256': fixed['draft_sha256'], 'confirmed': True, 'patches': []})
    assert result['status'] == 'needs_clarification'
    assert result['generation_input'] is None


def test_source_correction_invalidates_old_supplement_for_changed_field():
    runtime, parent = runtime_with_parent()
    target = 'authentications/AliceAuthentication/verification_trust_source'
    supplement = 'Use initially provisioned keys.'
    first = correct(runtime, parent, [patch_row(target, 'initial', quotes=[], supplement_quotes=[supplement])], supplement=supplement)
    assert first['supplement_proposals']
    second = correct(runtime, first, [patch_row(target, 'registered')])
    assert second['supplement_proposals'] == []
    result = resolve_requirement_clarification(runtime, second['clarification_id'], {
        'draft_sha256': second['draft_sha256'], 'confirmed': True, 'patches': []})
    assert result['provenance'].get(target, {}).get('origin') != 'user_supplement'


def test_revalidating_confirmed_record_uses_user_corrected_plan():
    runtime, parent = runtime_with_parent()
    target = 'messages/ChallengeMessage/fields'
    changed = resolve_requirement_clarification(runtime, parent['clarification_id'], {
        'draft_sha256': parent['draft_sha256'], 'confirmed': True,
        'patches': [{'target': target, 'before_sha256': canonical_sha256(['challenge']), 'value': ['challenge', 'alice_id']}]})
    checked = prepare_requirement_clarification(runtime, {'intent': 'revalidate_structured_review', 'clarification_id': parent['clarification_id']})
    assert checked['semantic_plan'] == changed['semantic_plan']
    assert not checked['accepted'] and not checked['semantic_fidelity_passed']


def test_parent_confirmed_during_model_call_cannot_receive_unconfirmed_edit_permissions():
    runtime, parent = runtime_with_parent()
    output = {'patches': [patch_row('messages/ChallengeMessage/fields', ['alice_id'])]}
    def provider(**kwargs):
        resolve_requirement_clarification(runtime, parent['clarification_id'], {
            'draft_sha256': parent['draft_sha256'], 'confirmed': True, 'patches': []})
        return {'choices': [{'message': {'content': json.dumps(output)}, 'finish_reason': 'stop'}]}
    runtime._call_generation_chat = provider
    failed = prepare_requirement_clarification(runtime, {**review_request(),
        'correction_of': parent['clarification_id'], 'correction_draft_sha256': parent['draft_sha256'],
        'correction_targets': ['messages/ChallengeMessage/fields']})
    assert failed['status'] == 'extraction_invalid'
    assert failed['correction_failed']
    assert failed['semantic_plan'] == parent['semantic_plan']
    assert not failed['ready_to_resolve']


def test_correction_schema_survives_structured_provider_projection():
    from sylph_tr.requirements.requirement_review_correction import correction_schema
    from sylph_tr.runtime.providers.structured_plan_transport import (
        compile_structured_plan_schema, validate_structured_plan_response, StructuredPlanResponseError,
    )
    _, parent = runtime_with_parent()
    targets = ['transcripts', 'messages/ChallengeMessage/fields', 'issues/0/target']
    # This fixture has no issue row; only declared targets enter the wire schema.
    targets.pop()
    schema = correction_schema(parent, targets)
    wire = compile_structured_plan_schema(schema)
    output = {'patches': [patch_row('transcripts', [{'transcript_id': 'extra', 'components': ['challenge']}])]}
    assert validate_structured_plan_response(schema, wire, {'result': output}) == output
    malformed = deepcopy(output)
    malformed['patches'][0]['value'] = ['free text instead of relation']
    with pytest.raises(StructuredPlanResponseError):
        validate_structured_plan_response(schema, wire, {'result': malformed})
