"""Real interpretation repair with scripted provider responses; no model inference."""
from copy import deepcopy
import json

import pytest

from sylph_tr.execution.budget import reserve_execution_call, observe_execution_tokens
from sylph_tr.requirements.repair_cases import (
    BUILTIN_CASES, CASE_GUIDED, case_snapshot, clean_patch, retrieve_case,
)
from sylph_tr.requirements.review_auto_repair import repair_assessment
from sylph_tr.runtime.api.runtime_clarification import prepare_requirement_clarification, get_requirement_clarification
from unit.test_requirement_auto_repair import broken, request, TARGET
from unit.test_review_correction_flow import runtime_with_parent, patch_row
from unit.test_structured_requirement_review import semantic_proposal, SOURCE


def scripted(runtime, responses, seen):
    def call(**kwargs):
        reserve_execution_call('model', kwargs['timeout_seconds'])
        observe_execution_tokens(10)
        seen.append(deepcopy(kwargs))
        return {'choices': [{'finish_reason': 'stop', 'message': {'content': json.dumps(responses.pop(0))}}]}
    runtime._call_generation_chat = call


def start(runtime, parent, **options):
    return prepare_requirement_clarification(runtime, request(parent, strategy=CASE_GUIDED, **options))


def test_source_bound_proposal_can_replace_a_wrong_but_declared_payload():
    p = semantic_proposal()
    target = 'transcripts/auth_transcript/components'
    correct = deepcopy(p['semantic_plan']['transcripts'][0]['components'])
    p['semantic_plan']['transcripts'][0]['components'][-1] = 'alice_id'
    runtime, parent = runtime_with_parent(p)
    seen = []
    scripted(runtime, [{'patches': [patch_row(target, correct)]}], seen)
    try:
        assert target in repair_assessment(parent, [target], strategy=CASE_GUIDED)['eligible_targets']
        job = start(runtime, parent, allowed_targets=[target])
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert child['semantic_plan']['transcripts'][0]['components'] == correct, job
        assert len(seen) == 1 and job['rounds'][0]['outcome'] == 'proposed'
        assert not child['accepted'] and not child['semantic_fidelity_passed']
        assert get_requirement_clarification(runtime, parent['clarification_id']) == parent
        guidance = json.loads(seen[0]['messages'][1]['content'])['case_guidance']['retrieval']
        assert guidance['selected']['format'] == 'requirement_semantic_plan'
    finally:
        runtime._task_executor.close()


def test_rejected_quote_is_fed_back_and_corrected_in_the_same_budget():
    runtime, parent = broken()
    seen = []
    scripted(runtime, [{'patches': [patch_row(TARGET, ['challenge'], quotes=[])]},
                       {'patches': [patch_row(TARGET, ['challenge'])]}], seen)
    try:
        job = start(runtime, parent, max_model_calls=2)
        assert [r['outcome'] for r in job['rounds']] == ['patch_rejected', 'proposed'], job
        assert job['budget']['host_model_calls'] == len(seen) == 2
        feedback = json.loads(seen[1]['messages'][1]['content'])['case_guidance']['previous_failure']
        assert 'review.correction.evidence' in feedback['diagnostics'][0]['question']
        assert feedback['rejected_patch']['patches'][0]['source_quotes'] == []
        assert get_requirement_clarification(runtime, job['current_clarification_id'])['semantic_plan']['messages'][0]['fields'] == ['challenge']
    finally:
        runtime._task_executor.close()


def test_conflicting_candidate_is_rolled_back_before_next_attempt():
    runtime, parent = broken()
    seen = []
    scripted(runtime, [{'patches': [patch_row(TARGET, ['alice_id'])]},
                       {'patches': [patch_row(TARGET, ['challenge'])]}], seen)
    try:
        job = start(runtime, parent)
        assert job['rounds'][0]['outcome'] == 'preservation_or_progress_rejected', job
        first = job['rounds'][0]['attempted_candidate']['clarification_id']
        assert runtime._contract_store.load_clarification(first, 'draft') is None
        assert job['rounds'][1]['parent_clarification_id'] == parent['clarification_id']
        assert job['rounds'][1]['outcome'] == 'proposed'
    finally:
        runtime._task_executor.close()


def test_whitespace_quote_cleanup_locates_real_source_and_records_change():
    runtime, parent = broken()
    seen = []
    quote = SOURCE.replace('Bob creates', 'Bob\n  creates')
    scripted(runtime, [{'patches': [patch_row(TARGET, ['challenge'], quotes=[quote])]}], seen)
    try:
        job = start(runtime, parent)
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert child['repair_cleanup'][0]['operator'] == 'locate_whitespace_equivalent_quote'
        assert child['correction_audit'][-1]['source_quotes'] == [SOURCE]
        assert len(seen) == 1 and job['rounds'][0]['outcome'] == 'proposed'
    finally:
        runtime._task_executor.close()


def test_cleanup_does_not_invent_evidence_or_arbitrate_conflicting_patches():
    runtime, parent = broken()
    row = patch_row(TARGET, ['challenge'], quotes=['not in this source'])
    original = {'patches': [row, deepcopy(row), patch_row(TARGET, ['alice_id'], quotes=[])]}
    cleaned, operations = clean_patch(original, parent)
    assert len(original['patches']) == 3 and len(cleaned['patches']) == 2
    assert cleaned['patches'][0]['source_quotes'] == ['not in this source']
    assert cleaned['patches'][1]['source_quotes'] == []
    assert operations == [{'operator': 'deduplicate_identical_patch'}]
    runtime._task_executor.close()


def test_missing_source_relation_can_be_proposed_without_prior_omission_signoff():
    p = semantic_proposal()
    missing = p['semantic_plan']['transcripts'].pop()
    p['provenance'] = [r for r in p['provenance'] if not r['target'].startswith('transcripts/')]
    runtime, parent = runtime_with_parent(p)
    seen = []
    scripted(runtime, [{'patches': [patch_row('transcripts', [missing])]}], seen)
    try:
        job = start(runtime, parent, allowed_targets=['transcripts'])
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert child['semantic_plan']['transcripts'] == [missing], job
        assert job['rounds'][0]['outcome'] == 'proposed'
        assert child.get('source_gap_reviews', []) == parent.get('source_gap_reviews', [])
        assert not child.get('resolution_sha256') and not child['accepted']
    finally:
        runtime._task_executor.close()


def test_retained_case_is_advisory_and_excluded_for_its_own_protocol():
    runtime, parent = broken()
    seen = []
    scripted(runtime, [{'patches': [patch_row(TARGET, ['challenge'])]}], seen)
    try:
        job = start(runtime, parent)
        assert job['rounds'][0]['retention']['retained']
        cases = case_snapshot(runtime._contract_store)
        assert len(cases) == len(BUILTIN_CASES)
        assert not job['rounds'][0]['retention']['eligible_for_retrieval']
        retained = case_snapshot(runtime._contract_store, include_quarantined=True)[-1]
        assert retained['quality'] == 'quarantined_semantic_proposal'
        own = retrieve_case(parent, [TARGET], cases)
        assert retained['case_id'] not in [r['case_id'] for r in own['ranking']]
        other = deepcopy(parent)
        other['input']['protocol_id'] = 'AnotherProtocol'
        other['source_sha256'] = '1' * 64
        assert retrieve_case(other, [TARGET], [retained])['selected'] is None
        assert retrieve_case(other, [TARGET], [retained])['excluded'][0]['reason'] == 'format_version_or_quality_not_applicable'
    finally:
        runtime._task_executor.close()


def test_actual_source_unspecified_review_still_needs_information():
    from unit.test_requirement_source_gaps import hole, gap_request, TARGET as KEY_POLICY
    runtime, _ = runtime_with_parent()
    parent = hole()
    parent['clarification_id'] = '12' * 12
    runtime._contract_store.save_clarification(parent['clarification_id'], 'draft', parent)
    try:
        reviewed = prepare_requirement_clarification(runtime, gap_request(parent, classification='source_unspecified', quotes=[]))
        runtime._call_generation_chat = lambda **kw: pytest.fail('missing protocol facts were guessed')
        job = start(runtime, reviewed, allowed_targets=[KEY_POLICY])
        assert job['budget']['host_model_calls'] == 0 and job['stop_reason'] == 'human_review_required'
    finally:
        runtime._task_executor.close()


def test_repeated_invalid_patch_stops_without_consuming_all_possible_rounds():
    runtime, parent = broken()
    seen = []
    invalid = {'patches': [patch_row(TARGET, ['challenge'], quotes=[])]}
    scripted(runtime, [invalid, invalid], seen)
    try:
        job = start(runtime, parent)
        assert job['stop_reason'] == 'repeated_candidate_or_patch'
        assert len(seen) == 2 and job['current_clarification_id'] == parent['clarification_id']
    finally:
        runtime._task_executor.close()


def test_api_defaults_to_case_guidance_and_does_not_rewrite_goals():
    runtime, parent = broken()
    seen = []
    scripted(runtime, [{'patches': [patch_row(TARGET, ['challenge'])]}], seen)
    try:
        body = request(parent)
        body.pop('strategy')
        job = prepare_requirement_clarification(runtime, body)
        assert job['strategy'] == CASE_GUIDED and len(seen) == 1
        child = get_requirement_clarification(runtime, job['current_clarification_id'])
        assert child['semantic_plan']['security_intents'] == parent['semantic_plan']['security_intents']
    finally:
        runtime._task_executor.close()


def test_noop_with_fresh_quotes_is_not_counted_as_a_semantic_revision():
    runtime, parent = runtime_with_parent()
    seen = []
    value = parent['semantic_plan']['messages'][0]['fields']
    scripted(runtime, [{'patches': [patch_row(TARGET, value)]}], seen)
    try:
        receive = next(r for r in parent['semantic_plan']['behavior_constraints']
            if r.get('message_id') == 'ChallengeMessage' and r.get('direction') == 'receive_message')
        job = start(runtime, parent, allowed_targets=[TARGET,
            f"behavior_constraints/{receive['constraint_id']}/receive_fields"], max_rounds=1)
        assert job['current_clarification_id'] == parent['clarification_id']
        assert job['rounds'][0]['reason_code'] == 'repair.no_progress', job
    finally:
        runtime._task_executor.close()


def test_feedback_retries_share_the_original_call_ceiling():
    runtime, parent = broken()
    seen = []
    scripted(runtime, [{'patches': [patch_row(TARGET, ['challenge'], quotes=[])]},
                       {'patches': [patch_row(TARGET, ['challenge'], quotes=['invented source'])]}], seen)
    try:
        job = start(runtime, parent, max_model_calls=2)
        assert job['stop_reason'] == 'repeated_candidate_or_patch'
        assert job['current_clarification_id'] == parent['clarification_id']
        assert job['budget']['host_model_calls'] == len(seen) == 2
        assert job['current_clarification_id'] == parent['clarification_id']
    finally:
        runtime._task_executor.close()
