"""A structurally valid Layer 1 draft can still need source-based local repair."""
from copy import deepcopy
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from integration.test_semantic_action_server_adapter import _runtime
from unit.test_layer1_source_repair import original, patch_for, reviewed_context
from unit.test_layer1_source_agreement import _response
from sylph_tr.hashing import canonical_sha256

from sylph_tr.requirements.layer1_source_repair import (
    apply_repair_patch, build_repair_context, inspect_candidate,
)
from sylph_tr.runtime.api.runtime_clarification import _screen_source_agreement


def _completion(value):
    return {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(value)}}],
            "_sylph_structured_output": {"requested": "json_object", "used": "json_object",
                                          "strict": False, "downgrade_reason": None}}


def test_large_source_screen_has_room_for_a_complete_response():
    request, _, candidate = original("totp")
    calls = []

    def model(**kwargs):
        calls.append(kwargs)
        query = json.loads(kwargs["messages"][1]["content"])["source_agreement_request"]
        if kwargs["max_tokens"] < 12000:
            return {"choices": [{"finish_reason": "length", "message": {"content": "{}"}}]}
        return _completion(_response(query, findings=[]))

    runtime = SimpleNamespace(_model_call_context=SimpleNamespace(),
                              _call_generation_chat=model,
                              _extract_deepseek_result=lambda response:
                              json.loads(response["choices"][0]["message"]["content"]))
    _, _, report, error = _screen_source_agreement(runtime, request, "deepseek-chat", candidate)
    assert error is None
    assert report is not None
    assert len(calls) == 1


def test_source_gate_preserves_structural_draft_and_queues_semantic_suspicion(tmp_path):
    request, raw_response, original_proposal = original("totp")
    context = reviewed_context("totp", request, raw_response, original_proposal)
    valid, _ = apply_repair_patch(original_proposal,
                                  patch_for("totp", context, original_proposal), context,
                                  source_text=request["natural_language"],
                                  original_response=raw_response)
    wrong = deepcopy(valid)
    fact = wrong["structure"]["modules"]["interaction"]["facts"][1]
    assert fact["id"] == "fact_local_check_otp_reuse"
    correct_cell = deepcopy(fact["fields"]["predicate"])
    fact["fields"]["predicate"]["value"] = "reject every later OTP after any successful validation"
    assert inspect_candidate(wrong, source_text=request["natural_language"])["schema_passed"]
    assert not inspect_candidate(wrong, source_text=request["natural_language"])["structural_conflicts"]
    request = {**request, "source_agreement_gate": True}
    first_output = _completion(wrong)
    calls = []

    def model(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return first_output
        body = json.loads(kwargs["messages"][1]["content"])
        if "source_agreement_request" in body:
            query = body["source_agreement_request"]
            bad = any("every later OTP" in str(row["fields"]) for row in query["probes"])
            findings = ([{"fact_id": "fact_local_check_otp_reuse",
                          "path": "/structure/modules/interaction/facts/1/fields/predicate",
                          "verdict": "contradicted", "source_segment_ids": ["source_0008"],
                          "candidate_interpretation": "all later OTPs rejected",
                          "source_interpretation": "only the same successful OTP on repeat",
                          "reason": "The scope is wider than the text"}] if bad else [])
            return _completion(_response(query, findings=findings))
        candidate = body["candidate"]
        repair_context = body["repair_context"]
        assert any(row["code"] == "source.contradicted"
                   for row in repair_context["diagnostics"])
        return _completion({"schema_version": "sylph-tr.layer1-repair-patch/1.0",
                            "context_sha256": repair_context["context_sha256"],
                            "decision": "patch", "reason": "Restore the original source condition",
                            "edits": [{"op": "replace_cell",
                                       "path": "/structure/modules/interaction/facts/1/fields/predicate",
                                       "value": correct_cell,
                                       "source_segment_ids": ["source_0008"],
                                       "reason": "The cited text limits rejection to reuse of the same OTP"}]})

    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    try:
        with patch.object(runtime, "_call_generation_chat", side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        assert len(calls) == 2
        assert draft["semantic_fidelity_passed"] is False
        assert draft['draft_sha256'] == canonical_sha256({
            key: value for key, value in draft.items()
            if key not in ('clarification_id', 'draft_sha256', 'extraction')})
        assert draft["consistency"]["consistent"] is True
        assert draft["extraction"]["source_agreement"]["initial_findings"] == 1
        assert draft["extraction"]["source_agreement"]["latest_findings"] == 1
        assert draft['source_review']['findings'][0]['state'] == 'pending_review'
        assert draft['source_review']['handoff_ready'] is False
        assert draft["extraction"]["source_agreement"]["authority"] == "model_screen_not_semantic_approval"
        identity = draft["clarification_id"]
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        second = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert first["source_agreement"]["findings"][0]["verdict"] == "contradicted"
        assert first["candidate"] == wrong
        assert second is None
        assert draft['structure']['modules']['interaction']['facts'][1]['fields']['predicate'] == fact['fields']['predicate']
    finally:
        runtime.close()


@pytest.mark.parametrize('retry_invalid_json', [False, True])
def test_failed_post_repair_agreement_stops_without_retrying_the_same_candidate(
        tmp_path, retry_invalid_json):
    request, raw_response, original_proposal = original("totp")
    context = reviewed_context("totp", request, raw_response, original_proposal)
    valid, _ = apply_repair_patch(original_proposal,
                                  patch_for("totp", context, original_proposal), context,
                                  source_text=request["natural_language"], original_response=raw_response)
    candidate = deepcopy(valid)
    candidate["structure"]["modules"]["interaction"]["facts"][0]["fields"]["message"]["value"] = "missing_message_typo"
    first_output = _completion(candidate)
    request = {**request, "source_agreement_gate": True}
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    calls = []
    source_screens = []

    def model(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return first_output
        body = json.loads(kwargs["messages"][1]["content"])
        if "source_agreement_request" in body:
            query = body["source_agreement_request"]
            source_screens.append(query)
            if len(source_screens) == 2 and retry_invalid_json:
                response = _completion(_response(query, findings=[]))
                response['choices'][0]['message']['content'] = '{"findings":'
                return response
            reviewed = [row["fact_id"] for row in query["probes"]]
            if len(source_screens) == 1:
                reviewed.pop()
            return _completion({**_response(query, findings=[]), "reviewed_fact_ids": reviewed})
        repair_context = body["repair_context"]
        fact = body["candidate"]["structure"]["modules"]["interaction"]["facts"][0]
        return _completion({"schema_version": "sylph-tr.layer1-repair-patch/1.0",
                            "context_sha256": repair_context["context_sha256"],
                            "decision": "patch", "reason": "Restore the declared message reference",
                            "edits": [{"op": "replace_cell",
                                       "path": "/structure/modules/interaction/facts/0/fields/message",
                                       "value": {**fact["fields"]["message"], "value": "message_otp"},
                                       "source_segment_ids": fact["source"]["citation_ids"],
                                       "reason": "Use the cited OTP message object"}]})

    try:
        with patch.object(runtime, "_call_generation_chat", side_effect=model):
            with pytest.raises(ValueError, match="layer1.agreement.failed"):
                runtime.prepare_requirement_clarification(request)
        assert len(calls) == 3  # extract, structural repair, failed source screen
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        second = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert first["role"] == "first_pass"
        assert first["source_agreement"] is None
        assert second["role"] == "automatic_repair"
        assert second["raw_source_agreement_response"] is not None
        assert second["draft_created"] is False
        assert runtime._contract_store.load_extraction_attempt(identity, 2) is None
        failed = runtime.get_requirement_clarification(identity)
        with patch.object(runtime, "_call_generation_chat", side_effect=model):
            retry_payload = {
                'action': 'retry_screen',
                'parent_candidate_sha256': failed['revision_editor']['candidate_sha256'],
                'confirm_model_calls': True}
            if retry_invalid_json:
                with pytest.raises(ValueError, match='screen.failed'):
                    runtime.resolve_requirement_clarification(identity, retry_payload)
                operation = next(row for row in runtime.get_requirement_clarification(
                    identity)['repair_operations'] if row['action'] == 'retry_screen')
                screen = runtime._contract_store.load_clarification(identity,
                    f"repair-op-{operation['operation_id']}-screen-1-result")
                diagnostic = screen['screen_response_diagnostic']
                assert diagnostic['code'] == 'layer1.source_screen.response_json'
                assert diagnostic['raw_response_sha256'] == canonical_sha256(screen['raw_response'])
                assert operation['screen_response_diagnostics'][0]['diagnostic'] == diagnostic
            else:
                child = runtime.resolve_requirement_clarification(identity, retry_payload)
        assert len(calls) == 4  # explicit retry adds only a source screen
        assert 'source_agreement_request' in json.loads(calls[-1]['messages'][1]['content'])
        if retry_invalid_json:
            assert runtime._contract_store.load_clarification(identity, 'draft') is None
            return
        assert child['extraction']['automatic_repair_count'] == 1
        assert child['source_review']['source_assessment'] == 'not_reviewed'
    finally:
        runtime.close()


def test_failed_initial_agreement_does_not_mark_a_valid_structure_as_a_draft(tmp_path):
    request, raw_response, original_proposal = original("totp")
    context = reviewed_context("totp", request, raw_response, original_proposal)
    valid, _ = apply_repair_patch(original_proposal,
                                  patch_for("totp", context, original_proposal), context,
                                  source_text=request["natural_language"],
                                  original_response=raw_response)
    request = {**request, "source_agreement_gate": True}
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    calls = []

    def model(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return _completion(valid)
        query = json.loads(kwargs["messages"][1]["content"])["source_agreement_request"]
        return _completion({**_response(query, findings=[]), "reviewed_fact_ids": []})

    try:
        with patch.object(runtime, "_call_generation_chat", side_effect=model):
            with pytest.raises(ValueError, match="layer1.agreement.failed"):
                runtime.prepare_requirement_clarification(request)
        assert len(calls) == 2
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first["draft_created"] is False
        assert first["raw_source_agreement_response"] is not None
        assert first["source_agreement_error"].startswith("layer1.agreement.coverage")
        assert runtime._contract_store.load_clarification(identity, "draft") is None
    finally:
        runtime.close()


def test_initial_screen_without_response_has_distinct_call_diagnostic(tmp_path):
    request, raw_response, proposal = original('totp')
    context = reviewed_context('totp', request, raw_response, proposal)
    valid, _ = apply_repair_patch(proposal, patch_for('totp', context, proposal),
                                  context, source_text=request['natural_language'],
                                  original_response=raw_response)
    request = {**request, 'source_agreement_gate': True}
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return _completion(valid)
        raise RuntimeError('fixture source screen outage')

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='source screen outage') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        result = runtime._contract_store.load_clarification(identity, 'source-screen-result')
        assert result['raw_response'] is None
        assert result['screen_response_diagnostic'] is None
        diagnostic = result['screen_call_diagnostic']
        assert diagnostic['schema_version'] == 'sylph-tr.layer1-screen-call-diagnostic/1.0'
        assert diagnostic['code'] == 'layer1.source_screen.no_response'
        working = runtime.get_requirement_clarification(identity)
        assert working['source_screen_response_diagnostic'] is None
        assert working['source_screen_call_diagnostic'] == diagnostic
        loaded = runtime._contract_store.load_clarification

        def changed_diagnostic(who, stage):
            record = loaded(who, stage)
            if who == identity and stage == 'source-screen-result':
                record = deepcopy(record)
                record['screen_call_diagnostic']['code'] = 'provider.response_json'
            return record

        with patch.object(runtime._contract_store, 'load_clarification',
                          side_effect=changed_diagnostic):
            with pytest.raises(ValueError, match='saved call diagnostic changed'):
                runtime.get_requirement_clarification(identity)
        assert len(calls) == 2
    finally:
        runtime.close()
