"""The source-agreement screen may flag a fact, but may not certify fidelity."""
from copy import deepcopy

import pytest

from unit.test_layer1_source_repair import original, patch_for

from sylph_tr.requirements.source_agreement import (
    build_source_agreement_request, validate_source_agreement_response,
)
from sylph_tr.requirements.layer1_source_repair import (
    inspect_candidate, build_repair_context, apply_repair_patch,
)
from sylph_tr.requirements.source_review import create_review, transition_review


def confirmed_review(candidate, source, agreement):
    review = create_review(candidate, source, agreement)
    return transition_review(review, {'review_sha256':review['review_sha256'],
        'source_assessment':'not_reviewed', 'decisions':[
            {'id':r['id'], 'state':'confirmed_error', 'reason':'Fixture source review confirms the reported error',
             'source_segment_ids':r['finding']['source_segment_ids']} for r in review['findings']]}, candidate, source)


def _response(request, *, findings):
    result = {
        "schema_version": request["schema_version"],
        "request_sha256": request["request_sha256"],
        "reviewed_fact_ids": [row["fact_id"] for row in request["probes"]],
        "findings": findings,
    }
    if 'source_probes' in request:
        result["reviewed_source_segment_ids"] = [row["id"] for row in request["source_probes"]]
        result["coverage_findings"] = []
    if 'entity_probes' in request:
        result['reviewed_entity_ids'] = [row['id'] for row in request['entity_probes']]
        result['entity_findings'] = []
    if 'source_version_sha256' in request:
        result['source_version_sha256'] = request['source_version_sha256']
    return result


def _finding():
    return {
        "fact_id": "fact_local_check_otp_reuse",
        "path": "/structure/modules/interaction/facts/1/fields/predicate",
        "verdict": "contradicted",
        "source_segment_ids": ["source_0008"],
        "candidate_interpretation": "Reject every later OTP after one success",
        "source_interpretation": "Reject a second attempt of the same successfully validated OTP",
        "reason": "The candidate widens the rejection scope",
    }


def test_source_disagreement_becomes_a_bounded_diagnostic_without_certifying_fidelity():
    request, raw_response, candidate = original("totp")
    agreement_request = build_source_agreement_request(candidate, request["natural_language"])
    declared = {row["id"]: row for row in agreement_request["objects"]}
    assert declared["role_prover"]["kind"] == "role"
    assert declared["role_prover"]["name"]
    finding = _finding()
    agreement = validate_source_agreement_response(
        agreement_request, _response(agreement_request, findings=[finding]))
    review = confirmed_review(candidate, request['natural_language'], agreement)
    inspection = inspect_candidate(candidate, source_text=request["natural_language"],
                                   source_agreement=agreement, source_review=review)
    assert any(row["code"] == "source.contradicted" and row["path"] == finding["path"]
               for row in inspection["diagnostics"])
    assert finding["path"] in inspection["allowed"]["cell_paths"]
    assert inspection["semantic_fidelity_passed"] is False
    context = build_repair_context(request, raw_response, candidate, inspection,
                                   round_index=1, source_agreement=agreement, source_review=review)
    assert context["source_agreement_sha256"] == agreement["agreement_sha256"]


def test_agreement_rejects_missing_coverage_wrong_source_and_stale_candidate():
    request, _, candidate = original("totp")
    agreement_request = build_source_agreement_request(candidate, request["natural_language"])
    response = _response(agreement_request, findings=[_finding()])
    missing = deepcopy(response)
    missing["reviewed_fact_ids"].pop()
    with pytest.raises(ValueError, match="coverage"):
        validate_source_agreement_response(agreement_request, missing)
    wrong_source = deepcopy(response)
    wrong_source["findings"][0]["source_segment_ids"] = ["source_0001"]
    with pytest.raises(ValueError, match="source"):
        validate_source_agreement_response(agreement_request, wrong_source)
    changed = deepcopy(candidate)
    changed["structure"]["modules"]["interaction"]["facts"][1]["fields"]["predicate"]["value"] = "changed"
    changed_request = build_source_agreement_request(changed, request["natural_language"])
    with pytest.raises(ValueError, match="binding"):
        validate_source_agreement_response(changed_request, response)
    changed_source_request = build_source_agreement_request(
        candidate, request["natural_language"] + "\nAdditional source context.")
    with pytest.raises(ValueError, match="binding"):
        validate_source_agreement_response(changed_source_request, response)
    malformed = deepcopy(response)
    malformed["reviewed_fact_ids"][0] = {}
    with pytest.raises(ValueError, match="coverage"):
        validate_source_agreement_response(agreement_request, malformed)


def test_insufficient_source_support_cannot_authorize_a_new_object_or_cell_value():
    request, raw_response, candidate = original("totp")
    agreement_request = build_source_agreement_request(candidate, request["natural_language"])
    finding = {
        "fact_id": "fact_state_otp_reuse",
        "path": "/structure/modules/state_and_threat/state_facts/0/fields/state",
        "verdict": "insufficient",
        "source_segment_ids": ["source_0008"],
        "candidate_interpretation": "A stored OTP reuse state exists",
        "source_interpretation": "The text specifies rejection behavior but not storage",
        "reason": "Storage implementation is unstated",
    }
    agreement = validate_source_agreement_response(
        agreement_request, _response(agreement_request, findings=[finding]))
    review = confirmed_review(candidate, request['natural_language'], agreement)
    inspection = inspect_candidate(candidate, source_text=request["natural_language"],
                                   source_agreement=agreement, source_review=review)
    context = build_repair_context(request, raw_response, candidate, inspection,
                                   round_index=1, source_agreement=agreement, source_review=review)
    assert "fact_state_otp_reuse" in context["allowed"]["remove_fact_ids"]
    patch = {"schema_version": "sylph-tr.layer1-repair-patch/1.0",
             "context_sha256": context["context_sha256"], "decision": "patch",
             "reason": "Attempt to invent a replacement state despite insufficient evidence",
             "edits": [{"op": "replace_cell", "path": finding["path"],
                        "value": deepcopy(candidate["structure"]["modules"]["state_and_threat"]
                                          ["state_facts"][0]["fields"]["state"]),
                        "source_segment_ids": ["source_0008"], "reason": "invent state"}]}
    with pytest.raises(ValueError, match="insufficient evidence"):
        apply_repair_patch(candidate, patch, context,
                           source_text=request["natural_language"], original_response=raw_response)


def test_semantic_gate_can_remove_a_structurally_valid_but_invented_nonce_key_fact():
    request, raw_response, proposal = original("dpop")
    proposal = deepcopy(proposal)
    key_fact = proposal["structure"]["modules"]["interaction"]["facts"][15]
    key_fact["fields"]["key"]["value"] = "key_client_public"
    inspection = inspect_candidate(proposal, source_text=request["natural_language"])
    context = build_repair_context(request, raw_response, proposal, inspection, round_index=1)
    message_patch = patch_for("dpop", context, proposal)
    message_patch["edits"] = message_patch["edits"][1:]
    valid, _ = apply_repair_patch(proposal, message_patch, context,
                                  source_text=request["natural_language"], original_response=raw_response)
    before = inspect_candidate(valid, source_text=request["natural_language"])
    assert before["schema_passed"] and not before["structural_conflicts"]
    agreement_request = build_source_agreement_request(valid, request["natural_language"])
    finding = {"fact_id": "fact_key_dpop_nonce",
               "path": "/structure/modules/interaction/facts/15/fields/key_kind",
               "verdict": "contradicted",
               "source_segment_ids": ["source_0021"],
               "candidate_interpretation": "The server nonce is a cryptographic key",
               "source_interpretation": "The nonce is protocol data, not a key",
               "reason": "The candidate invents a key fact"}
    agreement = validate_source_agreement_response(
        agreement_request, _response(agreement_request, findings=[finding]))
    review = confirmed_review(valid, request['natural_language'], agreement)
    with_gate = inspect_candidate(valid, source_text=request["natural_language"],
                                  source_agreement=agreement, source_review=review)
    assert "fact_key_dpop_nonce" in with_gate["allowed"]["remove_fact_ids"]
    repair_context = build_repair_context(request, raw_response, valid, with_gate,
                                          round_index=1, source_agreement=agreement, source_review=review)
    linked = [row["id"] for row in valid["structure"]["relations"]
              if "fact_key_dpop_nonce" in (row["from_id"], row["to_id"])]
    removal = {"schema_version": "sylph-tr.layer1-repair-patch/1.0",
               "context_sha256": repair_context["context_sha256"],
               "decision": "patch", "reason": "Do not represent the nonce as a key",
               "edits": [{"op": "remove_fact", "fact_id": "fact_key_dpop_nonce",
                          "affected_relation_ids": linked,
                          "source_segment_ids": ["source_0021", "source_0022"],
                          "reason": "The cited nonce is protocol data"}]}
    revised, receipt = apply_repair_patch(valid, removal, repair_context,
                                           source_text=request["natural_language"],
                                           original_response=raw_response)
    assert all(row["id"] != "fact_key_dpop_nonce" for row in revised["structure"]["modules"]
               ["interaction"]["facts"])
    assert receipt["semantic_fidelity_passed"] is False
