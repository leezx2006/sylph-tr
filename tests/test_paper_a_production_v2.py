from __future__ import annotations

import json
from pathlib import Path

from sylph_tr.adequacy.annotation import (
    adjudicate_annotations,
    annotation_agreement,
    make_blind_annotation_packet,
    make_family_annotation_template,
    submit_blind_annotation,
    validate_blind_annotation_packet,
)
from sylph_tr.adequacy.claim_scope import claim_scope_manifest, e_equivalent, project_declared_e
from sylph_tr.adequacy.contracts import requirement_contract
from sylph_tr.adequacy.core.canonical_ir import build_canonical_observation, validate_canonical_observation
from sylph_tr.adequacy.core.status import combine_verdicts, verdict_accepts
from sylph_tr.adequacy.native_frontend import observe_native_fragment
from sylph_tr.adequacy.public import (
    build_tamarin_frontend_attestation,
    certify_native_candidate,
    verify_native_certification,
)


ROOT = Path(__file__).resolve().parents[1]
SOURCE = """theory ProductionV2
begin
rule R: [ Fr(~x) ] --[ Accept(~x) ]-> [ Out(~x) ]
lemma executable: exists-trace "Ex x #i. Accept(x) @ i"
end
"""
REQUIREMENT = "The protocol has a complete execution that produces Accept."


def attestation(source: str, *, passed: bool = True) -> dict:
    outcome = "pass" if passed else "fail"
    code = 0 if passed else 1
    parse = {
        "outcome": outcome,
        "return_code": code,
        "timed_out": False,
        "command": ["tamarin-prover", "candidate.spthy", "--parse-only"],
        "transcript": {"uncompressed_sha256": "1" * 64, "gzip_sha256": "2" * 64},
    }
    wellformed = dict(parse)
    wellformed["command"] = [
        "tamarin-prover", "candidate.spthy", "--precompute-only", "--quit-on-warning",
    ]
    return build_tamarin_frontend_attestation(
        source=source,
        tamarin_version="1.12.0-test",
        executable_sha256="3" * 64,
        parse_stage=parse,
        wellformed_stage=wellformed,
    )


def structural_contract() -> dict:
    return requirement_contract(
        contract_id="production-v2",
        protocol_id="production-v2",
        requirement_text=REQUIREMENT,
        obligations=[{
            "id": "producer", "kind": "tamarin_action_producer_coverage",
            "component": "B", "actions": ["Accept"],
        }],
        independence_level="structural_only",
        candidate_model_access=False,
    )


def annotation_template() -> dict:
    return make_family_annotation_template(
        template_id="production-v2-family-v1",
        protocol_family="request-response",
        allowed_obligation_kinds=["tamarin_action_producer_coverage", "tamarin_positive_trace"],
        interpretation_rules=["Record acceptance reachability and named bindings from requirement text only."],
    )


def dispositions() -> dict:
    return {
        "T+": {"status": "not_applicable", "rationale": "Reachability is not the tested annotation unit."},
        "T-": {"status": "not_applicable", "rationale": "No forbidden trace is stated."},
        "B": {"status": "covered", "rationale": "Accept must have a rule producer."},
        "X": {"status": "not_applicable", "rationale": "No compromise exception is stated."},
    }


ACCESS = {
    "candidate_artifacts_accessed": False,
    "generator_context_accessed": False,
    "other_annotation_accessed": False,
    "direct_annotator_coordination": False,
}


def test_status_algebra_has_one_accepting_value() -> None:
    assert verdict_accepts("pass")
    assert not verdict_accepts("fail")
    assert not verdict_accepts("missing")
    assert not verdict_accepts("unknown")
    assert not verdict_accepts("provenance_error")
    assert combine_verdicts(["pass", "missing"]).value == "unknown"
    assert combine_verdicts(["pass", "fail", "provenance_error"]).value == "provenance_error"


def test_canonical_support_requires_real_frontend_attestation_and_witness_integrity() -> None:
    missing = build_canonical_observation(source=SOURCE, tamarin_attestation=None)
    assert missing["structural_supported"] is True
    assert missing["supported_f"] is False
    rejected = build_canonical_observation(source=SOURCE, tamarin_attestation=attestation(SOURCE, passed=False))
    assert rejected["structural_supported"] is True
    assert rejected["tamarin_frontend_accepted"] is False
    assert rejected["supported_f"] is False
    supported = build_canonical_observation(source=SOURCE, tamarin_attestation=attestation(SOURCE))
    assert supported["supported_f"] is True
    assert supported["witness_index"]
    tampered = json.loads(json.dumps(supported))
    tampered["witness_integrity"] = False
    assert not validate_canonical_observation(tampered)["valid"]


def test_public_pipeline_emits_exact_bounded_guarantee_and_source_witness() -> None:
    contract = structural_contract()
    result = certify_native_candidate(
        requirement_text=REQUIREMENT,
        contract=contract,
        source=SOURCE,
        tamarin_attestation=attestation(SOURCE),
        require_candidate_blind=False,
    )
    assert result["accepted"] is True
    assert result["guarantee"]["supported_f"] is True
    assert result["guarantee"]["valid_evidence"] is True
    assert result["guarantee"]["accept_cert"] is True
    assert result["guarantee"]["adequacy_conclusion"] == "Adeq_bounded_CR"
    assert result["obligations"][0]["source_witness_status"] == "pass"
    assert result["obligations"][0]["source_witnesses"]
    assert "natural-language requirement completeness" in result["guarantee"]["not_claimed"]
    assert verify_native_certification(
        result, requirement_text=REQUIREMENT, contract=contract, source=SOURCE,
    )["valid"]


def test_candidate_blind_information_flow_is_replayable_but_not_error_independence() -> None:
    template = annotation_template()
    packet = make_blind_annotation_packet(
        packet_id="blind-v2", protocol_id="production-v2", split="development",
        requirement_text=REQUIREMENT, protocol_family="request-response",
        family_template=template,
    )
    obligation = {
        "id": "producer", "kind": "tamarin_action_producer_coverage",
        "component": "B", "actions": ["Accept"],
    }
    left = submit_blind_annotation(
        packet, annotator_code="ann-a", obligations=[obligation],
        candidate_access_attestation=False, component_dispositions=dispositions(),
        access_attestation=ACCESS,
    )
    right = submit_blind_annotation(
        packet, annotator_code="ann-b", obligations=[obligation],
        candidate_access_attestation=False, component_dispositions=dispositions(),
        access_attestation=ACCESS,
    )
    agreement = annotation_agreement(left, right)
    assert agreement["jaccard"] == 1.0
    assert agreement["component_disposition_agreement"]["proportion"] == 1.0
    assert "not correctness" in agreement["interpretation"]
    adjudicated = adjudicate_annotations(
        packet, left, right, adjudicator_code="ann-c",
        resolved_obligations=[obligation],
        adjudication_rationale="Both independently identified the explicit producer relation.",
    )
    result = certify_native_candidate(
        requirement_text=REQUIREMENT, contract=adjudicated["contract"], source=SOURCE,
        tamarin_attestation=attestation(SOURCE),
        oracle_evidence=adjudicated["oracle_evidence"],
    )
    assert result["candidate_independence_verified"] is True
    assert result["error_independence_claimed"] is False
    assert result["accepted"] is True

    leaked = json.loads(json.dumps(packet))
    leaked["nested"] = {"generator_prompt": "candidate-producing context"}
    leaked.pop("packet_sha256")
    from sylph_tr.adequacy.annotation import _hash
    leaked["packet_sha256"] = _hash(leaked)
    assert "packet.contains_candidate_artifact" in validate_blind_annotation_packet(leaked)["violations"]


def test_declared_e_and_three_claim_classes_are_separate() -> None:
    report = json.loads((ROOT / "artifacts/research/native-mutation-suite-v2/mutation-suite-report.json").read_text(encoding="utf-8"))
    family = next(row for row in report["families"] if row["family"] == "payload_binding")
    control = next(row for row in family["cells"] if row["cell"] == "control")
    joint = next(row for row in family["cells"] if row["cell"] == "joint")
    control_source = (ROOT / control["path"]).read_text(encoding="utf-8")
    joint_source = (ROOT / joint["path"]).read_text(encoding="utf-8")
    left = project_declared_e(observe_native_fragment(control_source), verifier_results=control["lemma_status"])
    right = project_declared_e(observe_native_fragment(joint_source), verifier_results=joint["lemma_status"])
    assert e_equivalent(left, right)
    assert control["adequacy_accepted"] is True
    assert joint["adequacy_accepted"] is False
    claims = claim_scope_manifest()["claims"]
    assert {row["kind"] for row in claims.values()} == {"mathematical", "empirical", "conditional_formal"}
