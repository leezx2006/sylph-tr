"""Produce a separately labeled analyst revision of the frozen TOTP 2.2 output.

This fixes bounded structural/conditional mistakes for review. It never changes
the original model response, calls a model, confirms a draft, or awards a
correct-first-layer label.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.requirement_outline import build_outline
from compare_rfc_v22_totp_observed_source_obligations import build_report as build_source_bridge


FIXTURE = ROOT / "tests/fixtures/rfc_v22_totp_observed"
BASE_RESPONSE_SHA256 = "a58a4b91f719852348b4d56fd86b583e8d066a0c9317c499afd3a2b9f01c0659"
BASE_PROPOSAL_SHA256 = "d89a10e8bb5786945a817383eb13b7a01f1b2cfde8e9369901ae3b22027f6b76"
BASE_DRAFT_SHA256 = "c28324ecd5e8acf1d609b89ec41a260f010192c88d9a926d8646cf857c97e76e"


def read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def exactly_one(rows, identity):
    matches = [row for row in rows if row.get("id") == identity]
    if len(matches) != 1:
        raise ValueError(f"analyst_revision.precondition: expected one {identity}")
    return matches[0]


def revise(proposal):
    if canonical_sha256(proposal) != BASE_PROPOSAL_SHA256:
        raise ValueError("analyst_revision.binding: observed proposal changed")
    amended = deepcopy(proposal)
    structure = amended["structure"]
    objects = structure["objects"]
    modules = structure["modules"]
    otp = exactly_one(objects, "data_otp")
    if otp["kind"] != "data" or any(row["id"] == "message_otp_submission" for row in objects):
        raise ValueError("analyst_revision.precondition: OTP object identities changed")
    objects.append({
        "id": "message_otp_submission", "kind": "message", "name": "OTP submission",
        "aliases": [], "scope": deepcopy(otp["scope"]),
        "source": {"kind": "original_explicit", "citation_ids": ["source_0007"]},
    })

    message = exactly_one(modules["interaction"]["facts"], "fact_message_otp")
    message_cell = message["fields"]["message"]
    if message["kind"] != "message" or message_cell != {
            "status": "specified", "value": "OTP", "question": "What is the message?"}:
        raise ValueError("analyst_revision.precondition: OTP message reference changed")
    message_cell["value"] = "message_otp_submission"

    states = modules["state_and_threat"]["state_facts"]
    invented_state = exactly_one(states, "fact_state_otp_validation")
    if (invented_state["kind"] != "state"
            or invented_state["fields"]["state"]["value"] != "state_otp_validation"
            or invented_state["source"]["citation_ids"] != ["source_0008"]):
        raise ValueError("analyst_revision.precondition: validation state changed")
    states.remove(invented_state)
    statement = exactly_one(structure["statements"], "stmt_008")
    if statement["fact_ids"].count("fact_state_otp_validation") != 1:
        raise ValueError("analyst_revision.precondition: state statement link changed")
    statement["fact_ids"].remove("fact_state_otp_validation")

    check = exactly_one(modules["interaction"]["facts"], "fact_local_check_otp_reuse")
    fields = check["fields"]
    if (check["kind"] != "local_check"
            or not fields["predicate"]["value"].startswith("second attempt of the OTP after successful validation")
            or fields["on_success"]["status"] != "specified"
            or fields["on_success"]["value"] != "accept OTP"
            or fields["on_failure"]["status"] != "specified"
            or fields["on_failure"]["value"] != "MUST NOT accept"):
        raise ValueError("analyst_revision.precondition: duplicate-OTP check changed")
    fields["on_success"]["value"] = "MUST NOT accept"
    fields["on_failure"]["status"] = "not_stated"
    fields["on_failure"]["value"] = None

    shared = exactly_one(modules["initial_trust"]["facts"], "fact_key_shared_secret")
    if (shared["kind"] != "key" or shared["fields"]["key"]["value"] != "key_shared_secret"
            or "or" not in shared["fields"]["acquisition"]["value"]):
        raise ValueError("analyst_revision.precondition: R2 alternative changed")
    for field_name in ("owners", "knowers", "knowers_complete", "uses"):
        cell = shared["fields"][field_name]
        if cell["status"] != "specified":
            raise ValueError(f"analyst_revision.precondition: R2 {field_name} changed")
        cell["status"] = "not_stated"
        cell["value"] = None

    unique = exactly_one(modules["initial_trust"]["facts"], "fact_key_unique_secret")
    if (unique["kind"] != "key" or unique["fields"]["key"]["value"] != "key_unique_secret"
            or unique["fields"]["key_kind"]["value"] != "unique secret per prover"
            or unique["source"]["citation_ids"] != ["source_0002"]):
        raise ValueError("analyst_revision.precondition: R5 unique-key fact changed")
    for field_name in ("owners", "knowers", "knowers_complete", "uses"):
        cell = unique["fields"][field_name]
        if cell["status"] != "specified":
            raise ValueError(f"analyst_revision.precondition: R5 {field_name} changed")
        cell["status"] = "not_stated"
        cell["value"] = None

    changes = [
        {"target": "object/message_otp_submission", "action": "add_message_object",
         "basis": ["source_0007"],
         "reason": "The source states that the prover may send an OTP; the model used an undeclared message name."},
        {"target": "fact_message_otp/message", "action": "replace_name_with_message_id",
         "basis": ["source_0007"], "before": "OTP", "after": "message_otp_submission"},
        {"target": "fact_state_otp_validation", "action": "remove_unstated_storage_mechanism",
         "basis": ["source_0008"],
         "reason": "The source requires post-success rejection but does not prescribe a stored validation state."},
        {"target": "fact_local_check_otp_reuse", "action": "correct_conditional_branch",
         "basis": ["source_0008"],
         "before": {"on_success": "accept OTP", "on_failure": "MUST NOT accept"},
         "after": {"on_success": "MUST NOT accept", "on_failure": "not_stated"},
         "reason": "The predicate is the second attempt after success; the prohibition applies when that predicate holds."},
        {"target": "fact_key_shared_secret", "action": "retain_unselected_R2_alternatives",
         "basis": ["source_0001"],
         "fields_changed_to_not_stated": ["owners", "knowers", "knowers_complete", "uses"],
         "reason": "R2 does not select direct sharing over knowledge of a secret transformation, exhaust the knowers, or state an OTP key use in this sentence."},
        {"target": "fact_key_unique_secret", "action": "retain_only_R5_unique_per_prover_claim",
         "basis": ["source_0002"],
         "fields_changed_to_not_stated": ["owners", "knowers", "knowers_complete", "uses"],
         "reason": "R5 requires a unique secret for each prover; this sentence does not identify the full holders, owners or use of that secret."},
    ]
    return amended, changes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observed-dir", type=Path, default=FIXTURE)
    parser.add_argument("--source-verification", type=Path, default=FIXTURE / "source-verification.json")
    parser.add_argument("--readiness", type=Path, default=FIXTURE / "rfc-task-readiness-v7.json")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    observed = args.observed_dir.resolve()
    output = args.output_dir.resolve()
    if (output == observed or observed in output.parents
            or output == args.source_verification.resolve()
            or output == args.readiness.resolve()):
        raise ValueError("analyst_revision.output: refuse modifying original evidence")
    if output.exists():
        raise FileExistsError(output)

    bridge = build_source_bridge(args.observed_dir, args.readiness,
                                 source_verification_path=args.source_verification)
    if (bridge["original_response_sha256"] != BASE_RESPONSE_SHA256
            or bridge["candidate_proposal_sha256"] != BASE_PROPOSAL_SHA256
            or bridge["candidate_draft_sha256"] != BASE_DRAFT_SHA256):
        raise ValueError("analyst_revision.binding: original response, proposal or draft changed")
    request = read(args.observed_dir / "request.json")
    responses = list((args.observed_dir / "runtime/model-calls").glob("**/response.json"))
    proposal = json.loads(read(responses[0])["choices"][0]["message"]["content"])
    amended, changes = revise(proposal)
    compiled, transport = compile_anchored_extraction(amended,
        source_text=request["natural_language"])
    draft = build_outline(request, compiled,
        section_source_spans=transport["section_source_spans"])
    conflicts = [row for row in draft["consistency"]["diagnostics"] if row["status"] == "conflict"]
    if conflicts:
        raise ValueError("analyst_revision.consistency: proposed revision retains a definite conflict")
    report = {
        "schema_version": "sylph-tr.rfc-v22-totp-analyst-candidate/1.0",
        "origin": "analyst_revision_of_observed_model_proposal",
        "status": "structural_conflicts_removed_pending_semantic_review",
        "base_run": str(args.observed_dir).replace("\\", "/"),
        "base_run_model_calls": 1,
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "human_confirmation": False, "semantic_fidelity_passed": False,
        "correct_layer1_label_issued": False,
        "source_sha256": bridge["source_sha256"],
        "source_catalog_sha256": bridge["source_catalog_sha256"],
        "base_source_bridge_sha256": bridge["report_sha256"],
        "base_response_sha256": BASE_RESPONSE_SHA256,
        "base_proposal_sha256": BASE_PROPOSAL_SHA256,
        "base_draft_sha256": BASE_DRAFT_SHA256,
        "amended_proposal_sha256": canonical_sha256(amended),
        "draft_sha256": draft["draft_sha256"],
        "changes": changes,
        "consistency": draft["consistency"],
        "source_review": "analyst_candidate_pending_independent_semantic_review",
    }
    output.mkdir(parents=True, exist_ok=False)
    save(output / "request.json", request)
    save(output / "proposal.json", amended)
    save(output / "draft.json", draft)
    save(output / "report.json", report)
    print(json.dumps({"status": report["status"], "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
