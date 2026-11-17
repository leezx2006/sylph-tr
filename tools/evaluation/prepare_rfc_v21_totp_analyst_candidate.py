"""Make a narrowly scoped analyst candidate from one frozen observed TOTP response.

This never calls a model, confirms a draft, or awards a correct-L1 label. It
preserves the model response in its original run directory and records every
analyst change separately.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction, source_catalog
from sylph_tr.requirements.requirement_outline import build_outline


BASE = ROOT / "artifacts/layer1-handoff-20260924/rfc-v21-observed-totp-modality1"
BASE_PROPOSAL_SHA256 = "448e4250c8b0a7785f45c502ce0ba2ce5ecf177534cc98eaab34b3b057118a13"
BASE_RESPONSE_SHA256 = "911ebab538b2a27015d5a51dff19494de5fe4a9735f988a7d4d9056dcc692d6b"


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
    facts = structure["modules"]
    data_otp = exactly_one(objects, "data_otp")
    if data_otp["kind"] != "data" or any(o["id"] == "message_otp_submission" for o in objects):
        raise ValueError("analyst_revision.precondition: OTP object identities changed")
    objects.append({"id": "message_otp_submission", "kind": "message", "name": "OTP submission",
                    "aliases": [], "scope": deepcopy(data_otp["scope"]),
                    "source": {"kind": "original_explicit", "citation_ids": ["source_0005"]}})

    message = exactly_one(facts["interaction"]["facts"], "fact_message_otp")
    cell = message["fields"]["message"]
    if cell["status"] != "specified" or cell["value"] != "OTP":
        raise ValueError("analyst_revision.precondition: OTP message field changed")
    cell["value"] = "message_otp_submission"

    parameter_as_key = exactly_one(facts["interaction"]["facts"], "fact_key_time_step")
    if parameter_as_key["kind"] != "key" or parameter_as_key["fields"]["key"]["value"] != "data_time_step":
        raise ValueError("analyst_revision.precondition: time-step misclassification changed")
    facts["interaction"]["facts"].remove(parameter_as_key)

    shared = exactly_one(facts["initial_trust"]["facts"], "fact_key_shared_secret")
    if shared["kind"] != "key" or shared["fields"]["key"]["value"] != "key_shared_secret":
        raise ValueError("analyst_revision.precondition: shared-secret fact changed")
    for name in ("owners", "knowers", "knowers_complete", "acquisition", "trust_basis"):
        field = shared["fields"][name]
        if field["status"] != "specified":
            raise ValueError(f"analyst_revision.precondition: {name} no longer specified")
        field["status"] = "not_stated"
        field["value"] = None

    changes = [
        {"target": "object/message_otp_submission", "action": "add_message_object",
         "basis": ["source_0005"], "reason": "The source says the prover sends an OTP to the verifier."},
        {"target": "fact_message_otp/message", "action": "replace_name_with_message_id",
         "basis": ["source_0005"], "before": "OTP", "after": "message_otp_submission"},
        {"target": "fact_key_time_step", "action": "remove_wrong_key_fact",
         "basis": ["source_0004", "source_0006"],
         "reason": "X is a pre-established time-step parameter, not a cryptographic key."},
        {"target": "fact_key_shared_secret", "action": "retain_unselected_R2_alternatives",
         "basis": ["source_0001"],
         "fields_changed_to_not_stated": ["owners", "knowers", "knowers_complete", "acquisition", "trust_basis"],
         "reason": "R2 permits a shared secret or knowledge of a secret transformation; it does not select an initial key arrangement or exhaustive knowers."},
    ]
    return amended, changes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observed-dir", type=Path, default=BASE,
                        help="read-only observed response directory; content hashes must match the frozen run")
    parser.add_argument("--source-verification", type=Path,
                        default=ROOT / "artifacts/layer1-handoff-20260923/rfc-v12-source-verification-v1.json")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    observed = args.observed_dir
    observed_path = observed.resolve()
    output_path = args.output_dir.resolve()
    if output_path == observed_path or observed_path in output_path.parents:
        raise ValueError("analyst_revision.output: refuse writing into observed evidence")

    run = read(observed / "report.json")
    request = read(observed / "request.json")
    source_report = read(args.source_verification)
    if source_report["report_sha256"] != canonical_sha256({
            key: value for key, value in source_report.items() if key != "report_sha256"}):
        raise ValueError("analyst_revision.binding: source verification report changed")
    if run["case_id"] != "rfc6238_fragment" or run["task_mode"] != "model_existing":
        raise ValueError("analyst_revision.binding: wrong observed case")
    if run["status"] != "draft_created_unconfirmed" or run["draft_sha256"] != "e2dc163889f9b98deafbfd327bc180242e0b5a180507e82a07d9bd03cd6620d7":
        raise ValueError("analyst_revision.binding: base draft changed")
    if run["model_calls"] != 1 or run["correct_layer1_label_issued"] is not False:
        raise ValueError("analyst_revision.binding: original run accounting changed")
    if run["source_sha256"] != text_sha256(request["natural_language"]):
        raise ValueError("analyst_revision.binding: source changed")
    if (run["v12_source_report_sha256"] != source_report["report_sha256"]
            or run["source_sha256"] != source_report["cases"]["rfc6238_fragment"]["source_sha256"]):
        raise ValueError("analyst_revision.binding: frozen RFC source changed")
    if run["request_sha256"] != canonical_sha256(request):
        raise ValueError("analyst_revision.binding: request changed")
    catalog = source_catalog(request["natural_language"])
    if run["source_catalog_sha256"] != catalog["catalog_sha256"]:
        raise ValueError("analyst_revision.binding: source catalog changed")
    responses = list((observed / "runtime/model-calls").rglob("response.json"))
    if len(responses) != 1 or hashlib.sha256(responses[0].read_bytes()).hexdigest() != BASE_RESPONSE_SHA256:
        raise ValueError("analyst_revision.binding: model response changed")
    response = read(responses[0])
    choices = response.get("choices")
    if not isinstance(choices, list) or len(choices) != 1 or choices[0].get("finish_reason") != "stop":
        raise ValueError("analyst_revision.binding: model response was incomplete")
    raw = json.loads(choices[0]["message"]["content"])
    amended, changes = revise(raw)
    compiled, transport = compile_anchored_extraction(amended, source_text=request["natural_language"])
    draft = build_outline(request, compiled, section_source_spans=transport["section_source_spans"])
    report = {
        "schema_version": "sylph-tr.rfc-v21-totp-analyst-candidate/1.0",
        "origin": "analyst_revision_of_observed_model_proposal",
        "status": "mechanically_consistent_pending_source_review" if draft["consistency"]["consistent"] else "structural_conflict",
        "base_run": str(observed).replace("\\", "/"),
        "base_run_model_calls": 1,
        "model_calls": 0, "prover_calls": 0, "second_layer_calls": 0,
        "human_confirmation": False, "semantic_fidelity_passed": False,
        "correct_layer1_label_issued": False,
        "source_sha256": run["source_sha256"],
        "request_sha256": run["request_sha256"],
        "base_response_sha256": BASE_RESPONSE_SHA256,
        "base_proposal_sha256": BASE_PROPOSAL_SHA256,
        "amended_proposal_sha256": canonical_sha256(amended),
        "draft_sha256": draft["draft_sha256"],
        "changes": changes,
        "consistency": draft["consistency"],
        "source_review": "analyst_candidate_pending_independent_semantic_review",
    }
    args.output_dir.mkdir(parents=True, exist_ok=False)
    save(args.output_dir / "request.json", request)
    save(args.output_dir / "proposal.json", amended)
    save(args.output_dir / "draft.json", draft)
    save(args.output_dir / "report.json", report)
    print(json.dumps({"status": report["status"], "output": str(args.output_dir)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
