"""Make a reviewable analyst revision of one frozen, rejected DPoP extraction.

This is a local source/structure repair, never a new model response or a
correct-Layer1 label. The original model run remains immutable.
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


BASE = ROOT / "artifacts/layer1-handoff-20260924/rfc-v21-observed-dpop-prompt1"
SOURCE_REPORT = ROOT / "artifacts/layer1-handoff-20260923/rfc-v12-source-verification-v1.json"
BASE_REPORT_SHA256 = "a3fde294a6c25534ece00053b2c42dbedaf079be12ed3880c4fc79f742c11aeb"
BASE_RESPONSE_SHA256 = "3f36e0107ac344ef0e94ddc83ea7df4b46bf8f879e11c5b07b634273b11206cd"
BASE_PROPOSAL_SHA256 = "9db78cbd9747af2e4e293862e8de1c9f8d0c6c4a744da96271d9b63ca5cf5f6a"


def read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def one(rows, identity):
    found = [row for row in rows if row.get("id") == identity]
    if len(found) != 1:
        raise ValueError(f"analyst_revision.precondition: expected exactly one {identity}")
    return found[0]


def replace_reference(cell, before, after):
    if cell.get("status") != "specified" or cell.get("value") != before:
        raise ValueError(f"analyst_revision.precondition: expected reference {before}")
    cell["value"] = deepcopy(after)


def revise(original):
    if canonical_sha256(original) != BASE_PROPOSAL_SHA256:
        raise ValueError("analyst_revision.binding: frozen model proposal changed")
    amended = deepcopy(original)
    structure = amended["structure"]
    objects = structure["objects"]
    modules = structure["modules"]
    if {row["id"] for row in objects} & {"message_dpop_request", "data_jti"}:
        raise ValueError("analyst_revision.precondition: new object IDs already exist")
    scope = deepcopy(one(objects, "data_dpop_proof")["scope"])
    objects.extend([
        {"id": "message_dpop_request", "kind": "message",
         "name": "HTTP request carrying a DPoP proof", "aliases": [],
         "scope": deepcopy(scope),
         "source": {"kind": "original_explicit", "citation_ids": ["source_0031"]}},
        {"id": "data_jti", "kind": "data", "name": "DPoP jti claim value", "aliases": [],
         "scope": deepcopy(scope),
         "source": {"kind": "original_explicit", "citation_ids": ["source_0007"]}},
    ])

    message = one(modules["interaction"]["facts"], "fact_message_dpop_proof")
    replace_reference(message["fields"]["message"], "data_dpop_proof", "message_dpop_request")
    tracking = one(modules["state_and_threat"]["state_facts"], "fact_state_jti_tracking")
    replace_reference(tracking["fields"]["contents"], ["jti values"], ["data_jti"])
    memory_goal = one(modules["goals"]["security_facts"], "fact_security_memory_exhaustion")
    replace_reference(memory_goal["fields"]["data"], ["state_jti_tracking"], ["data_jti"])

    public_key = one(modules["initial_trust"]["facts"], "fact_key_client_public")
    trust = public_key["fields"]["trust_basis"]
    if trust.get("status") != "specified" or "chosen by the client" not in trust.get("value", ""):
        raise ValueError("analyst_revision.precondition: received-key trust claim changed")
    trust.update(status="not_stated", value=None,
                 question="What independent trust or verified token binding, if any, authorizes this received key?")

    statements = structure["statements"]
    nonce = one(statements, "statement_13")
    if nonce["status"] != "mapped" or nonce["fact_ids"] != ["data_nonce"]:
        raise ValueError("analyst_revision.precondition: nonce statement mapping changed")
    nonce["fact_ids"] = []
    unmapped_ids = []
    for row in statements:
        if row["status"] == "mapped" and not row["fact_ids"]:
            row["status"] = "unmapped"
            row["note"] += " Fact-level mapping is missing in this candidate; retain for review."
            unmapped_ids.append(row["id"])
    if len(unmapped_ids) != 24:
        raise ValueError("analyst_revision.precondition: unmapped statement count changed")
    changes = [
        {"target": "object/message_dpop_request", "action": "add_message_object",
         "basis": ["source_0031"]},
        {"target": "object/data_jti", "action": "add_jti_data_object",
         "basis": ["source_0007", "source_0027", "source_0028"]},
        {"target": "fact_message_dpop_proof/message", "action": "replace_data_id_with_message_id",
         "before": "data_dpop_proof", "after": "message_dpop_request"},
        {"target": "fact_state_jti_tracking/contents", "action": "replace_unbound_text_with_data_id",
         "before": ["jti values"], "after": ["data_jti"]},
        {"target": "fact_security_memory_exhaustion/data", "action": "replace_state_id_with_data_id",
         "before": ["state_jti_tracking"], "after": ["data_jti"]},
        {"target": "fact_key_client_public/trust_basis", "action": "retract_unsupported_trust_basis",
         "basis": ["source_0005", "source_0031"]},
        {"target": "statement_13/fact_ids", "action": "remove_object_id_from_fact_mapping",
         "before": ["data_nonce"], "after": []},
        {"target": "structure/statements", "action": "mark_empty_fact_mappings_unmapped",
         "statement_ids": unmapped_ids},
    ]
    return amended, changes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observed-dir", type=Path, default=BASE)
    parser.add_argument("--source-verification", type=Path, default=SOURCE_REPORT)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    observed = args.observed_dir.resolve()
    output = args.output_dir.resolve()
    if output == observed or observed in output.parents:
        raise ValueError("analyst_revision.output: refuse writing into observed evidence")
    if output.exists():
        raise ValueError("analyst_revision.output: refuse overwriting an existing candidate")

    run = read(observed / "report.json")
    request = read(observed / "request.json")
    source_report = read(args.source_verification)
    if canonical_sha256(run) != BASE_REPORT_SHA256:
        raise ValueError("analyst_revision.binding: observed run report changed")
    if source_report["report_sha256"] != canonical_sha256({
            key: value for key, value in source_report.items() if key != "report_sha256"}):
        raise ValueError("analyst_revision.binding: source verification changed")
    if (run["status"] != "extraction_rejected" or run["case_id"] != "rfc9449_fragment"
            or run["task_mode"] != "model_existing" or run["model_calls"] != 1
            or run["correct_layer1_label_issued"] is not False):
        raise ValueError("analyst_revision.binding: wrong observed run")
    if run["source_sha256"] != text_sha256(request["natural_language"]):
        raise ValueError("analyst_revision.binding: source changed")
    if (run["request_sha256"] != canonical_sha256(request)
            or run["source_sha256"] != source_report["cases"]["rfc9449_fragment"]["source_sha256"]
            or run["v12_source_report_sha256"] != source_report["report_sha256"]):
        raise ValueError("analyst_revision.binding: request or source report changed")
    catalog = source_catalog(request["natural_language"])
    if catalog["catalog_sha256"] != run["source_catalog_sha256"]:
        raise ValueError("analyst_revision.binding: source catalog changed")
    responses = list((observed / "runtime/model-calls").rglob("response.json"))
    if len(responses) != 1 or hashlib.sha256(responses[0].read_bytes()).hexdigest() != BASE_RESPONSE_SHA256:
        raise ValueError("analyst_revision.binding: model response changed")
    response = read(responses[0])
    choices = response.get("choices")
    if not isinstance(choices, list) or len(choices) != 1 or choices[0].get("finish_reason") != "stop":
        raise ValueError("analyst_revision.binding: model response incomplete")
    original = json.loads(choices[0]["message"]["content"])
    amended, changes = revise(original)
    compiled, transport = compile_anchored_extraction(amended, source_text=request["natural_language"])
    draft = build_outline(request, compiled, section_source_spans=transport["section_source_spans"])
    if not draft["consistency"]["consistent"] or draft["consistency"]["status"] != "needs_review":
        raise ValueError("analyst_revision.consistency: unexpected candidate status")
    unmapped = [row["id"] for row in amended["structure"]["statements"]
                if row["status"] == "unmapped"]
    report = {
        "schema_version": "sylph-tr.rfc-v21-dpop-analyst-candidate/1.0",
        "origin": "analyst_revision_of_rejected_model_response",
        "status": "mechanically_consistent_pending_source_review",
        "base_run": str(observed).replace("\\", "/"),
        "base_run_model_calls": 1,
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "human_confirmation": False, "semantic_fidelity_passed": False,
        "correct_layer1_label_issued": False, "runtime_admission_granted": False,
        "source_sha256": run["source_sha256"],
        "request_sha256": run["request_sha256"],
        "base_report_sha256": BASE_REPORT_SHA256,
        "base_response_sha256": BASE_RESPONSE_SHA256,
        "base_proposal_sha256": BASE_PROPOSAL_SHA256,
        "amended_proposal_sha256": canonical_sha256(amended),
        "draft_sha256": draft["draft_sha256"],
        "unmapped_source_statements": len(unmapped),
        "unmapped_statement_ids": unmapped,
        "changes": changes,
        "consistency": draft["consistency"],
        "source_review": "pending_independent_field_and_task_scope_review",
        "limitations": [
            "The candidate does not resolve whether optional jti tracking is selected in the modeled deployment.",
            "A received proof jwk is not an initial identity trust root; its representation and token binding remain under review.",
            "Fact-level mappings for 24 source statements remain missing, including several validation conditions.",
        ],
    }
    output.mkdir(parents=True, exist_ok=False)
    save(output / "request.json", request)
    save(output / "proposal.json", amended)
    save(output / "draft.json", draft)
    save(output / "report.json", report)
    print(json.dumps({"status": report["status"], "unmapped": len(unmapped),
                      "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
