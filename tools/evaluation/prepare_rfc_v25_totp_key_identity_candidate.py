"""Consolidate the RFC 6238 R5 uniqueness constraint onto the effective TOTP K.

This is an analyst interpretation of R2, R5 and TOTP = HOTP(K,T), pending
independent semantic review. It does not revise frozen model or analyst inputs.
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

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.requirement_outline import build_outline


BASE = ROOT / "tests/fixtures/rfc_v24_totp_semantic_candidate_v1"
BASE_PROPOSAL_SHA256 = "cca4cba710d38f344eddcf274bd65e440712a84e711354d2c14cf30a6bbad8bf"
BASE_DRAFT_SHA256 = "cf342afffbb6d94299df8493607ec67c67c207a90c4eedb72e6797ff17361609"
BASE_REPORT_SHA256 = "844c7f3ac8e054d2d8ef310fdaac0bdbcaef50c6ee7fe4bf49d57e59db35b392"
SOURCE_SHA256 = "fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b"


def read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def build_candidate(base_dir: Path):
    request = deepcopy(read(base_dir / "request.json"))
    proposal = deepcopy(read(base_dir / "proposal.json"))
    base_draft = read(base_dir / "draft.json")
    base_report = read(base_dir / "report.json")
    if (canonical_sha256(proposal) != BASE_PROPOSAL_SHA256
            or base_draft.get("draft_sha256") != BASE_DRAFT_SHA256
            or canonical_sha256(base_report) != BASE_REPORT_SHA256
            or base_report.get("proposal_sha256") != BASE_PROPOSAL_SHA256
            or base_report.get("draft_sha256") != BASE_DRAFT_SHA256
            or hashlib.sha256(request["natural_language"].encode("utf8")).hexdigest() != SOURCE_SHA256
            or request.get("outline_format") != "structured_v2_3"
            or proposal.get("schema_version") != "sylph-tr.layer1-extraction/2.3"):
        raise ValueError("key_identity.binding: frozen v4 candidate changed")
    base_compiled, base_transport = compile_anchored_extraction(
        proposal, source_text=request["natural_language"])
    if build_outline(request, base_compiled,
                     section_source_spans=base_transport["section_source_spans"]) != base_draft:
        raise ValueError("key_identity.binding: frozen v4 draft changed")

    structure = proposal["structure"]
    if structure["schema_version"] != "sylph-tr.layer1-structure/1.2":
        raise ValueError("key_identity.binding: wrong structure revision")
    r5_objects = [row for row in structure["objects"] if row["id"] == "key_unique_secret"]
    if len(r5_objects) != 1 or r5_objects[0]["kind"] != "key":
        raise ValueError("key_identity.binding: expected separate R5 key object")
    structure["objects"] = [row for row in structure["objects"]
                            if row["id"] != "key_unique_secret"]
    r5_facts = [row for row in structure["modules"]["initial_trust"]["facts"]
                if row["id"] == "fact_key_unique_secret"]
    functions = [row for row in structure["modules"]["goals"]["functional_facts"]
                 if row["id"] == "fact_function_unique_secret"]
    relations = [row for row in structure["relations"]
                 if row["id"] == "rel_prover_unique_secret"]
    if (len(r5_facts) != 1 or r5_facts[0]["fields"]["key"]["value"] != "key_unique_secret"
            or len(functions) != 1 or functions[0]["fields"]["data"]["value"] != ["key_unique_secret"]
            or len(relations) != 1 or relations[0]["to_id"] != "key_unique_secret"):
        raise ValueError("key_identity.binding: unexpected R5 references")
    r5_facts[0]["fields"]["key"]["value"] = "key_shared_secret"
    functions[0]["fields"]["data"]["value"] = ["key_shared_secret"]
    relations[0]["to_id"] = "key_shared_secret"

    compiled, transport = compile_anchored_extraction(
        proposal, source_text=request["natural_language"])
    draft = build_outline(request, compiled, section_source_spans=transport["section_source_spans"])
    if (any(row["status"] == "conflict" for row in draft["consistency"]["diagnostics"])
            or not any(row["code"] == "logic.alternatives_unselected"
                       for row in draft["consistency"]["diagnostics"])):
        raise ValueError("key_identity.consistency: source logic or references broken")
    report = {
        "schema_version": "sylph-tr.rfc-v25-totp-key-identity-candidate/1.0",
        "origin": "partial_analyst_revision_of_unreviewed_v24_candidate",
        "status": "r5_unique_key_constraint_linked_to_effective_totp_key_pending_review",
        "source_sha256": SOURCE_SHA256,
        "original_response_sha256": base_report["original_response_sha256"],
        "base_proposal_sha256": BASE_PROPOSAL_SHA256,
        "base_draft_sha256": BASE_DRAFT_SHA256,
        "base_report_sha256": BASE_REPORT_SHA256,
        "proposal_sha256": canonical_sha256(proposal),
        "draft_sha256": draft["draft_sha256"],
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "human_confirmation": False, "semantic_fidelity_passed": False,
        "correct_layer1_label_issued": False, "task_sufficiency_approved": False,
        "runtime_admission_granted": False,
        "interpretation": {
            "source_ids": ["source_0001", "source_0002", "source_0003"],
            "claim": "R5 uniqueness constrains the effective K for each prover in TOTP = HOTP(K,T); it does not introduce a separate protocol key or require per-session rotation.",
            "review_status": "analyst_proposal_pending_independent_review",
        },
        "changes": [
            {"target": "objects/key_unique_secret", "action": "remove_duplicate_key_identity"},
            {"target": "fact_key_unique_secret/fields/key", "action": "reference_effective_totp_key"},
            {"target": "fact_function_unique_secret/fields/data", "action": "reference_effective_totp_key"},
            {"target": "rel_prover_unique_secret/to_id", "action": "reference_effective_totp_key"},
        ],
        "remaining_semantic_questions": [
            "R2 deployment alternative and executable abstraction",
            "per-prover instance scoping of the shared K in generated rules",
            "TOTP time arithmetic and post-success OTP acceptance state",
            "all unreviewed source fields, relations, and task obligations",
        ],
        "consistency": draft["consistency"],
        "authority": "mechanically_bound_partial_analyst_interpretation_not_semantic_approval",
    }
    return request, proposal, draft, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-candidate-dir", type=Path, default=BASE)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    base = args.base_candidate_dir.resolve()
    if output == base or base in output.parents:
        raise ValueError("key_identity.output: refuse modifying frozen source candidate")
    if output.exists():
        raise FileExistsError(output)
    values = build_candidate(base)
    output.mkdir(parents=True, exist_ok=False)
    for name, value in zip(("request.json", "proposal.json", "draft.json", "report.json"), values):
        save(output / name, value)
    print(json.dumps({"status": values[-1]["status"], "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
