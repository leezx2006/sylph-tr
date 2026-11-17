"""Correct the known RFC 6238 R2 alias error in a new, unreviewed candidate.

The frozen real model output, v2 analyst candidate, and v3 logic candidate
remain unchanged. This is a partial analyst revision, not semantic approval.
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


BASE = ROOT / "tests/fixtures/rfc_v23_totp_logic_candidate_v1"
BASE_PROPOSAL_SHA256 = "27f6499b5ec5872027c52e8a7a6702bb9d0557726e3b75c5ea3cc6fc6a723b8f"
BASE_DRAFT_SHA256 = "696183877fde70ff8e37dc238e827cc8d247976e729b5aa4089e01db80220420"
BASE_REPORT_SHA256 = "6ee5b7fa02154f9b92b2a307c9fb1fe19da6bc8f9e980744caefd8eb8b54a27e"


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
            or canonical_sha256(base_report) != BASE_REPORT_SHA256
            or base_draft.get("draft_sha256") != BASE_DRAFT_SHA256
            or base_report.get("proposal_sha256") != BASE_PROPOSAL_SHA256
            or base_report.get("draft_sha256") != BASE_DRAFT_SHA256
            or request.get("outline_format") != "structured_v2_3"
            or proposal.get("schema_version") != "sylph-tr.layer1-extraction/2.3"):
        raise ValueError("semantic_candidate.binding: frozen v3 candidate changed")
    if hashlib.sha256(request["natural_language"].encode("utf8")).hexdigest() != base_report["source_sha256"]:
        raise ValueError("semantic_candidate.binding: frozen source text changed")
    base_compiled, base_transport = compile_anchored_extraction(
        proposal, source_text=request["natural_language"])
    rebuilt_base_draft = build_outline(
        request, base_compiled, section_source_spans=base_transport["section_source_spans"])
    if rebuilt_base_draft != base_draft:
        raise ValueError("semantic_candidate.binding: frozen v3 draft changed")
    structure = proposal["structure"]
    if structure["schema_version"] != "sylph-tr.layer1-structure/1.2":
        raise ValueError("semantic_candidate.binding: wrong base structure revision")
    shared = [row for row in structure["objects"] if row["id"] == "key_shared_secret"]
    if len(shared) != 1 or shared[0]["aliases"] != ["secret transformation"]:
        raise ValueError("semantic_candidate.binding: known alias error is absent or changed")
    shared[0]["aliases"] = []
    knowledge_id = "data_secret_transformation_knowledge"
    if any(row["id"] == knowledge_id for row in structure["objects"]):
        raise ValueError("semantic_candidate.binding: transformation knowledge object already exists")
    structure["objects"].append({
        "id": knowledge_id, "kind": "data", "name": "knowledge of a secret transformation",
        "aliases": [],
        "scope": {"status": "not_stated", "value": None,
                  "question": "What is the scope of the secret transformation knowledge?"},
        "source": {"kind": "original_explicit", "citation_ids": ["source_0001"]},
    })
    groups = [row for row in structure["logic_groups"]
              if row["id"] == "logic_r2_secret_acquisition"]
    if len(groups) != 1 or groups[0]["operator"] != "at_least_one":
        raise ValueError("semantic_candidate.binding: expected R2 source disjunction")
    alternatives = groups[0]["alternatives"]
    if ([row["id"] for row in alternatives] != ["shared_secret", "secret_transformation"]
            or knowledge_id in alternatives[0]["object_ids"]):
        raise ValueError("semantic_candidate.binding: R2 alternatives changed")
    alternatives[1]["object_ids"].append(knowledge_id)
    compiled, transport = compile_anchored_extraction(
        proposal, source_text=request["natural_language"])
    draft = build_outline(request, compiled, section_source_spans=transport["section_source_spans"])
    if (any(row["status"] == "conflict" for row in draft["consistency"]["diagnostics"])
            or not any(row["code"] == "logic.alternatives_unselected"
                       for row in draft["consistency"]["diagnostics"])):
        raise ValueError("semantic_candidate.consistency: source alternatives lost")
    report = {
        "schema_version": "sylph-tr.rfc-v24-totp-semantic-candidate/1.0",
        "origin": "partial_analyst_revision_of_unreviewed_v23_candidate",
        "status": "known_r2_alias_error_revised_other_semantics_pending_review",
        "source_sha256": base_report["source_sha256"],
        "original_response_sha256": base_report["original_response_sha256"],
        "base_proposal_sha256": BASE_PROPOSAL_SHA256,
        "base_draft_sha256": BASE_DRAFT_SHA256,
        "proposal_sha256": canonical_sha256(proposal),
        "draft_sha256": draft["draft_sha256"],
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "human_confirmation": False, "semantic_fidelity_passed": False,
        "correct_layer1_label_issued": False, "task_sufficiency_approved": False,
        "runtime_admission_granted": False,
        "changes": [
            {"target": "objects/key_shared_secret/aliases", "action": "remove_false_secret_transformation_alias",
             "source_id": "source_0001"},
            {"target": knowledge_id, "action": "represent_alternative_secret_transformation_knowledge",
             "source_id": "source_0001"},
            {"target": "logic_r2_secret_acquisition/secret_transformation",
             "action": "link_distinct_knowledge_object", "source_id": "source_0001"},
        ],
        "remaining_semantic_questions": [
            "R5 key_unique_secret and R2 key_shared_secret identity and scope",
            "R2 deployment alternative and executable abstraction",
            "TOTP time arithmetic and post-success OTP acceptance state",
            "all unreviewed source fields, relations, and task obligations",
        ],
        "consistency": draft["consistency"],
        "authority": "mechanically_source_bound_partial_analyst_revision_not_semantic_approval",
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
        raise ValueError("semantic_candidate.output: refuse modifying frozen source candidate")
    if output.exists():
        raise FileExistsError(output)
    values = build_candidate(base)
    output.mkdir(parents=True, exist_ok=False)
    for name, value in zip(("request.json", "proposal.json", "draft.json", "report.json"), values):
        save(output / name, value)
    print(json.dumps({"status": values[-1]["status"], "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
