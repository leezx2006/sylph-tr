"""Derive an unreviewed TOTP 2.3 logic candidate from the frozen 2.2 analyst revision.

This script changes neither the original model response nor the v2 candidate.
It records R2's source disjunction as an unselected structure for further review.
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
from build_rfc_v22_totp_review_packet import build_packet


OBSERVED = ROOT / "tests/fixtures/rfc_v22_totp_observed"
BASE = ROOT / "tests/fixtures/rfc_v22_totp_analyst_candidate_v2"
BASE_PROPOSAL_SHA256 = "f29fa4590d77c867cc63eab7f3f0ac6a4565bbb1af00a6dc1061280f750b7b00"
BASE_DRAFT_SHA256 = "f0f748537cf180c0126d752a04f2f2d102631a5fd6dbc1e2e2ba94dff8877a05"


def read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def build_candidate(base_dir: Path, observed_dir: Path, readiness_path: Path):
    packet = build_packet(base_dir, observed_dir, readiness_path)
    if (packet["candidate_proposal_sha256"] != BASE_PROPOSAL_SHA256
            or packet["candidate_draft_sha256"] != BASE_DRAFT_SHA256):
        raise ValueError("logic_candidate.binding: v2 candidate differs from frozen base")
    request = deepcopy(read(base_dir / "request.json"))
    proposal = deepcopy(read(base_dir / "proposal.json"))
    if request["outline_format"] != "structured_v2_2" or proposal["schema_version"] != "sylph-tr.layer1-extraction/2.2":
        raise ValueError("logic_candidate.binding: wrong base extraction revision")
    request["outline_format"] = "structured_v2_3"
    proposal["schema_version"] = "sylph-tr.layer1-extraction/2.3"
    structure = proposal["structure"]
    if structure["schema_version"] != "sylph-tr.layer1-structure/1.1":
        raise ValueError("logic_candidate.binding: wrong base structure revision")
    structure["schema_version"] = "sylph-tr.layer1-structure/1.2"
    r2 = [row for row in structure["statements"] if row["id"] == "stmt_001"]
    if len(r2) != 1 or r2[0]["source"]["citation_ids"] != ["source_0001"]:
        raise ValueError("logic_candidate.binding: R2 source statement changed")
    r2[0]["status"] = "unresolved"
    r2[0]["note"] = ("R2 states two source alternatives; the logic group preserves their disjunction, "
                     "but no deployment branch or executable abstraction has been selected.")
    structure["logic_groups"] = [{
        "id": "logic_r2_secret_acquisition", "operator": "at_least_one",
        "alternatives": [
            {"id": "shared_secret", "text": "share the same secret",
             "object_ids": ["role_prover", "role_verifier", "key_shared_secret"]},
            {"id": "secret_transformation",
             "text": "the knowledge of a secret transformation to generate a shared secret",
             "object_ids": ["role_prover", "role_verifier", "key_shared_secret"]},
        ],
        "statement_ids": ["stmt_001"],
        "source": {"kind": "original_explicit", "citation_ids": ["source_0001"]},
    }]
    compiled, transport = compile_anchored_extraction(proposal, source_text=request["natural_language"])
    draft = build_outline(request, compiled, section_source_spans=transport["section_source_spans"])
    if (any(row["status"] == "conflict" for row in draft["consistency"]["diagnostics"])
            or not any(row["code"] == "logic.alternatives_unselected"
                       for row in draft["consistency"]["diagnostics"])):
        raise ValueError("logic_candidate.consistency: source alternatives were not retained for review")
    report = {
        "schema_version": "sylph-tr.rfc-v23-totp-logic-candidate/1.0",
        "origin": "analyst_revision_of_unreviewed_v22_candidate",
        "status": "unselected_source_disjunction_pending_review",
        "source_sha256": packet["source_sha256"],
        "source_catalog_sha256": packet["source_catalog_sha256"],
        "original_response_sha256": packet["original_response_sha256"],
        "base_review_packet_sha256": packet["packet_sha256"],
        "base_proposal_sha256": BASE_PROPOSAL_SHA256,
        "base_draft_sha256": BASE_DRAFT_SHA256,
        "proposal_sha256": canonical_sha256(proposal),
        "draft_sha256": draft["draft_sha256"],
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "human_confirmation": False, "semantic_fidelity_passed": False,
        "correct_layer1_label_issued": False,
        "task_sufficiency_approved": False,
        "changes": [{"target": "stmt_001", "action": "mark_unresolved_pending_branch_modeling_choice",
                     "source_id": "source_0001"},
                    {"target": "logic_r2_secret_acquisition", "action": "add_unselected_source_disjunction",
                     "operator": "at_least_one", "source_id": "source_0001"}],
        "consistency": draft["consistency"],
        "authority": "mechanically_source_bound_analyst_candidate_not_semantic_approval",
    }
    return request, proposal, draft, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-candidate-dir", type=Path, default=BASE)
    parser.add_argument("--observed-dir", type=Path, default=OBSERVED)
    parser.add_argument("--readiness", type=Path, default=OBSERVED / "rfc-task-readiness-v7.json")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    inputs = [args.base_candidate_dir.resolve(), args.observed_dir.resolve()]
    if any(output == folder or folder in output.parents for folder in inputs):
        raise ValueError("logic_candidate.output: refuse modifying source evidence")
    if output.exists():
        raise FileExistsError(output)
    values = build_candidate(args.base_candidate_dir, args.observed_dir, args.readiness)
    output.mkdir(parents=True, exist_ok=False)
    for name, value in zip(("request.json", "proposal.json", "draft.json", "report.json"), values):
        save(output / name, value)
    print(json.dumps({"status": values[-1]["status"], "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
