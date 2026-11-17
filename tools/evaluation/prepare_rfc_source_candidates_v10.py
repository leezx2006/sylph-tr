"""Revise the frozen RFC candidates without promoting source review to admission.

The proof JWK is a network-supplied verification key, not an initially
trusted token-binding key. TOTP parameter dependence covers both roles.
"""

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_bundle import unresolved_items
from sylph_tr.requirements.layer1_schema import iter_facts
from sylph_tr.requirements.requirement_outline import build_legacy_outline as build_outline
from prepare_rfc_source_candidates_v9 import _relation_source, prepare_revision as prepare_v9


FOLDER = Path("artifacts/layer1-handoff-20260923")


def _read(path):
    return json.loads(path.read_text(encoding="utf8"))


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare_revision(root=ROOT):
    previous = prepare_v9(root)
    folder = root / FOLDER / "real-source-review-v9"
    for identity, case in previous.items():
        if any(case[kind] != _read(folder / f"{identity}-{kind}.json")
               for kind in ("request", "proposal", "draft", "audit")):
            raise ValueError("v10 requires the exact source-bound v9 candidate")
    cases = deepcopy(previous)

    totp = cases["rfc6238_fragment"]
    source = totp["request"]["natural_language"]
    proposal, audit = totp["proposal"], totp["audit"]
    structure = proposal["structure"]
    statements = {row["id"]: row for row in structure["statements"]}
    relation_id = "rel_totp_requires_verifier_parameters"
    if any(row["id"] == relation_id for row in structure["relations"]):
        raise ValueError("v9 already contains the proposed verifier relation")
    relation = {"id": relation_id, "kind": "depends_on", "from_id": "totp_computation",
                "to_id": "parameters_Verifier",
                "source": _relation_source(source, statements,
                    ("totp_equation", "provisioned_parameters"),
                    {"totp_computation", "parameters_Verifier"})}
    structure["relations"].append(relation)
    audit["relation_source_matrix"].append({
        "relation_id": relation_id,
        "source_statement_ids": ["totp_equation", "provisioned_parameters"],
        "cross_module": True,
        "review_status": "pending_independent_semantic_review",
    })
    audit["new_relations"] = [row["id"] for row in structure["relations"]]
    for name in ("required_targets", "blocking_targets"):
        audit["task_sufficiency"][name] = sorted(set(audit["task_sufficiency"][name]) |
                                                  {f"relation/{relation_id}"})

    dpop = cases["rfc9449_fragment"]
    proposal = dpop["proposal"]
    structure = proposal["structure"]
    statements = {row["id"]: row for row in structure["statements"]}
    proof_keys = [fact for _, _, fact in iter_facts(structure)
                  if fact["id"] == "proof_public_key"]
    if len(proof_keys) != 1:
        raise ValueError("v9 proof JWK fact is missing or duplicated")
    proof_key = proof_keys[0]
    if (proof_key["fields"]["acquisition"]["status"] != "specified"
            or proof_key["fields"]["trust_basis"]["status"] != "not_stated"):
        raise ValueError("v9 proof JWK provenance differs from the reviewed candidate")
    proof_key["fields"]["acquisition"] = {
        "status": "specified", "value": "network", "question": ""}
    proof_key["fields"]["trust_basis"] = {
        "status": "not_applicable", "value": None, "question": ""}
    proof_key["source"] = {
        "document_id": "original", "kind": "model_interpretation",
        "spans": list(dict.fromkeys(
            (span["start"], span["end"], span["quote"])
            for statement_id in ("jwt_signature_key", "resource_all_checks_required")
            for span in statements[statement_id]["source"]["spans"])),
    }
    proof_key["source"]["spans"] = [
        {"start": start, "end": end, "quote": quote}
        for start, end, quote in proof_key["source"]["spans"]]
    text = (" The proof JWK is received with the proof and is not by itself a trusted "
            "access-token binding key; the resource server compares it with the "
            "separately validated token-bound key.")
    proposal["sections"]["initial_trust"]["text"] += text
    resource_quote = statements["resource_all_checks_required"]["source"]["spans"][0]["quote"]
    if resource_quote not in proposal["sections"]["initial_trust"]["quotes"]:
        proposal["sections"]["initial_trust"]["quotes"].append(resource_quote)
    dpop["audit"]["source_review_statement_ids"] = [
        "jwt_signature_key", "resource_all_checks_required"]

    for identity, case in cases.items():
        request, proposal, audit = case["request"], case["proposal"], case["audit"]
        source = request["natural_language"]
        if text_sha256(source) != audit["source_sha256"]:
            raise ValueError("v10 source differs from the frozen v9 candidate")
        for _, _, fact in iter_facts(proposal["structure"]):
            for span in fact["source"]["spans"]:
                if source[span["start"]:span["end"]] != span["quote"]:
                    raise ValueError("v10 fact source span differs from frozen input")
        draft = build_outline(request, proposal)
        if (draft["accepted"] is not False or draft["semantic_fidelity_passed"] is not False
                or any(row["status"] == "conflict" for row in draft["consistency"]["diagnostics"])):
            raise ValueError("v10 must remain unaccepted and structurally consistent")
        case["draft"] = draft
        audit.update({
            "revision": 10,
            "previous_files_sha256": {path.name: _sha256(path)
                                      for path in sorted(folder.glob(f"{identity}-*.json"))},
            "proposal_sha256": canonical_sha256(proposal),
            "draft_sha256": draft["draft_sha256"],
            "unresolved_fields_and_scopes": unresolved_items(draft["structure"]),
            "task_sufficiency": {**audit["task_sufficiency"], "status": "incomplete"},
            "human_confirmation": False,
            "independent_semantic_review": False,
            "runtime_admission_granted": False,
            "normal_generation_eligible": False,
            "reviewed_correct_label_issued": False,
            "machine_enforced": False,
            "model_calls": 0,
            "prover_calls": 0,
            "workflow_submissions": 0,
        })
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path,
                        default=ROOT / FOLDER / "real-source-review-v10")
    args = parser.parse_args()
    cases = prepare_revision()
    files = {f"{identity}-{kind}.json": json.dumps(value, ensure_ascii=False, indent=2) + "\n"
             for identity, case in cases.items() for kind, value in case.items()}
    for name, content in files.items():
        path = args.output_dir / name
        if path.exists() and path.read_text(encoding="utf8") != content:
            raise ValueError("existing v10 candidate differs; choose a new versioned directory: " + name)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = args.output_dir / name
        if not path.exists():
            path.write_text(content, encoding="utf8")
    print(json.dumps({"cases": len(cases), "revision": 10,
                      "runtime_admission_granted": False,
                      "reviewed_correct_real_cases": 0,
                      "output": str(args.output_dir)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
