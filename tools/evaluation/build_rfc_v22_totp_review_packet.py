"""Build a complete blank review packet for the real TOTP 2.2 analyst candidate.

The packet is an inventory bound to frozen evidence, not an audit record or a
runtime/admission credential. Every verdict and task-scope disposition is blank.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import _relation_cites_statement
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.layer1_schema import iter_facts
from sylph_tr.requirements.requirement_outline import build_outline
from compare_rfc_v22_totp_observed_source_obligations import build_report as build_source_bridge


OBSERVED = ROOT / "tests/fixtures/rfc_v22_totp_observed"
CANDIDATE = ROOT / "tests/fixtures/rfc_v22_totp_analyst_candidate_v2"
TASK_ID = "totp_validation_core_shared_secret"
BLANK_INTERPRETATION = {"verdict": None, "rationale": None}
BLANK_SCOPE = {"disposition": None, "rationale": None}


def read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def build_packet(candidate_dir: Path, observed_dir: Path, readiness_path: Path):
    bridge = build_source_bridge(observed_dir, readiness_path)
    candidate = read(candidate_dir / "report.json")
    request = read(candidate_dir / "request.json")
    proposal = read(candidate_dir / "proposal.json")
    draft = read(candidate_dir / "draft.json")
    observed_request = read(observed_dir / "request.json")
    verification = read(observed_dir / "source-verification.json")
    if (request != observed_request
            or candidate.get("schema_version") != "sylph-tr.rfc-v22-totp-analyst-candidate/1.0"
            or candidate.get("origin") != "analyst_revision_of_observed_model_proposal"
            or candidate.get("status") != "structural_conflicts_removed_pending_semantic_review"
            or candidate.get("human_confirmation") is not False
            or candidate.get("semantic_fidelity_passed") is not False
            or candidate.get("correct_layer1_label_issued") is not False
            or any(candidate.get(key) != 0 for key in ("model_calls", "second_layer_calls", "prover_calls"))
            or candidate.get("source_sha256") != bridge["source_sha256"]
            or candidate.get("source_catalog_sha256") != bridge["source_catalog_sha256"]
            or candidate.get("base_source_bridge_sha256") != bridge["report_sha256"]
            or candidate.get("base_response_sha256") != bridge["original_response_sha256"]
            or candidate.get("base_proposal_sha256") != bridge["candidate_proposal_sha256"]
            or candidate.get("base_draft_sha256") != bridge["candidate_draft_sha256"]
            or candidate.get("amended_proposal_sha256") != canonical_sha256(proposal)
            or candidate.get("draft_sha256") != draft.get("draft_sha256")):
        raise ValueError("review_packet.candidate_binding: stale or changed analyst candidate")
    compiled, transport = compile_anchored_extraction(proposal,
        source_text=request["natural_language"])
    rebuilt = build_outline(request, compiled,
        section_source_spans=transport["section_source_spans"])
    if draft != rebuilt or candidate["consistency"] != rebuilt["consistency"]:
        raise ValueError("review_packet.candidate_binding: draft does not reconstruct from amended proposal")
    if any(row["status"] == "conflict" for row in rebuilt["consistency"]["diagnostics"]):
        raise ValueError("review_packet.candidate_binding: amended candidate still has definite conflicts")

    structure = draft["structure"]
    statements = structure["statements"]
    observed_statements = read(observed_dir / "observed-draft.json")["structure"]["statements"]
    observed_sources = {row["id"]: row["source"] for row in observed_statements}
    if (set(observed_sources) != {row["id"] for row in statements}
            or any(observed_sources[row["id"]] != row["source"] for row in statements)):
        raise ValueError("review_packet.candidate_binding: amended statement locations differ from observed response")
    current_statements = {row["id"]: row for row in statements}
    relations = structure["relations"]
    fact_rows = list(iter_facts(structure))
    fact_modules = {fact["id"]: module for module, _, fact in fact_rows}
    nodes = {row["id"]: row for row in structure["objects"]}
    nodes.update({fact["id"]: fact for _, _, fact in fact_rows})
    obligations_by_statement = {row["id"]: [] for row in statements}
    for obligation in bridge["obligations"]:
        for identity in obligation["matched_statement_ids"]:
            obligations_by_statement[identity].append(obligation["obligation_id"])
    obligation_rows = []
    for obligation in bridge["obligations"]:
        current_matches = [current_statements[identity]
                           for identity in obligation["matched_statement_ids"]]
        obligation_rows.append({
            "obligation_id": obligation["obligation_id"],
            "prior_statement_id": obligation["prior_statement_id"],
            "matched_statement_ids": obligation["matched_statement_ids"],
            "observed_original_statement_statuses": obligation["matched_statement_statuses"],
            "current_candidate_statement_statuses": {
                row["id"]: row["status"] for row in current_matches},
            "observed_original_linked_fact_ids": obligation["linked_fact_ids"],
            "current_candidate_linked_fact_ids": list(dict.fromkeys(
                fact_id for row in current_matches for fact_id in row["fact_ids"])),
            "current_candidate_unmapped_statement_ids": [
                row["id"] for row in current_matches if row["status"] != "mapped"],
            "location_status": obligation["location_status"],
            "location_match_authority": obligation["match_authority"],
            "task_scope_review": dict(BLANK_SCOPE),
        })

    statement_rows = []
    for statement in statements:
        statement_rows.append({
            "id": statement["id"], "source": statement["source"],
            "source_status": statement["status"], "candidate_note": statement["note"],
            "fact_ids": list(statement["fact_ids"]),
            "modules": sorted({fact_modules[fact_id] for fact_id in statement["fact_ids"]}),
            "relation_ids": [relation["id"] for relation in relations
                             if _relation_cites_statement(relation, statement)],
            "legacy_task_obligation_ids_by_location_only": obligations_by_statement[statement["id"]],
            "interpretation_review": dict(BLANK_INTERPRETATION),
            "task_scope_review": dict(BLANK_SCOPE),
        })
    relation_rows = [{
        "id": relation["id"], "candidate_relation": relation,
        "relation_sha256": canonical_sha256(relation),
        "cited_statement_ids": [statement["id"] for statement in statements
                                if _relation_cites_statement(relation, statement)],
        "endpoints": [{"position": position, "id": relation[key],
                       "snapshot": nodes[relation[key]]}
                      for position, key in (("from", "from_id"), ("to", "to_id"))],
        "semantic_review": dict(BLANK_INTERPRETATION),
        "task_scope_review": dict(BLANK_SCOPE),
    } for relation in relations]
    object_rows = [{"id": obj["id"], "candidate_object": obj,
                    "snapshot_sha256": canonical_sha256(obj),
                    "interpretation_review": dict(BLANK_INTERPRETATION)}
                   for obj in structure["objects"]]
    facts = []
    for module, path, fact in fact_rows:
        fields = [{
            "id": f"{fact['id']}/{name}", "path": f"{path}/fields/{name}",
            "name": name, "cell": cell, "source": fact["source"],
            "snapshot_sha256": canonical_sha256({
                "fact": fact, "field": name, "field_source": fact["source"]}),
            "interpretation_review": dict(BLANK_INTERPRETATION),
        } for name, cell in fact["fields"].items()]
        facts.append({"id": fact["id"], "module": module, "path": path,
                      "candidate_fact": fact, "fact_sha256": canonical_sha256(fact),
                      "statement_ids": [row["id"] for row in statements if fact["id"] in row["fact_ids"]],
                      "field_reviews": fields})

    risks = [
        ("r2_alternative_not_typed", "source_0001",
         "Does the candidate preserve R2 as a disjunction, without asserting a deployment branch as an original fact? If a model selects one branch, is that choice recorded separately?"),
        ("r5_unique_secret_scope", "source_0002",
         "Does unique per prover remain distinct from unique per session or per credential?"),
        ("otp_rejection_condition", "source_0008",
         "Does the model reject the same OTP only on a second attempt after a successful validation, without assuming the first attempt must succeed?"),
        ("acceptance_state_modeling_choice", "source_0008",
         "If a ledger or linear state is used, is it labeled as a modeling choice rather than an original storage mechanism?"),
        ("delay_policy_should", "source_0021",
         "Is the SHOULD delay-window policy treated according to its modality and this task's scope?"),
        ("network_delay_recommendation", "source_0024",
         "Is the at-most-one-step network-delay recommendation kept distinct from a mandatory acceptance rule?"),
    ]
    catalog = read(observed_dir / "source-catalog.json")
    segments = {row["id"]: row for row in catalog["segments"]}
    risk_rows = [{"id": identity, "source_segment": segments[source_id],
                  "review_question": question, "review": {"decision": None, "rationale": None}}
                 for identity, source_id, question in risks]
    source_record = verification["cases"]["rfc6238_fragment"]
    body = {
        "schema_version": "sylph-tr.rfc-v22-totp-review-packet/1.0",
        "origin": candidate["origin"], "task_id": TASK_ID,
        "source_url": source_record["source_url"],
        "parent_sha256": source_record["parent_sha256"],
        "source_sha256": bridge["source_sha256"],
        "source_catalog_sha256": bridge["source_catalog_sha256"],
        "original_response_sha256": bridge["original_response_sha256"],
        "source_bridge_sha256": bridge["report_sha256"],
        "candidate_proposal_sha256": candidate["amended_proposal_sha256"],
        "candidate_draft_sha256": candidate["draft_sha256"],
        "objects": object_rows, "facts": facts, "statements": statement_rows,
        "relations": relation_rows, "task_obligations": obligation_rows,
        "source_location_complete_count": bridge["location_complete_count"],
        "obligations_with_unmapped_statement_count": sum(
            bool(row["current_candidate_unmapped_statement_ids"]) for row in obligation_rows),
        "risk_questions": risk_rows,
        "independent_semantic_review": False, "task_sufficiency_approved": False,
        "reviewed_correct_label_issued": False, "runtime_admission_granted": False,
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "purpose": "complete_blank_review_inventory_not_an_approval_record",
    }
    return {**body, "packet_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-dir", type=Path, default=CANDIDATE)
    parser.add_argument("--observed-dir", type=Path, default=OBSERVED)
    parser.add_argument("--readiness", type=Path, default=OBSERVED / "rfc-task-readiness-v7.json")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    inputs = [args.candidate_dir.resolve(), args.observed_dir.resolve()]
    if any(output == folder or folder in output.parents for folder in inputs) or output == args.readiness.resolve():
        raise ValueError("review_packet.output: refuse modifying input evidence")
    if output.exists():
        raise FileExistsError(output)
    packet = build_packet(args.candidate_dir, args.observed_dir, args.readiness)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(packet, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    print(json.dumps({
        "status": "unassessed_review_inventory",
        "statements": len(packet["statements"]), "relations": len(packet["relations"]),
        "objects": len(packet["objects"]),
        "fields": sum(len(row["field_reviews"]) for row in packet["facts"]),
        "output": str(args.output),
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
