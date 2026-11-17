"""Build analyst-proposed, source-bound task scopes for two RFC development cases.

This is a review checklist, not an independently approved audit.task_scope or
permission to run model_existing generation.
"""

import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_schema import iter_facts
from build_rfc_model_gate_matrix import build_matrix


FOLDER = Path("artifacts/layer1-handoff-20260923")


def _read(path):
    return json.loads(path.read_text(encoding="utf8"))


def _candidate(root, identity, matrix_case, candidate_revision):
    folder = root / FOLDER / f"real-source-review-{candidate_revision}"
    proposal = _read(folder / f"{identity}-proposal.json")
    audit = _read(folder / f"{identity}-audit.json")
    expected_revision = (12 if candidate_revision == "v12" else
                         11 if candidate_revision == "v11" else
                         10 if candidate_revision == "v10" else
                         9 if candidate_revision == "v9" else
                         8 if identity == "rfc6238_fragment" else 7)
    if (canonical_sha256(proposal) != audit["proposal_sha256"]
            or audit["source_sha256"] != matrix_case["source_sha256"]
            or audit["draft_sha256"] != matrix_case["draft_sha256"]
            or audit["revision"] != expected_revision
            or audit["independent_semantic_review"] is not False
            or audit["runtime_admission_granted"] is not False):
        raise ValueError("task scope requires the exact unreviewed source candidate")
    structure = proposal["structure"]
    modules = {fact["id"]: module for module, _, fact in iter_facts(structure)}
    cross_module = [row["id"] for row in structure["relations"]
                    if row["from_id"] in modules and row["to_id"] in modules
                    and modules[row["from_id"]] != modules[row["to_id"]]]
    relation_audit = {"declared_relation_count": len(structure["relations"]),
                      "cross_module_relation_count": len(cross_module),
                      "cross_module_relation_ids": cross_module,
                      "requires_review": True,
                      "authority": ("presence_check_only_interpreted_relations_pending_review"
                                    if candidate_revision in {"v11", "v12"} else
                                    "presence_check_only_no_inferred_relations")}
    return {fact["id"]: fact for _, _, fact in iter_facts(structure)}, {
        row["id"]: row for row in structure["statements"]}, audit, relation_audit


def _field_unknowns(facts, fact_ids):
    return sorted({f"{identity}/{name}" for identity in fact_ids
                   for name, cell in facts[identity]["fields"].items()
                   if cell["status"] not in {"specified", "not_applicable"}})


def _obligation(*, identity, kind, fact_ids, statement_id, facts, statements,
                machine_enforced, condition="always", source_quote=None, profiles=None):
    statement = statements[statement_id]
    if not set(fact_ids) <= set(statement["fact_ids"]):
        raise ValueError("task obligation lost its statement-to-fact coverage")
    if source_quote is None:
        source_quote = "\n\n".join(span["quote"] for span in statement["source"]["spans"])
    elif not all(span["quote"] in source_quote for span in statement["source"]["spans"]):
        raise ValueError("task obligation differs from its source quotation")
    unknowns = _field_unknowns(facts, fact_ids)
    row = {"id": identity, "kind": kind, "fact_ids": list(fact_ids),
            "statement_id": statement_id, "source_status": statement["status"],
            "source": deepcopy(statement["source"]), "source_quote": source_quote,
            "condition": condition, "unresolved_fact_fields_for_review": unknowns,
            "source_review_needed": statement["status"] != "mapped",
            "field_scope_review_needed": bool(unknowns),
            "machine_enforced": machine_enforced}
    if profiles is not None:
        row["profiles"] = list(profiles)
    return row


def _task(rows, advisory, external, candidate, *, profiles, relation_audit,
          profile_specific=(), source_relations=None,
          interpretation_review_required=False):
    if len({row["id"] for row in rows}) != len(rows):
        raise ValueError("task scope has duplicate source obligations")
    result = {"source_candidate": candidate,
            "task_scope_review_status": "analyst_proposal_pending_independent_review",
            "profiles": profiles,
            "source_obligations": rows,
            "advisory_source_obligations": advisory,
            "profile_specific_source_obligations": list(profile_specific),
            "structure_relation_audit": relation_audit,
            "external_model_contracts": external,
            "blocking_source_obligation_ids": [row["id"] for row in rows if row["source_review_needed"]],
            "blocking_profile_source_obligation_ids": [row["id"] for row in profile_specific
                                                       if row["source_review_needed"]],
            "field_scope_review_obligation_ids": [row["id"] for row in rows if row["field_scope_review_needed"]],
            "blocking_model_obligation_ids": [row["id"] for row in rows if not row["machine_enforced"]],
            "status": "incomplete",
            "not_an_audit_task_scope": True}
    if source_relations is not None:
        result["source_relations"] = deepcopy(source_relations)
        result["blocking_relation_ids"] = [row["id"] for row in source_relations]
    if interpretation_review_required:
        # Mapping a statement to a fact does not sign off its interpretation.
        # Keep this separate from the legacy source_review_needed flag, which
        # combines mapping/representation gaps with explicit trust-boundary review.
        for row in [*rows, *advisory, *profile_specific]:
            row["independent_interpretation_review_needed"] = True
        result["blocking_interpretation_review_obligation_ids"] = [
            row["id"] for row in rows]
        result["blocking_profile_interpretation_review_obligation_ids"] = [
            row["id"] for row in profile_specific]
        result["advisory_interpretation_review_obligation_ids"] = [
            row["id"] for row in advisory]
    return result


def build_report(root=ROOT, *, candidate_revision="v8"):
    if candidate_revision not in {"v8", "v9", "v10", "v11", "v12"}:
        raise ValueError("task readiness requires a supported candidate revision")
    matrix_name = ("rfc-model-gate-matrix-v8.json" if candidate_revision == "v12" else
                   "rfc-model-gate-matrix-v7.json" if candidate_revision == "v11" else
                   "rfc-model-gate-matrix-v6.json" if candidate_revision == "v10" else
                   "rfc-model-gate-matrix-v5.json" if candidate_revision == "v9" else
                   "rfc-model-gate-matrix-v4.json")
    matrix = _read(root / FOLDER / matrix_name)
    if matrix != build_matrix(root, candidate_revision=candidate_revision):
        raise ValueError("task readiness requires the exact model gate matrix")
    totp_matrix = matrix["cases"]["rfc6238_fragment"]
    dpop_matrix = matrix["cases"]["rfc9449_fragment"]
    totp_facts, totp_statements, totp_audit, totp_relations = _candidate(
        root, "rfc6238_fragment", totp_matrix, candidate_revision)
    dpop_facts, dpop_statements, dpop_audit, dpop_relations = _candidate(
        root, "rfc9449_fragment", dpop_matrix, candidate_revision)

    totp_rows = [_obligation(identity=row["id"], kind="validation_gate",
                            fact_ids=[row["fact_id"]], statement_id=row["statement_id"],
                            facts=totp_facts, statements=totp_statements,
                            source_quote=row["source_quote"], machine_enforced=row["machine_enforced"])
                 for row in totp_matrix["gates"]]
    for identity, statement_id, fact_ids in (
            ("otp_formula", "totp_equation", ["totp_computation"]),
            ("otp_submission", "otp_retransmission_allowed", ["otp_submission"]),
            ("provisioned_parameters", "provisioned_parameters",
             ["parameters_Prover", "parameters_Verifier"])):
        totp_rows.append(_obligation(identity=identity, kind="source_workflow",
            fact_ids=fact_ids, statement_id=statement_id,
            facts=totp_facts, statements=totp_statements, machine_enforced=False))
    totp_new = [_obligation(identity=row["id"], kind="source_requirement",
                            fact_ids=[row["fact_id"]], statement_id=row["statement_id"],
                            facts=totp_facts, statements=totp_statements,
                            source_quote=row["source_quote"], machine_enforced=row["machine_enforced"])
                for row in totp_matrix["source_obligations"]]
    totp_advisory = [row for row in totp_new if row["id"] == "default_time_step"]
    totp_rows += [row for row in totp_new if row["id"] != "default_time_step"]

    dpop_rows = []
    for gate in dpop_matrix["gates"]:
        number = gate["number"]
        statement_id = "jwt_signature_key" if number == "6" else f"source_check_{number}"
        dpop_rows.append(_obligation(identity=f"receiver_check_{number}", kind="receiver_check",
            fact_ids=[gate["fact_id"]], statement_id=statement_id,
            facts=dpop_facts, statements=dpop_statements,
            source_quote=gate["source_quote"], machine_enforced=gate["machine_enforced"],
            condition=gate["condition"]))
    for collection, kind in (("client_generation_obligations", "client_generation"),
                             ("resource_submission_obligations", "resource_submission")):
        for row in dpop_matrix[collection]:
            dpop_rows.append(_obligation(identity=row["id"], kind=kind,
                fact_ids=[row["fact_id"]], statement_id=row["statement_id"],
                facts=dpop_facts, statements=dpop_statements,
                source_quote=row["source_quote"], machine_enforced=row["machine_enforced"]))
    all_checks = dpop_statements["resource_all_checks_required"]
    dpop_rows.append(_obligation(identity="all_applicable_checks_conjoined", kind="acceptance_rule",
        fact_ids=all_checks["fact_ids"], statement_id=all_checks["id"],
        facts=dpop_facts, statements=dpop_statements, machine_enforced=False,
        condition="protected_resource_with_dpop_bound_token"))
    if candidate_revision in {"v10", "v11", "v12"}:
        origin = dpop_matrix["proof_key_origin"]
        unknowns = _field_unknowns(dpop_facts, [origin["fact_id"]])
        dpop_rows.append({
            "id": "proof_key_network_origin", "kind": "trust_boundary",
            "fact_ids": [origin["fact_id"]],
            "statement_id": origin["source_statement_ids"][0],
            "source_statement_ids": origin["source_statement_ids"],
            "source_status": dpop_statements[origin["source_statement_ids"][0]]["status"],
            "source_kind": origin["source"]["kind"],
            "source": deepcopy(origin["source"]), "source_quote": origin["source_quote"],
            "condition": "proof_jwk_is_received_not_token_trust_root",
            "unresolved_fact_fields_for_review": unknowns,
            "source_review_needed": True,
            "field_scope_review_needed": bool(unknowns),
            "separately_validated_token_key_required": True,
            "machine_enforced": False,
        })
    profile_specific = []
    for identity, statement_id, fact_ids, profiles in (
            ("server_jti_tracking", "server_jti_tracking_context", ["server_jti_tracking"],
             ["D1", "D2", "D4"]),
            ("client_nonce_reuse", "client_nonce_reuse_permission", ["client_nonce_reuse"],
             ["D2", "D3"]),
            ("server_nonce_reuse", "server_nonce_reuse_permission", ["nonce_reuse"],
             ["D2", "D3"]),
            ("conditional_token_replay", "conditional_token_replay_statement", ["nonce_replay_condition"],
             ["D2"]),
            ("server_nonce_replay_mitigation", "server_nonce_replay_mitigation", [],
             ["D2", "D3"])):
        profile_specific.append(_obligation(identity=identity, kind="profile_condition",
            fact_ids=fact_ids, statement_id=statement_id, facts=dpop_facts,
            statements=dpop_statements, machine_enforced=False, profiles=profiles))
    if len([row for row in dpop_rows if row["kind"] == "receiver_check"]) != 13:
        raise ValueError("task scope lost a DPoP receiver check")

    tasks = {
        "totp_validation_core_shared_secret": _task(totp_rows, totp_advisory, [
            {"id": "trusted_secret_provisioning", "status": "unreviewed_external_boundary",
             "source_fact": False, "purpose": "choose shared-K branch and establish one credential per prover"},
            {"id": "verifier_unix_time_source", "status": "unreviewed_external_boundary",
             "source_fact": False, "purpose": "supply current Unix time with an explicit clock/sync assumption"},
        ], {"case_id": "rfc6238_fragment", "source_sha256": totp_audit["source_sha256"],
            "proposal_sha256": totp_audit["proposal_sha256"],
            "draft_sha256": totp_audit["draft_sha256"]}, profiles=["T1", "T2"],
            relation_audit=totp_relations,
            interpretation_review_required=candidate_revision in {"v11", "v12"},
            source_relations=totp_matrix["source_relations"] if candidate_revision in {"v9", "v10", "v11", "v12"} else None),
        "dpop_bound_resource_access": _task(dpop_rows, [], [
            {"id": "trusted_token_validation", "status": "unreviewed_external_boundary",
             "source_fact": False, "purpose": "derive token validity and bound key from trusted issuer evidence"},
            {"id": "http_jws_jwt_parsing", "status": "unreviewed_external_boundary",
             "source_fact": False, "purpose": "bind parsed header, claims, signature and URI to the same request"},
            {"id": "nonce_issuance_policy", "status": "unreviewed_external_boundary",
             "source_fact": False, "purpose": "record whether a server nonce was provided for each request"},
        ], {"case_id": "rfc9449_fragment", "source_sha256": dpop_audit["source_sha256"],
            "proposal_sha256": dpop_audit["proposal_sha256"],
            "draft_sha256": dpop_audit["draft_sha256"]}, profiles=["D0", "D1", "D2", "D3", "D4"],
            relation_audit=dpop_relations,
            interpretation_review_required=candidate_revision in {"v11", "v12"},
            profile_specific=profile_specific,
            source_relations=dpop_matrix["source_relations"] if candidate_revision in {"v9", "v10", "v11", "v12"} else None),
    }
    body = {"schema_version": ("sylph-tr.rfc-task-readiness/5.0" if candidate_revision in {"v11", "v12"}
                               else "sylph-tr.rfc-task-readiness/3.0" if candidate_revision == "v10"
                               else "sylph-tr.rfc-task-readiness/2.0" if candidate_revision == "v9"
                               else "sylph-tr.rfc-task-readiness/1.0"),
            "candidate_revision": candidate_revision, "model_gate_matrix_sha256": matrix["matrix_sha256"],
            "review_status": "analyst_scope_pending_independent_review",
            "purpose": "task_specific_source_and_model_checklist_not_a_runtime_scope",
            "tasks": tasks, "runtime_admission_granted": False,
            "normal_generation_eligible": False, "semantic_fidelity_verified": False,
            "model_calls": 0, "prover_calls": 0}
    return {**body, "report_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-revision", choices=("v8", "v9", "v10", "v11", "v12"), default="v8")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = build_report(candidate_revision=args.candidate_revision)
    output = args.output or ROOT / FOLDER / (
        "rfc-task-readiness-v7-base.json" if args.candidate_revision == "v12"
        else "rfc-task-readiness-v5.json" if args.candidate_revision == "v11"
        else "rfc-task-readiness-v3.json" if args.candidate_revision == "v10"
        else "rfc-task-readiness-v2.json" if args.candidate_revision == "v9"
        else "rfc-task-readiness-v1.json")
    content = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if output.exists() and output.read_text(encoding="utf8") != content:
        raise ValueError("existing task readiness report differs; choose a new versioned output")
    if not output.exists():
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(content, encoding="utf8")
    print(json.dumps({"tasks": len(result["tasks"]),
                      "blocking_source_obligations": {key: len(task["blocking_source_obligation_ids"])
                                                      for key, task in result["tasks"].items()},
                      "model_calls": 0, "prover_calls": 0,
                      "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
