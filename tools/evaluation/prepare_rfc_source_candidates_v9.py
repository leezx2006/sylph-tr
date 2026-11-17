"""Add analyst-proposed, source-spanned cross-module RFC relations.

This preserves v8 facts and source slices. Depends-on edges remain semantic
review items; they do not authorize generation or prove source entailment.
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
from prepare_rfc_source_candidates_v8 import prepare_revision as prepare_v8


FOLDER = Path("artifacts/layer1-handoff-20260923")
RELATIONS = {
    "rfc6238_fragment": (
        ("rel_totp_requires_time_step", "totp_computation", "time_step_computation",
         ("totp_equation", "integer_time_step_count")),
        ("rel_totp_requires_provisioned_parameters", "totp_computation", "parameters_Prover",
         ("totp_equation", "integer_time_step_count", "provisioned_parameters")),
        ("rel_validation_window_uses_time_step", "validation_delay_window_policy",
         "time_step_computation", ("validation_delay_window_recommendation", "integer_time_step_count")),
        ("rel_repeat_acceptance_follows_submission", "reject_second_acceptance", "otp_submission",
         ("otp_second_acceptance_forbidden", "otp_retransmission_allowed")),
    ),
    "rfc9449_fragment": (
        ("rel_signature_check_uses_proof_jwk", "jwt_signature_check", "proof_public_key",
         ("jwt_signature_key",)),
        ("rel_token_binding_uses_proof_jwk", "dpop_check_12b", "proof_public_key",
         ("source_check_12b", "jwt_signature_key")),
        ("rel_ath_uses_submitted_token", "dpop_check_12a", "client_dpop_authorization_scheme",
         ("source_check_12a", "resource_dpop_authorization_scheme")),
        ("rel_nonce_replay_claim_requires_jti_tracking", "nonce_replay_condition",
         "server_jti_tracking", ("conditional_token_replay_statement", "server_jti_tracking_context")),
    ),
}


def _read(path):
    return json.loads(path.read_text(encoding="utf8"))


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _relation_source(source, statements, statement_ids, endpoints):
    if not endpoints <= {fact_id for identity in statement_ids for fact_id in statements[identity]["fact_ids"]}:
        raise ValueError("v9 relation endpoints lack a source statement link")
    spans = []
    for identity in statement_ids:
        binding = statements[identity]["source"]
        if binding["document_id"] != "original" or binding["kind"] != "original_explicit":
            raise ValueError("v9 relation needs original-source statements")
        for span in binding["spans"]:
            if source[span["start"]:span["end"]] != span["quote"]:
                raise ValueError("v9 relation source span differs from the frozen text")
            if span not in spans:
                spans.append(deepcopy(span))
    return {"document_id": "original", "kind": "original_explicit", "spans": spans}


def prepare_revision(root=ROOT):
    previous = prepare_v8(root)
    folder = root / FOLDER / "real-source-review-v8"
    for identity, case in previous.items():
        if any(case[kind] != _read(folder / f"{identity}-{kind}.json")
               for kind in ("request", "proposal", "draft", "audit")):
            raise ValueError("v9 requires the exact source-bound v8 candidate")
    cases = deepcopy(previous)
    for identity, case in cases.items():
        request, proposal, audit = case["request"], case["proposal"], case["audit"]
        source = request["natural_language"]
        if text_sha256(source) != audit["source_sha256"]:
            raise ValueError("v9 source differs from the frozen v8 candidate")
        structure = proposal["structure"]
        if structure["relations"]:
            raise ValueError("v8 already contains explicit relations")
        facts = {row["id"]: module for module, _, row in iter_facts(structure)}
        statements = {row["id"]: row for row in structure["statements"]}
        relation_rows = []
        relation_audit = []
        for relation_id, from_id, to_id, statement_ids in RELATIONS[identity]:
            if from_id not in facts or to_id not in facts:
                raise ValueError("v9 relation endpoint does not exist")
            binding = _relation_source(source, statements, statement_ids, {from_id, to_id})
            relation_rows.append({"id": relation_id, "kind": "depends_on", "from_id": from_id,
                                  "to_id": to_id, "source": binding})
            relation_audit.append({"relation_id": relation_id, "source_statement_ids": list(statement_ids),
                                   "cross_module": facts[from_id] != facts[to_id],
                                   "review_status": "pending_independent_semantic_review"})
        if not any(row["cross_module"] for row in relation_audit):
            raise ValueError("v9 did not add a cross-module relation")
        structure["relations"] = relation_rows
        draft = build_outline(request, proposal)
        if (draft["accepted"] is not False or draft["semantic_fidelity_passed"] is not False
                or any(row["status"] == "conflict" for row in draft["consistency"]["diagnostics"])):
            raise ValueError("v9 relation proposal must remain unaccepted and structurally consistent")
        case["draft"] = draft
        targets = sorted(set(audit["task_sufficiency"]["required_targets"]) |
                         {f"relation/{row['id']}" for row in relation_rows})
        blockers = sorted(set(audit["task_sufficiency"]["blocking_targets"]) |
                          {f"relation/{row['id']}" for row in relation_rows})
        audit.update({
            "revision": 9,
            "previous_files_sha256": {path.name: _sha256(path)
                                      for path in sorted(folder.glob(f"{identity}-*.json"))},
            "proposal_sha256": canonical_sha256(proposal),
            "draft_sha256": draft["draft_sha256"],
            "unresolved_fields_and_scopes": unresolved_items(draft["structure"]),
            "new_relations": [row["id"] for row in relation_rows],
            "relation_source_matrix": relation_audit,
            "task_sufficiency": {**audit["task_sufficiency"],
                                 "required_targets": targets,
                                 "blocking_targets": blockers,
                                 "status": "incomplete"},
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
                        default=ROOT / FOLDER / "real-source-review-v9")
    args = parser.parse_args()
    cases = prepare_revision()
    files = {f"{identity}-{kind}.json": json.dumps(value, ensure_ascii=False, indent=2) + "\n"
             for identity, case in cases.items() for kind, value in case.items()}
    for name, content in files.items():
        path = args.output_dir / name
        if path.exists() and path.read_text(encoding="utf8") != content:
            raise ValueError("existing v9 candidate differs; choose a new versioned directory: " + name)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = args.output_dir / name
        if not path.exists():
            path.write_text(content, encoding="utf8")
    print(json.dumps({"cases": len(cases),
                      "relations": {identity: case["audit"]["new_relations"]
                                    for identity, case in cases.items()},
                      "model_calls": 0, "prover_calls": 0,
                      "reviewed_correct_real_cases": 0,
                      "output": str(args.output_dir)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
