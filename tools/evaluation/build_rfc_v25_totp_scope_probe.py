"""Crosswalk the old TOTP checklist to the frozen v5 Layer1 candidate.

This is an analyst scope probe. It does not issue a task-scope review, choose
the R2 alternative, or admit the candidate to existing-protocol generation.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_gaps import (assess_task_sufficiency,
                                               validate_source_interpretation_review)
from sylph_tr.requirements.layer1_schema import iter_facts


SOURCE_REVIEW = ROOT / "tests/fixtures/rfc_v25_totp_partial_source_review_v2"
LEGACY_READINESS = ROOT / "artifacts/layer1-handoff-20260923/rfc-task-readiness-v7.json"
SOURCE_HASHES = {
    "handoff.json": "a1952f22fbb75d62ae734502a4b947673bbf46e50b8d72ec18a882853ba0f955",
    "review.json": "e7c80deb6a559c5f22e80997ca17bc239b71b0d01dfe98ab9e553547a1e94d5a",
    "report.json": "3dd31489e4ca0c329864675661b3e5cd8ad532d1b154ab0bf5ba58d959235e6d",
}
LEGACY_READINESS_HASH = "fffb54de24ce91de89113b4e049ec6b7d6c300a8b4e11eed88cff696241acde7"

# This is a proposed semantic crosswalk, not an automatic equivalence proof.
OBLIGATION_STATEMENTS = {
    "secret_alternatives": ("stmt_001",),
    "same_x": ("stmt_009",),
    "per_prover_unique_secret": ("stmt_002",),
    "time_formula": ("stmt_010",),
    "successful_otp_single_use": ("stmt_008",),
    "otp_formula": ("stmt_003",),
    "otp_submission": ("stmt_007",),
    "provisioned_parameters": ("stmt_005",),
    "current_unix_time": ("stmt_011",),
    "hotp_building_block": ("stmt_014",),
    "validation_delay_window": ("stmt_021", "stmt_022"),
    "wide_time_step_support": ("stmt_004",),
}

MODELING_QUESTIONS = (
    {"id": "r2_deployment_choice", "source_statement_ids": ["stmt_001"],
     "fact_ids": ["fact_key_shared_secret", "fact_function_share_secret"],
     "question": "Which R2 alternative is in scope, or what reviewed abstraction retains both?",
     "status": "unresolved_choice"},
    {"id": "per_prover_effective_key", "source_statement_ids": ["stmt_001", "stmt_002", "stmt_003"],
     "fact_ids": ["fact_key_shared_secret", "fact_key_unique_secret", "fact_operation_totp"],
     "question": "How is effective K assigned per prover without inventing per-session rotation?",
     "status": "unreviewed_cross_sentence_interpretation"},
    {"id": "verifier_time_computation", "source_statement_ids": ["stmt_003", "stmt_004", "stmt_010", "stmt_011", "stmt_022"],
     "fact_ids": ["fact_operation_compute_T", "fact_local_check_delay_window"],
     "question": "How does the verifier obtain current time and compute candidate T, including wide integers?",
     "status": "model_interface_unresolved"},
    {"id": "successful_otp_reuse_state", "source_statement_ids": ["stmt_007", "stmt_008", "stmt_015"],
     "fact_ids": ["fact_message_otp", "fact_local_check_otp_reuse", "fact_security_otp_reuse"],
     "question": "What state distinguishes an OTP accepted once from other attempts, with its prover and window scope?",
     "status": "state_abstraction_unresolved"},
    {"id": "transmission_delay_policy", "source_statement_ids": ["stmt_021", "stmt_022", "stmt_024", "stmt_025"],
     "fact_ids": ["fact_local_check_delay_window", "fact_function_default_time_step"],
     "question": "Which reviewed delay policy and step size apply to this model? SHOULD and RECOMMEND are not unconditional constants.",
     "status": "profile_parameter_unresolved"},
)


def _read(path):
    return json.loads(path.read_text(encoding="utf8"))


def build_report(*, source_review_dir=SOURCE_REVIEW, legacy_readiness_path=LEGACY_READINESS):
    source_review_dir = Path(source_review_dir)
    source = {name: _read(source_review_dir / name) for name in SOURCE_HASHES}
    if any(canonical_sha256(source[name]) != digest for name, digest in SOURCE_HASHES.items()):
        raise ValueError("scope_probe.source: frozen v2 source review changed")
    handoff, review, prior_report = (source[name] for name in
                                     ("handoff.json", "review.json", "report.json"))
    if (prior_report["handoff_sha256"] != handoff["content_sha256"]
            or prior_report["review_sha256"] != review["review_sha256"]):
        raise ValueError("scope_probe.source: v2 report binding changed")
    source_assessment = validate_source_interpretation_review(handoff, review)

    legacy = _read(Path(legacy_readiness_path))
    if canonical_sha256(legacy) != LEGACY_READINESS_HASH:
        raise ValueError("scope_probe.legacy: frozen v7 readiness changed")
    old_rows = {row["id"]: row for row in
                legacy["tasks"]["totp_validation_core_shared_secret"]["source_obligations"]}
    if set(old_rows) != set(OBLIGATION_STATEMENTS):
        raise ValueError("scope_probe.legacy: obligation inventory changed")

    statements = {row["id"]: row for row in handoff["structure"]["statements"]}
    facts = {fact["id"]: fact for _, _, fact in iter_facts(handoff["structure"])}
    crosswalk = []
    for identity, statement_ids in OBLIGATION_STATEMENTS.items():
        if any(statement_id not in statements for statement_id in statement_ids):
            raise ValueError("scope_probe.source: missing current source statement")
        crosswalk.append({
            "obligation_id": identity,
            "legacy_statement_id": old_rows[identity]["statement_id"],
            "legacy_obligation_sha256": canonical_sha256(old_rows[identity]),
            "v5_statement_ids": list(statement_ids),
            "v5_statement_sha256": {key: canonical_sha256(statements[key]) for key in statement_ids},
            "v5_source_statuses": {key: statements[key]["status"] for key in statement_ids},
            "v5_fact_ids": sorted({fact_id for key in statement_ids
                                   for fact_id in statements[key]["fact_ids"]}),
            "crosswalk_authority": "analyst_proposed_not_semantic_equivalence_proof",
        })

    # Include one same-step source sentence that the old 12-item checklist did
    # not separately cover. Marking it required exposes its missing fact map.
    required_statements = {statement_id for ids in OBLIGATION_STATEMENTS.values()
                           for statement_id in ids} | {"stmt_015"}
    required_targets = sorted({"statement/" + identity for identity in required_statements} |
                              {"logic/logic_r2_secret_acquisition",
                               "fact_key_shared_secret/owners",
                               "fact_key_shared_secret/knowers",
                               "fact_key_shared_secret/uses"})
    sufficiency = assess_task_sufficiency(
        handoff, task_id="totp_validation_core_shared_secret",
        required_targets=required_targets)
    if sufficiency["status"] != "incomplete" or not sufficiency["blocking_targets"]:
        raise ValueError("scope_probe.status: expected incomplete current input")
    for question in MODELING_QUESTIONS:
        if any(identity not in statements for identity in question["source_statement_ids"]):
            raise ValueError("scope_probe.question: missing source anchor")
        if any(identity not in facts for identity in question["fact_ids"]):
            raise ValueError("scope_probe.question: missing fact anchor")

    body = {
        "schema_version": "sylph-tr.rfc-v25-totp-scope-probe/1.0",
        "task_mode": handoff["binding"]["task_mode"],
        "task_id": "totp_validation_core_shared_secret",
        "source_sha256": handoff["binding"]["source_sha256"],
        "layer1_output_sha256": handoff["content_sha256"],
        "partial_source_review_sha256": review["review_sha256"],
        "partial_source_unapproved_count": len(source_assessment["unapproved_targets"]),
        "legacy_readiness_sha256": legacy["report_sha256"],
        "obligation_crosswalk": crosswalk,
        "new_source_target_not_separate_in_legacy": "statement/stmt_015",
        "task_sufficiency": sufficiency,
        "modeling_questions": list(MODELING_QUESTIONS),
        "independent_scope_review": False,
        "correct_layer1_label_issued": False,
        "runtime_admission_granted": False,
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "limitations": [
            "The legacy-to-v5 crosswalk is analyst-proposed and needs independent semantic review.",
            "Mechanical target presence does not prove source fidelity or executable model sufficiency.",
            "No task-scope review or deployment choice has been signed or stored as user confirmation.",
        ],
    }
    return {**body, "report_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = build_report()
    output = args.output.resolve()
    if output.exists():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    print(json.dumps({"status": result["task_sufficiency"]["status"],
                      "blocking_targets": len(result["task_sufficiency"]["blocking_targets"]),
                      "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
