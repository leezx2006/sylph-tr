from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
BASE = ROOT / "knowledge_base" / "semantic_sketches-v3"

from sylph_tr.generation.certified_protocol_sketch import list_certified_protocol_sketches  # noqa: E402
from sylph_tr.generation.semantic_protocol_sketch import (  # noqa: E402
    SemanticSketchError,
    build_semantic_decision_request,
    compile_semantic_protocol_sketch,
    default_semantic_decision,
    get_semantic_protocol_sketch,
    list_semantic_protocol_sketches,
    validate_semantic_decision,
)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    public = list_semantic_protocol_sketches()
    signed = list_certified_protocol_sketches()
    blind = json.loads((BASE / "blind-splits.json").read_text(encoding="utf-8"))
    governance = json.loads((BASE / "rag-governance.json").read_text(encoding="utf-8"))
    oracle_path = BASE / "blind-oracle.json"
    violations: list[str] = []
    families: list[dict[str, Any]] = []
    diagnostic_total = 0
    decision_total = 0

    if _sha(oracle_path) != blind.get("oracle_sha256"):
        violations.append("blind oracle hash mismatch")
    if len(blind.get("leave_one_family_out_tasks", [])) != 15:
        violations.append("blind leave-one-family-out task count is not 15")
    if governance.get("default_policy") != "deny_unless_public_projection" or governance.get("fail_closed") is not True:
        violations.append("semantic v3 RAG governance is not fail-closed")
    forbidden_paths = set(governance.get("forbidden_paths", []))
    for required in (
        "knowledge_base/semantic_sketches-v3/blind-oracle.json",
        "knowledge_base/semantic_sketches-v3/profiles.json",
        "knowledge_base/semantic_sketches-v3/repair-patches/**",
    ):
        if required not in forbidden_paths:
            violations.append(f"RAG governance omits forbidden path: {required}")
    signed_ids = {row["source_family_id"] for row in signed}
    semantic_ids = {row["family_id"] for row in public}
    if signed_ids != semantic_ids:
        violations.append("semantic family set differs from signed v2 catalog")

    for row in public:
        pilot_id = str(row["pilot_id"])
        family_id = str(row["family_id"])
        private = get_semantic_protocol_sketch(pilot_id, public_only=False)
        decisions = private["decision_holes"]
        diagnostics = private["diagnostic_profiles"]
        decision_total += len(decisions)
        diagnostic_total += len(diagnostics)
        family_violations: list[str] = []
        try:
            correct_a = compile_semantic_protocol_sketch(default_semantic_decision(pilot_id))
            correct_b = compile_semantic_protocol_sketch(default_semantic_decision(pilot_id))
            if correct_a["instance_sha256"] != correct_b["instance_sha256"]:
                family_violations.append("correct elaboration is nondeterministic")
            if correct_a["compiler_report"]["template_refinement"]["passed"] is not True:
                family_violations.append("correct template refinement failed")
        except Exception as exc:
            family_violations.append(f"correct elaboration failed: {type(exc).__name__}: {exc}")
        for diagnostic in diagnostics:
            diagnostic_id = str(diagnostic["diagnostic_id"])
            try:
                attack = default_semantic_decision(
                    pilot_id,
                    intent="attack_evaluation",
                    diagnostic_id=diagnostic_id,
                )
                try:
                    validate_semantic_decision(attack)
                    family_violations.append(f"attack admitted outside benchmark: {diagnostic_id}")
                except SemanticSketchError:
                    pass
                mutant = compile_semantic_protocol_sketch(attack, benchmark_mode=True)
                repair = compile_semantic_protocol_sketch(
                    default_semantic_decision(
                        pilot_id,
                        intent="repair",
                        diagnostic_id=diagnostic_id,
                    )
                )
                if mutant["variant"] != "mutant":
                    family_violations.append(f"diagnostic did not elaborate mutant: {diagnostic_id}")
                if mutant["compiler_report"]["template_refinement"]["passed"] is not True:
                    family_violations.append(f"mutant template refinement failed: {diagnostic_id}")
                construction = repair["scoped_ir"].get("repair_construction") or {}
                if not (
                    repair["variant"] == "repair"
                    and construction.get("passed") is True
                    and construction.get("rule_semantics_equal_to_reviewed_repair_ir_model") is True
                ):
                    family_violations.append(f"repair replay failed: {diagnostic_id}")
                if repair["compiler_report"]["template_refinement"]["passed"] is not True:
                    family_violations.append(f"repair template refinement failed: {diagnostic_id}")
            except Exception as exc:
                family_violations.append(
                    f"diagnostic closure failed: {diagnostic_id}: {type(exc).__name__}: {exc}"
                )
        try:
            request = build_semantic_decision_request(pilot_id, blind_benchmark=True)
            if any(
                field in request["response_schema"]["properties"]
                for field in ("message_fields", "authenticated_bindings", "transcript_components")
            ):
                family_violations.append("LLM response schema exposes host-owned protocol skeleton")
            retrieved = {unit["pilot_id"] for unit in request["retrieved_knowledge"]}
            if pilot_id in retrieved or family_id not in request["benchmark_excluded_family_ids"]:
                family_violations.append("blind request leaks target family retrieval")
            holes = request["target_unlabeled_semantic_space"]["semantic_decision_layer"]["decision_holes"]
            if any(any(key in hole for key in ("secure_value", "fault_value", "constraint_id")) for hole in holes):
                family_violations.append("blind target leaks answer labels")
        except Exception as exc:
            family_violations.append(f"blind request failed: {type(exc).__name__}: {exc}")
        families.append({
            "family_id": family_id,
            "pilot_id": pilot_id,
            "decision_count": len(decisions),
            "diagnostic_count": len(diagnostics),
            "evidence_bindings": private["evidence_bindings"],
            "template_migration_passed": not family_violations,
            "violations": family_violations,
        })
        violations.extend(f"{family_id}: {value}" for value in family_violations)

    report = {
        "schema_version": "sylph-tr.semantic-sketch-v3-audit/3.1",
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "catalog_sha256": _sha(BASE / "catalog.json"),
        "profiles_sha256": _sha(BASE / "profiles.json"),
        "blind_splits_sha256": _sha(BASE / "blind-splits.json"),
        "blind_oracle_sha256": _sha(oracle_path),
        "rag_governance_sha256": _sha(BASE / "rag-governance.json"),
        "signed_family_count": len(signed_ids),
        "semantic_family_count": len(public),
        "decision_count": decision_total,
        "evidence_backed_diagnostic_count": diagnostic_total,
        "families_with_one_diagnostic": sorted(
            row["family_id"] for row in families if row["diagnostic_count"] == 1
        ),
        "families_with_two_or_more_diagnostics": sorted(
            row["family_id"] for row in families if row["diagnostic_count"] >= 2
        ),
        "leave_one_family_out_task_count": len(blind.get("leave_one_family_out_tasks", [])),
        "five_fold_split_count": len(blind.get("five_fold_family_splits", [])),
        "families": families,
        "violations": violations,
        "template_migration_passed": (
            not violations
            and len(public) == len(signed_ids) == 15
            and decision_total == 46
            and diagnostic_total == 23
        ),
        "fresh_instance_proof_authority": False,
        "fresh_instance_proof_note": (
            "This audit proves signed-template coverage, deterministic elaboration, diagnostic isolation, "
            "repair replay, and blind split integrity. Each generated instance still requires fresh Rule Seal "
            "and Tamarin proof before its security endpoint can pass."
        ),
    }
    target = BASE / "AUDIT.json"
    target.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({
        "template_migration_passed": report["template_migration_passed"],
        "families": len(public),
        "decisions": decision_total,
        "diagnostics": diagnostic_total,
        "violations": len(violations),
    }, ensure_ascii=False, sort_keys=True))
    return 0 if report["template_migration_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
