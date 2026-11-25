"""Local repair feedback and provisional progress, never acceptance authority.

Inputs are results of the host's canonical pipeline (which validates its proof
queue). The extra checks here bind progress to recompiled candidates and the
same obligations. They are not a signature check or a replacement proof store.
"""
from copy import deepcopy
import json
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.verification.proofs import classify_proof_output
from sylph_tr.acceptance.candidate_property_binding import bind_property_documents
from sylph_tr.acceptance.host_contracts import required_targets


REPAIR_LEVEL_KEYS = ('template_applicable', 'delta_compliant', 'full_elaboration_succeeded',
                     'revalidation_completed', 'task_accepted')


def repair_levels(**values) -> dict[str, bool]:
    """Five independent observations; none grants proof or acceptance authority."""
    return {name: values.get(name) is True for name in REPAIR_LEVEL_KEYS}


def actual_repair_delta(parent, candidate) -> list[dict[str, Any]]:
    """Lossless changed slots; unequal length arrays are captured in full."""
    rows = []
    def visit(before, after, path):
        if canonical_sha256(before) == canonical_sha256(after):
            return
        if isinstance(before, dict) and isinstance(after, dict) and set(before) == set(after):
            for key in sorted(before):
                visit(before[key], after[key], [*path, key])
        elif isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
            for index, (left, right) in enumerate(zip(before, after)):
                visit(left, right, [*path, index])
        else:
            rows.append({'path': path, 'before': deepcopy(before), 'after': deepcopy(after)})
    visit(parent, candidate, [])
    return rows


def record_repair_revalidation(attempt, plan, environment, result):
    """Record the current candidate only; never reuse a parent's proof flags.

    Completion requires bound, definitive results for ALL compiled targets,
    rule seals and static checks. A returned early rejection is an attempted
    revalidation, not a completed proof chain. Fidelity remains a final gate.
    """
    levels = repair_levels(**attempt.get('repair_levels', {}))
    levels['full_elaboration_succeeded'] = False
    complete = accepted = False
    try:
        projection = compile_semantic_action_plan(plan, environment)
        levels['full_elaboration_succeeded'] = True
        proofs = _bound_proofs(result, projection)
        seal, static = result.get('rule_seal_report'), result.get('static_check')
        complete = (isinstance(seal, Mapping) and seal.get('passed') is True
                    and isinstance(static, Mapping) and static.get('status') == 'passed')
        strict, verdict = result.get('strict_acceptance'), result.get('unified_verdict')
        accepted = (complete and levels['delta_compliant'] and levels['template_applicable']
                    and isinstance(strict, Mapping) and strict.get('passed') is True
                    and isinstance(verdict, Mapping) and verdict.get('accepted') is True
                    and result.get('status') == 'verified' and result.get('accepted') is True
                    and result.get('semantic_fidelity_passed') is True
                    and all(status == 'verified' for status in proofs.values()))
    except (ValueError, TypeError, KeyError):
        pass
    levels.update(revalidation_completed=complete, task_accepted=accepted)
    attempt.update(repair_levels=levels, accepted=accepted, strict_acceptance_granted=accepted,
        revalidation_attempted=True, revalidated_candidate_sha256=canonical_sha256(plan),
        post_repair_status=result.get('status'), post_repair_diagnostic=deepcopy(result.get('diagnostic')))


def repair_statistics(attempts):
    """Count observed layers, never treat committed patches as accepted tasks."""
    return {'attempts': len(attempts),
        'candidate_committed': sum(row.get('candidate_committed') is True for row in attempts),
        **{name: sum(row.get('repair_levels', {}).get(name) is True for row in attempts)
           for name in REPAIR_LEVEL_KEYS}}


def _bounded(value: Any, limit: int) -> Any:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True)
    if len(encoded) <= limit:
        return deepcopy(value)
    return {"truncated": True, "sha256": canonical_sha256(value),
            "original_characters": len(encoded), "preview": encoded[:limit]}


def previous_patch_feedback(
    attempts: Sequence[Mapping[str, Any]], plan: Mapping[str, Any], failed_step_id: str,
) -> dict[str, Any] | None:
    """Only the latest rejected patch for this unchanged candidate and step.

    Do not send whole audit records, hidden contracts or stale feedback after
    committing a different plan. Bounded model text is data, not instructions.
    """
    current = canonical_sha256(plan)
    for attempt in reversed(attempts):
        if (attempt.get("plan_sha256_before") != current
                or attempt.get("failed_step_id") != failed_step_id
                or attempt.get("candidate_committed") is True
                or attempt.get("accepted") is not False
                or "proposed_patch" not in attempt):
            continue
        verification = attempt.get("counterfactual_reverification") or {}
        feedback = {
            "authority": "host_diagnostic_data_not_permission_to_change_contract",
            "current_candidate_sha256": current, "failed_step_id": failed_step_id,
            "proposed_patch": _bounded(attempt["proposed_patch"], 12_000),
            "outcome": attempt.get("status", "patch_rejected"),
            "candidate_sha256_after": attempt.get("plan_sha256_after"),
        }
        for name, diagnostic in (
            ("patch_diagnostic", attempt.get("patch_diagnostic")),
            ("post_patch_diagnostic", verification.get("post_patch_diagnostic")),
        ):
            feedback[name] = ({key: _bounded(diagnostic[key], 1_000)
                               for key in ("code", "path", "message") if key in diagnostic}
                              if isinstance(diagnostic, Mapping) else None)
        progress = attempt.get("proof_progress")
        if isinstance(progress, Mapping):
            feedback["proof_progress_diagnostic"] = _bounded(
                {key: progress.get(key) for key in ("reason", "previous_failed", "remaining_failed")}, 2_000)
        return feedback
    return None


def _bound_proofs(result: Mapping[str, Any], projection: Mapping[str, Any]) -> dict[str, str]:
    compiled = projection["compiled_protocol"]
    if (result.get("model_sha256") != compiled["model_sha256"]
            or result.get("projection_sha256") != projection["projection_sha256"]
            or result.get("typed_action_ir") != projection["typed_action_ir"]):
        raise ValueError("proof result does not belong to the recompiled candidate")
    if result.get("status") not in {
        "proof_rejected", "semantic_fidelity_required", "experimental_refinement_required", "verified",
    }:
        raise ValueError("candidate did not complete the canonical proof stage")
    targets = required_targets(compiled["property_ast"]["properties"])
    expected = {row["lemma"]: row for row in targets}
    property_kinds = {row["id"]: row["kind"] for row in compiled["property_ast"]["properties"]}
    if "property_ast" in result and result["property_ast"] != compiled["property_ast"]:
        raise ValueError("reported property document belongs to a different candidate")
    rows = result.get("proofs")
    if not expected or not isinstance(rows, list) or len(rows) != len(expected):
        raise ValueError("proof results must cover every current target exactly once")
    statuses: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError("malformed proof result")
        lemma = row.get("lemma")
        if not isinstance(lemma, str) or lemma not in expected or lemma in statuses:
            raise ValueError("duplicate or unexpected proof target")
        target = expected[lemma]
        if (row.get("trace_quantifier") != target["trace_quantifier"]
                or row.get("property_kind") != property_kinds[lemma]
                or type(row.get("return_code")) is not int or row["return_code"] != 0
                or row.get("output_truncated") is not False
                or not isinstance(row.get("stdout"), str) or not isinstance(row.get("stderr"), str)
                or row.get("status") not in {"verified", "falsified"}):
            raise ValueError("incomplete, mismatched or unresolved proof result")
        status, _, _ = classify_proof_output(
            lemma, target["trace_quantifier"], row["return_code"], row["stdout"], row["stderr"])
        if status.value != row["status"]:
            raise ValueError("proof summary contradicts the reported result")
        # Some adapters add per-row bindings. Never ignore a conflicting one.
        if "model_sha256" in row and row["model_sha256"] != compiled["model_sha256"]:
            raise ValueError("proof row belongs to a different model")
        statuses[lemma] = row["status"]
    if result.get("accepted") is True and any(value != "verified" for value in statuses.values()):
        raise ValueError("unresolved proofs contradict the acceptance flag")
    return statuses


def assess_proof_progress(
    environment: Any, previous_plan: Mapping[str, Any], candidate_plan: Mapping[str, Any],
    previous_result: Mapping[str, Any], candidate_result: Mapping[str, Any],
) -> dict[str, Any]:
    """Allow a provisional commit only for strictly monotone, bound progress.

    No goals may disappear, become unknown, or regress. Each candidate must
    have all executability witnesses proved. This is a search policy, not a
    claim of trace equivalence or of independently audited semantic fidelity.
    """
    report = {
        "schema_version": "sylph-tr.local-repair-proof-progress/1.0",
        "allowed": False, "complete": False, "strict_acceptance_granted": False,
        "authority": "host_pipeline_result_consistency_only_not_fidelity_or_proof_issuer",
        "previous_candidate_sha256": canonical_sha256(previous_plan),
        "candidate_sha256": canonical_sha256(candidate_plan),
    }
    try:
        before = compile_semantic_action_plan(previous_plan, environment)
        after = compile_semantic_action_plan(candidate_plan, environment)
        contract = bind_property_documents(before["compiled_protocol"]["property_ast"],
                                           after["compiled_protocol"]["property_ast"])
        old = _bound_proofs(previous_result, before)
        new = _bound_proofs(candidate_result, after)
        targets = required_targets(after["compiled_protocol"]["property_ast"]["properties"])
        witnesses = [row["lemma"] for row in targets if row["trace_quantifier"] == "exists-trace"]
        security = [row["lemma"] for row in targets if row["trace_quantifier"] == "all-traces"]
        if (not witnesses or not security
                or any(old[name] != "verified" or new[name] != "verified" for name in witnesses)):
            raise ValueError("all nonempty executability and security target sets are required")
        old_failed = {name for name, status in old.items() if status == "falsified"}
        new_failed = {name for name, status in new.items() if status == "falsified"}
        report.update(previous_failed=sorted(old_failed), remaining_failed=sorted(new_failed))
        if any(new[name] != "verified" for name, status in old.items() if status == "verified"):
            raise ValueError("previously verified target regressed")
        if not new_failed < old_failed:
            raise ValueError("failed target set did not strictly shrink")
        report.update(allowed=True, complete=not new_failed, reason="bound_monotone_proof_progress",
                      property_binding=contract,
                      previous_model_sha256=before["compiled_protocol"]["model_sha256"],
                      candidate_model_sha256=after["compiled_protocol"]["model_sha256"],
                      previous_proofs_sha256=canonical_sha256(previous_result["proofs"]),
                      candidate_proofs_sha256=canonical_sha256(candidate_result["proofs"]))
    except (ValueError, TypeError, KeyError) as exc:
        report["reason"] = str(exc)
    return report
