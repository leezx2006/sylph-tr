"""Existing bounded repair/search policy with explicit borrowed generation ports.

No task storage, model budget, proof queue or trust roots are created here.
Callbacks must revalidate the current candidate; returned candidates are not
acceptance receipts. This extraction does not widen repair authority.
"""
from __future__ import annotations
import threading
from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob
from sylph_tr.runtime.workflow.runtime_repair_policy import RepairPolicySession
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import EvaluateCandidate
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import RepairCandidate
from dataclasses import dataclass
import json
import re
from typing import Any, Callable, Mapping, Protocol
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import GenerationHost
from sylph_tr.generation.repair.semantic_repair_authority import (
    build_repair_authority, validate_repair_candidate, RepairAuthorityError,
)
from sylph_tr.evaluation.local_repair import repair_levels, record_repair_revalidation

class Dependencies(Protocol):
    SemanticActionError: type[Exception]
    _make_semantic_action_checkpoint: Callable[..., Any]
    apply_semantic_action_plan_patch: Callable[..., Any]
    assess_proof_progress: Callable[..., Any]
    canonical_sha256: Callable[..., Any]
    previous_patch_feedback: Callable[..., Any]
    semantic_action_plan_patch_contract: Callable[..., Any]


@dataclass(frozen=True)
class LocalRepairResult:
    model_local_repair_count: int
    plan: dict[str, Any]
    result: dict[str, Any]


def run_local_repair(host: GenerationHost, *,
    atomic_only_retrieval: bool,
    cancel_event: threading.Event,
    environment: RequirementEnvironment,
    evaluate: EvaluateCandidate,
    job: CanonicalWorkflowJob,
    model_local_repair_count: int,
    operator_composition: dict[str, Any],
    operator_repair_decision: dict[str, Any] | None,
    plan: dict[str, Any],
    public_environment: dict[str, Any],
    repair_attempts: list[dict[str, Any]],
    repair_deterministic_lifecycle_failures: RepairCandidate,
    repair_policy: RepairPolicySession,
    requirement_semantic_plan: dict[str, Any] | None,
    result: dict[str, Any],
    workflow_id: str,
    _ports: Dependencies,
    host_contract: Mapping[str, Any] | None = None,
) -> LocalRepairResult:
    failure_fingerprints: set[str] = set()
    while (
        operator_repair_decision is None
        and
        result.get("status") in {
            "semantic_action_rejected",
            "rule_seal_rejected",
            "static_rejected",
            "proof_rejected",
        }
        and model_local_repair_count < 2
        and not cancel_event.is_set()
    ):
        steps = plan.get("steps") if isinstance(plan, Mapping) else None
        if not isinstance(steps, list):
            break
        original_failure_status = str(result.get("status"))
        repair_scope = result.get("repair_scope")
        diagnostic = result.get("diagnostic")
        failed_index: int | None = None
        if original_failure_status == "semantic_action_rejected" and isinstance(diagnostic, Mapping):
            match = re.match(r"^steps\[(\d+)\]", str(diagnostic.get("path", "")))
            if match is not None:
                failed_index = int(match.group(1))
        elif isinstance(repair_scope, Mapping) and repair_scope.get("repair_allowed") is True:
            selected_step_id = str(repair_scope.get("selected_step_id", ""))
            matching_indices = [
                index
                for index, row in enumerate(steps)
                if isinstance(row, Mapping) and str(row.get("step_id", "")) == selected_step_id
            ]
            if len(matching_indices) == 1:
                failed_index = matching_indices[0]
            diagnostic = {
                "code": f"verifier.{original_failure_status}",
                "path": f"steps[{failed_index}]" if failed_index is not None else "verifier",
                "message": (
                    "Tamarin verifier mapped this failure to a conservative related step range; "
                    "this is not a root-cause claim"
                ),
            }
        if failed_index is None or not isinstance(diagnostic, Mapping):
            break
        if failed_index < 0 or failed_index >= len(steps) or not isinstance(steps[failed_index], Mapping):
            break
        candidate_id = f"{workflow_id}:{_ports.canonical_sha256(plan)}"
        authority = build_repair_authority(plan, environment, diagnostic, job=job,
            candidate_id=candidate_id, phase="local", host_contract=host_contract, result=result,
            previous=repair_attempts[-1].get("repair_authority") if repair_attempts else None)
        if not authority["repair_allowed"]:
            repair_attempts.append({"accepted": False, "status": authority["decision"],
                "diagnostic": dict(diagnostic), "repair_authority": authority})
            result = {**result, "repair_disposition": authority["decision"], "repair_authority": authority}
            break
        if authority.get("failed_step_id"):
            failed_index = next(i for i, row in enumerate(steps) if row.get("step_id") == authority["failed_step_id"])
        fingerprint = _ports.canonical_sha256({"plan": plan, "diagnostic": diagnostic,
            "contract": authority["binding"],
            # A malformed transport/patch envelope has not attempted a semantic
            # edit. Permit the bounded next call to consume its new diagnostic;
            # a repeated no-op semantic candidate still stops immediately.
            "patch_format_feedback": (
                repair_attempts[-1].get("patch_diagnostic")
                if repair_attempts and repair_attempts[-1].get("status") == "patch_rejected" else None)})
        if fingerprint in failure_fingerprints:
            repair_attempts.append({"accepted": False, "status": "stalled_identical_local_failure",
                "repair_authority": authority, "failure_fingerprint": fingerprint})
            break
        failure_fingerprints.add(fingerprint)
        failed_step = dict(steps[failed_index])
        failed_step_id = str(failed_step.get("step_id", ""))
        selected_strategy = repair_policy.begin(phase="local", attempt=model_local_repair_count,
            plan=plan, result=result, environment=environment.normalized,
            cancelled=cancel_event.is_set(), local_allowed=True)
        patch_schema = _ports.semantic_action_plan_patch_contract(
            environment, failed_step_id=failed_step_id, role=failed_step.get("role")
        )
        immutable_before = {
            str(row.get("step_id")): _ports.canonical_sha256(row)
            for index, row in enumerate(steps)
            if index != failed_index and isinstance(row, Mapping)
        }
        host._model_call_context.round_index = (
            len(repair_attempts) + (2 if requirement_semantic_plan is not None else 1)
        )
        host._model_call_context.node = "semantic_action_local_repair"
        host._model_call_context.purpose = "replace_failed_step_operations_only"
        repair_retrieval = host._build_workflow_retrieval(job, phase="repair",
            suppress_retrieval=selected_strategy == "local",
            atomic_only=atomic_only_retrieval,
            natural_language=job.natural_language,
            plan=plan, failed_step_id=failed_step_id,
            excluded_family_ids=job.excluded_family_ids,
            requirement_environment=environment.normalized,
        )
        host._model_call_context.retrieval_payload = repair_retrieval
        patch_payload = {
            "repair_authority": authority,
            "natural_language_requirement": job.natural_language,
            "public_requirement_environment": public_environment,
            **host._workflow_prompt_guidance(job, repair_retrieval),
            "failed_step": failed_step,
            "diagnostic": {
                key: diagnostic.get(key)
                for key in ("code", "path", "message")
            },
            "conservative_repair_scope": repair_scope,
            "verifier_evidence": {
                "failure_status": original_failure_status,
                "rule_seal_first_rejection": (
                    result.get("rule_seal_report", {}).get("first_rejection")
                    if isinstance(result.get("rule_seal_report"), Mapping)
                    else None
                ),
                "static_diagnostic": (
                    result.get("static_check", {}).get("diagnostic")
                    if isinstance(result.get("static_check"), Mapping)
                    else None
                ),
                "failed_proofs": [
                    {
                        "lemma": row.get("lemma"),
                        "status": row.get("status"),
                        "diagnostic": row.get("diagnostic"),
                        "attack_trace": row.get("attack_trace"),
                    }
                    for row in result.get("proofs", [])
                    if isinstance(row, Mapping) and row.get("status") != "verified"
                ],
            },
            "immutable_step_ids": sorted(immutable_before),
            "previous_patch_feedback": _ports.previous_patch_feedback(
                repair_attempts, plan, failed_step_id
            ),
            "instruction": (
                "Replace only the operations of failed_step. Keep its step_id. "
                "Return the JSON patch envelope with schema_version, protocol_id, step_id, and operations. "
                "The role remains host-owned and unchanged; do not include role in the patch. "
                "Do not return or rewrite any other step, variables, types, terms, rules, lemmas, or proof claims."
            ),
        }
        patch_response = host._call_generation_chat(
            messages=[
                {
                    "role": "system",
                    "content": (
                        "Repair one rejected semantic step inside a closed host contract. "
                        "All other steps are immutable and omitted from your output."
                    ),
                },
                {"role": "user", "content": json.dumps(patch_payload, ensure_ascii=False)},
            ],
            model=job.model,
            temperature=0.0,
            max_tokens=4_000,
            timeout_seconds=job.model_timeout_seconds,
            response_schema=patch_schema,
            schema_name="semantic_action_step_patch",
        )
        proposed_patch = (
            host._extract_deepseek_result(patch_response)
            if isinstance(patch_response.get("choices"), list)
            else dict(patch_response)
        )
        model_local_repair_count += 1
        attempt = {
            "repair_authority": authority,
            "repair_authority_sha256": authority["scope_sha256"],
            "attempt": len(repair_attempts) + 1,
            "diagnostic": dict(diagnostic),
            "original_failure_status": original_failure_status,
            "conservative_repair_scope": repair_scope,
            "failed_step_id": failed_step_id,
            "plan_sha256_before": _ports.canonical_sha256(plan),
            "immutable_steps_before": immutable_before,
            "proposed_patch": proposed_patch,
            "repair_retrieval_sha256": repair_retrieval["retrieval_sha256"],
            "repair_retrieved_family_ids": repair_retrieval["retrieved_family_ids"],
            "retrieval_authority": repair_retrieval["authority"],
            "accepted": False,
            "repair_levels": repair_levels(template_applicable=True),
            "candidate_committed": False,
        }
        try:
            repaired = _ports.apply_semantic_action_plan_patch(
                plan,
                proposed_patch,
                environment,
                validate_complete=False,
            )
            attempt["patch_authority_check"] = validate_repair_candidate(authority, plan, repaired,
                environment, diagnostic, job=job, candidate_id=candidate_id, host_contract=host_contract)
            attempt['repair_levels']['delta_compliant'] = True
            attempt['actual_delta'] = attempt['patch_authority_check'].get('actual_delta')
        except RepairAuthorityError as exc:
            attempt.update(patch_diagnostic=exc.to_data(), status="patch_not_authorized")
            repair_attempts.append(attempt)
            repair_policy.finish(plan=plan, result=result, environment=environment.normalized, outcome="patch_rejected")
            break
        except _ports.SemanticActionError as exc:
            attempt["patch_diagnostic"] = exc.to_data()
            attempt["status"] = "patch_rejected"
            repair_attempts.append(attempt)
            repair_policy.finish(plan=plan, result=result, environment=environment.normalized, outcome="patch_rejected")
            # The original rejected candidate remains authoritative;
            # another retry, if budget remains, receives the host
            # diagnostic rather than a partially applied patch.
            continue
        repaired_steps = repaired.get("steps", [])
        immutable_after = {
            str(row.get("step_id")): _ports.canonical_sha256(row)
            for index, row in enumerate(repaired_steps)
            if index != failed_index and isinstance(row, Mapping)
        }
        repaired_sha256 = _ports.canonical_sha256(repaired)
        attempt.update(
            plan_sha256_after=repaired_sha256,
            immutable_steps_after=immutable_after,
            immutable_steps_preserved=immutable_after == immutable_before,
        )
        if immutable_after != immutable_before:
            repair_policy.finish(plan=plan, result=result, environment=environment.normalized, scope_preserved=False)
            raise RuntimeError("local semantic patch changed an immutable step")
        if repaired_sha256 == attempt["plan_sha256_before"]:
            # A schema-valid patch that reproduces the rejected
            # step byte-for-byte is not a repair.  In particular,
            # it must not trigger another expensive Tamarin run or
            # be recorded as accepted counterfactual evidence.
            attempt.update(
                accepted=False,
                status="stalled_identical_candidate",
                authority=(
                    "host_stagnation_guard_no_counterfactual_reverification"
                ),
            )
            repair_attempts.append(attempt)
            repair_policy.finish(plan=plan, result=result, environment=environment.normalized, outcome="no_progress")
            continue
        prior_result = result
        candidate_result = evaluate(repaired, environment, operator_composition)
        record_repair_revalidation(attempt, repaired, environment, candidate_result)
        original_failed_lemmas = (
            list(repair_scope.get("failed_lemmas", []))
            if isinstance(repair_scope, Mapping)
            else []
        )
        post_proofs = {
            str(row.get("lemma")): str(row.get("status"))
            for row in candidate_result.get("proofs", [])
            if isinstance(row, Mapping)
        }
        post_diagnostic = candidate_result.get("diagnostic")
        provisional_progress = False
        if original_failure_status == "semantic_action_rejected":
            original_stage_failure_eliminated = not (
                isinstance(post_diagnostic, Mapping)
                and post_diagnostic.get("code")
                == diagnostic.get("code")
                and post_diagnostic.get("path")
                == diagnostic.get("path")
            )
        elif original_failure_status == "proof_rejected":
            progress = _ports.assess_proof_progress(
                environment, plan, repaired, prior_result, candidate_result
            )
            attempt["proof_progress"] = progress
            original_stage_failure_eliminated = (
                progress["allowed"] and progress["complete"]
            )
            provisional_progress = progress["allowed"] and not progress["complete"]
        elif original_failed_lemmas:
            original_stage_failure_eliminated = all(
                post_proofs.get(str(lemma)) == "verified"
                for lemma in original_failed_lemmas
            )
        else:
            original_stage_failure_eliminated = (
                candidate_result.get("status")
                != original_failure_status
            )
        attempt["counterfactual_reverification"] = {
            "original_failure_status": original_failure_status,
            "post_patch_status": candidate_result.get("status"),
            "post_patch_diagnostic": post_diagnostic,
            "original_stage_failure_eliminated": (
                original_stage_failure_eliminated
            ),
            "original_failed_lemma_statuses": {
                lemma: post_proofs.get(str(lemma), "not_reached")
                for lemma in original_failed_lemmas
            },
            "unchanged_steps_hash_preserved": attempt.get("immutable_steps_preserved") is True,
            "semantic_preservation_authority": (
                "structural_only_until_independent_signed_fidelity_evidence"
            ),
        }
        if not original_stage_failure_eliminated and not provisional_progress:
            attempt.update(
                accepted=False,
                status="stalled_original_failure_not_eliminated",
                authority=(
                    "host_counterfactual_guard_no_candidate_commit"
                ),
            )
            repair_attempts.append(attempt)
            repair_policy.finish(plan=repaired, result=candidate_result, environment=environment.normalized, outcome="no_progress")
            result = prior_result
            continue
        attempt.update(
            candidate_committed=True,
        )
        if provisional_progress:
            # Keep genuine progress for the next step without
            # declaring this partially repaired model safe.
            attempt["status"] = "provisional_proof_progress"
        repair_attempts.append(attempt)
        plan = repaired
        result = candidate_result
        repair_policy.finish(plan=plan, result=result, environment=environment.normalized)
        host._update_workflow_job(
            workflow_id,
            semantic_action_checkpoint=(
                _ports._make_semantic_action_checkpoint(
                    plan,
                    environment.normalized,
                    source_text=job.natural_language,
                )
            ),
        )
        plan, result = repair_deterministic_lifecycle_failures(
            plan, result, environment
        )

    return LocalRepairResult(model_local_repair_count, plan, result)
