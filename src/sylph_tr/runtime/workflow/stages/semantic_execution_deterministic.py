"""Extracted execution stage. No executors, stores or trust roots are owned here."""
from __future__ import annotations
from dataclasses import dataclass, field
import re
import threading
from typing import Any, Callable, Mapping, Protocol
from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import CompletionHost
from sylph_tr.generation.repair.semantic_repair_authority import (
    validate_deterministic_repair, RepairAuthorityError, apply_registered_semantic_repair,
)
from sylph_tr.generation.repair.semantic_repair_contract import (
    CARRY, TRANSCRIPT, COMPARE, SemanticRepairContractError,
    discover_declared_continuation_repair,
)
from sylph_tr.generation.repair.comparison_repair import discover_declared_comparison
from sylph_tr.evaluation.local_repair import (
    repair_levels, actual_repair_delta, record_repair_revalidation,
)
from sylph_tr.compiler.semantic_failure import diagnostic_identity

class Dependencies(Protocol):
    SemanticActionError: type[Exception]
    _make_semantic_action_checkpoint: Callable[..., Any]
    apply_terminal_state_output_repair: Callable[..., Any]
    canonical_sha256: Callable[..., Any]
    enforce_requirement_transcript_components_repair: Callable[..., Any]
    relocate_secret_events_after_confirmation_repair: Callable[..., Any]
    reorder_local_value_producers_repair: Callable[..., Any]
    split_same_transition_linear_state_repair: Callable[..., Any]


@dataclass
class DeterministicRepairState:
    limit: int
    count: int = 0
    fingerprints: set[str] = field(default_factory=set)


def repair_lifecycle(host: CompletionHost, job: CanonicalWorkflowJob, workflow_id: str,
                     candidate_plan: dict[str, Any], candidate_result: dict[str, Any], *,
                     environment: RequirementEnvironment, cancel_event: threading.Event,
                     repair_attempts: list[dict[str, Any]], state: DeterministicRepairState,
                     evaluate: Callable[[Mapping[str, Any]], dict[str, Any]],
                     _ports: Dependencies, host_contract: Mapping[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    first_attempt = len(repair_attempts)
    repairable_codes = {
        "lifecycle.terminal_state_output",
        "lifecycle.same_transition_linear_state",
        "event.secret_before_key_confirmation",
        "requirement.transcript_component_mismatch",
        "scope.unbound_value",
        "lifecycle.missing_continuation_state",
        "requirement_plan.comparison_not_on_acceptance_path",
    }
    while (
        candidate_result.get("status") == "semantic_action_rejected"
        and isinstance(candidate_result.get("diagnostic"), Mapping)
        and candidate_result["diagnostic"].get("code")
        in repairable_codes
        and not cancel_event.is_set()
    ):
        diagnostic = dict(candidate_result["diagnostic"])
        fingerprint = _ports.canonical_sha256(
            {
                "diagnostic": diagnostic_identity(diagnostic),
                "semantic_action_plan_sha256": _ports.canonical_sha256(
                    candidate_plan
                ),
            }
        )
        if fingerprint in state.fingerprints:
            repair_attempts.append(
                {
                    "attempt": len(repair_attempts) + 1,
                    "accepted": False,
                    "status": "stalled_identical_deterministic_failure",
                    "diagnostic": diagnostic,
                    "failure_fingerprint": fingerprint,
                    "authority": "host_stagnation_guard",
                }
            )
            break
        if state.count >= state.limit:
            repair_attempts.append(
                {
                    "attempt": len(repair_attempts) + 1,
                    "accepted": False,
                    "status": "bounded_deterministic_repair_budget_exhausted",
                    "diagnostic": diagnostic,
                    "failure_fingerprint": fingerprint,
                    "authority": "host_bounded_fixed_point_guard",
                }
            )
            break
        state.fingerprints.add(fingerprint)
        path_match = re.match(
            r"^steps\[(\d+)\]\.operations\[(\d+)\]$",
            str(diagnostic.get("path", "")),
        )
        steps_before = (
            candidate_plan.get("steps")
            if isinstance(candidate_plan, Mapping)
            else None
        )
        early_carry = (discover_declared_continuation_repair(candidate_plan, environment, diagnostic)
            if host_contract is not None and diagnostic.get('code') == 'lifecycle.missing_continuation_state' else None)
        early_comparison = discover_declared_comparison(candidate_plan, environment, diagnostic) if host_contract is not None else None
        if not isinstance(steps_before, list) or path_match is None and early_carry is None and early_comparison is None:
            repair_attempts.append({'accepted': False, 'status': 'unsupported_or_ambiguous_deterministic_target',
                'diagnostic': diagnostic, 'plan_sha256_before': _ports.canonical_sha256(candidate_plan),
                'repair_levels': repair_levels(), 'candidate_committed': False})
            break
        failed_index = (next(i for i, row in enumerate(steps_before) if row['step_id'] == early_carry['consumer_step_id'])
            if early_carry else next(i for i, row in enumerate(steps_before) if row['step_id'] == early_comparison['step_id'])
            if early_comparison else int(path_match.group(1)))
        if not 0 <= failed_index < len(steps_before):
            break
        failed_step = steps_before[failed_index]
        failed_step_id = (
            str(failed_step.get("step_id", ""))
            if isinstance(failed_step, Mapping)
            else ""
        )
        mutable_step_ids = {failed_step_id}
        registered_template = None
        template_parameters = None
        if host_contract is not None:
            if early_comparison is not None:
                registered_template = COMPARE
                template_parameters = early_comparison
            elif diagnostic.get('code') == 'requirement.transcript_component_mismatch':
                registered_template = TRANSCRIPT
                template_parameters = {'step_id': failed_step_id, 'operation_index': int(path_match[2])}
            elif diagnostic.get('code') in {'scope.unbound_value', 'lifecycle.missing_continuation_state'}:
                template_parameters = early_carry or discover_declared_continuation_repair(candidate_plan, environment, diagnostic)
                if template_parameters is not None:
                    registered_template = CARRY
                    mutable_step_ids.update((template_parameters['producer_step_id'], template_parameters['consumer_step_id']))
        if (
            diagnostic.get("code")
            == "event.secret_before_key_confirmation"
            and isinstance(failed_step, Mapping)
        ):
            failed_operations = failed_step.get("operations")
            operation_index = int(path_match.group(2))
            if (
                not isinstance(failed_operations, list)
                or not 0 <= operation_index < len(failed_operations)
                or not isinstance(
                    failed_operations[operation_index], Mapping
                )
            ):
                break
            event_id = str(
                failed_operations[operation_index].get(
                    "event_id", ""
                )
            )
            event = environment.events.get(event_id)
            if event is None:
                break
            session_keys = {
                ref
                for ref in event["arguments"]
                if environment.values[ref].kind == "SessionKey"
            }
            for row in steps_before:
                if not isinstance(row, Mapping):
                    continue
                row_operations = row.get("operations")
                if not isinstance(row_operations, list):
                    continue
                if any(
                    isinstance(operation, Mapping)
                    and (
                        (
                            operation.get("kind")
                            == "emit_secret"
                            and operation.get("event_id")
                            == event_id
                        )
                        or (
                            operation.get("kind")
                            == "confirm_session_key"
                            and operation.get("key_ref")
                            in session_keys
                        )
                    )
                    for operation in row_operations
                ):
                    mutable_step_ids.add(
                        str(row.get("step_id", ""))
                    )
        immutable_before = {
            str(row.get("step_id")): _ports.canonical_sha256(row)
            for row in steps_before
            if isinstance(row, Mapping)
            and str(row.get("step_id", ""))
            not in mutable_step_ids
        }
        # Reserve once per attempted transformation, including rejected
        # kernels/operators. The same state is shared across every stage.
        state.count += 1
        try:
            if registered_template:
                correction = apply_registered_semantic_repair(candidate_plan, environment,
                    template_id=registered_template, parameters=template_parameters,
                    job=job, host_contract=host_contract, cancel_event=cancel_event)
                repaired = correction['plan']
                operation = registered_template
                repair_authority = 'host_semantic_template_contract'
                authority_check = correction['repair_contract_check']
            elif (
                diagnostic.get("code")
                == "lifecycle.terminal_state_output"
            ):
                repaired = _ports.apply_terminal_state_output_repair(
                    candidate_plan, diagnostic
                )
                operation = (
                    "remove_contradictory_terminate_after_create_state"
                )
                repair_authority = (
                    "host_deterministic_lifecycle_repair"
                )
            elif (
                diagnostic.get("code")
                == "lifecycle.same_transition_linear_state"
            ):
                repaired = (
                    _ports.split_same_transition_linear_state_repair(
                        candidate_plan, diagnostic
                    )
                )
                operation = (
                    "split_linear_state_producer_and_consumer_transitions"
                )
                repair_authority = (
                    "host_deterministic_lifecycle_repair"
                )
            elif (
                diagnostic.get("code")
                == "event.secret_before_key_confirmation"
            ):
                repaired = (
                    _ports.relocate_secret_events_after_confirmation_repair(
                        candidate_plan,
                        diagnostic,
                        environment,
                    )
                )
                operation = (
                    "relocate_secret_events_after_session_key_confirmation"
                )
                repair_authority = (
                    "host_deterministic_security_event_repair"
                )
            elif (
                diagnostic.get("code")
                == "requirement.transcript_component_mismatch"
            ):
                repaired = (
                    _ports.enforce_requirement_transcript_components_repair(
                        candidate_plan,
                        diagnostic,
                        environment,
                    )
                )
                operation = (
                    "enforce_requirement_transcript_components"
                )
                repair_authority = (
                    "host_deterministic_requirement_elaboration"
                )
            else:
                repaired = _ports.reorder_local_value_producers_repair(
                    candidate_plan,
                    diagnostic,
                    environment,
                )
                operation = (
                    "topologically_move_local_value_producers"
                )
                repair_authority = (
                    "host_deterministic_scope_elaboration"
                )
            if not registered_template:
                authority_check = validate_deterministic_repair(candidate_plan, repaired, environment,
                    diagnostic, job=job, host_contract=host_contract)
        except SemanticRepairContractError as exc:
            repair_attempts.append({'accepted': False, 'status': exc.code,
                'diagnostic': diagnostic, 'repair_diagnostic': exc.to_data(),
                'plan_sha256_before': _ports.canonical_sha256(candidate_plan),
                'repair_levels': repair_levels(template_applicable=registered_template is not None)})
            candidate_result = {**candidate_result, 'repair_disposition': exc.code,
                'repair_authority_diagnostic': exc.to_data()}
            break
        except RepairAuthorityError as exc:
            repair_attempts.append({"accepted": False, "status": "deterministic_patch_not_authorized",
                "diagnostic": diagnostic, "repair_diagnostic": exc.to_data()})
            candidate_result = {**candidate_result, "repair_disposition": "needs_authorized_revision",
                "repair_authority_diagnostic": exc.to_data()}
            break
        except _ports.SemanticActionError as exc:
            repair_attempts.append(
                {
                    "attempt": len(repair_attempts) + 1,
                    "accepted": False,
                    "diagnostic": diagnostic,
                    "repair_diagnostic": exc.to_data(),
                    "failed_step_id": failed_step_id,
                    "authority": (
                        "host_deterministic_repair_rejected"
                    ),
                }
            )
            break
        repaired_steps = repaired.get("steps", [])
        immutable_after = {
            str(row.get("step_id")): _ports.canonical_sha256(row)
            for row in repaired_steps
            if isinstance(row, Mapping)
            and str(row.get("step_id", "")) in immutable_before
        }
        if immutable_before != immutable_after:
            raise RuntimeError(
                "deterministic lifecycle repair changed an immutable step"
            )
        attempt = {
            "patch_authority_check": authority_check,
            "attempt": len(repair_attempts) + 1,
            "diagnostic": diagnostic,
            "failed_step_id": failed_step_id,
            "plan_sha256_before": _ports.canonical_sha256(candidate_plan),
            "plan_sha256_after": _ports.canonical_sha256(repaired),
            "immutable_steps_before": immutable_before,
            "immutable_steps_after": immutable_after,
            "immutable_steps_preserved": True,
            "operation": operation,
            "authority": (
                repair_authority
                + "_subject_to_full_revalidation"
            ),
            "accepted": False,
            "candidate_committed": True,
            "repair_levels": repair_levels(template_applicable=True, delta_compliant=True,
                full_elaboration_succeeded=(authority_check.get('repair_levels', {}).get('full_elaboration_succeeded') is True)),
            "actual_delta": actual_repair_delta(candidate_plan, repaired),
            "invalidated_evidence": list(authority_check.get('invalidated_evidence', (
                'candidate_identity', 'kernel_witness', 'static_certificates', 'compiled_model',
                'executability_proof', 'security_proof', 'independent_fidelity_review', 'strict_execution_receipt'))),
        }
        repair_attempts.append(attempt)
        candidate_plan = repaired
        host._update_workflow_job(
            workflow_id,
            semantic_action_checkpoint=(
                _ports._make_semantic_action_checkpoint(
                    candidate_plan,
                    environment.normalized,
                    source_text=job.natural_language,
                )
            ),
        )
        candidate_result = evaluate(candidate_plan)
        record_repair_revalidation(attempt, candidate_plan, environment, candidate_result)
        post_diagnostic = candidate_result.get("diagnostic")
        attempt["counterfactual_reverification"] = {
            "original_failure_status": "semantic_action_rejected",
            "post_patch_status": candidate_result.get("status"),
            "post_patch_diagnostic": post_diagnostic,
            "original_stage_failure_eliminated": not (
                isinstance(post_diagnostic, Mapping)
                and post_diagnostic.get("code")
                == diagnostic.get("code")
                and post_diagnostic.get("path")
                == diagnostic.get("path")
            ),
            "unchanged_steps_hash_preserved": True,
            "semantic_preservation_authority": (
                "structural_only_until_independent_signed_fidelity_evidence"
            ),
        }
    for attempt in repair_attempts[first_attempt:]:
        attempt.setdefault('repair_levels', repair_levels())
        attempt.setdefault('candidate_committed', False)
        attempt.setdefault('strict_acceptance_granted', False)
    return candidate_plan, candidate_result
