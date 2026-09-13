"""Existing sketch workflow admission and execution.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import threading
import uuid
from typing import Any, Mapping
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    CanonicalWorkflowJob: Any
    RuleSealConfig: Any
    SketchWorkflowPayload: Any
    TaskCancelledError: Any
    TaskQueueFullError: Any
    _atomic_write_json: Any
    _bounded_int: Any
    _utc_now: Any
    compile_protocol_sketch: Any
    get_protocol_sketch: Any
    resolve_tamarin_binary: Any
    seal_compiled_protocol_rules: Any
    validate_llm_sketch_selection: Any


def start_sketch_workflow(
    self,
    payload: Mapping[str, Any],
    *,
    retry_of: str | None = None,
    _ports: Dependencies,
) -> CanonicalWorkflowJob:
    """Start the deterministic Protocol Sketch -> DSL -> Tamarin pipeline."""

    self._require_capability("generic_check")
    sketch_id = payload.get("sketch_id")
    if not isinstance(sketch_id, str) or not sketch_id:
        raise ValueError("sketch_id must be a non-empty string")
    completion = payload.get("completion", {})
    if not isinstance(completion, Mapping):
        raise ValueError("completion must be a JSON object")
    # Fail before queueing if a caller attempts to escape the finite hole set.
    compiled = _ports.compile_protocol_sketch(sketch_id, completion)
    normalized_completion = dict(compiled["completion"])
    selection_evidence: dict[str, Any] | None = None
    raw_selection = payload.get("llm_selection")
    if raw_selection is not None:
        if not isinstance(raw_selection, Mapping):
            raise ValueError("llm_selection must be a JSON object")
        raw_isolation = payload.get("benchmark_isolation", {})
        if not isinstance(raw_isolation, Mapping):
            raise ValueError("benchmark_isolation must be a JSON object")
        validated_selection = _ports.validate_llm_sketch_selection(
            raw_selection, isolation=raw_isolation
        )["selection"]
        if validated_selection["sketch_id"] != sketch_id:
            raise ValueError("llm_selection sketch_id differs from canonical sketch_id")
        if validated_selection["completion"] != normalized_completion:
            raise ValueError("llm_selection completion differs from canonical completion")
        selection_evidence = {
            "schema_version": validated_selection["schema_version"],
            "selection_sha256": validated_selection["selection_sha256"],
            "selected_pattern_ids": list(validated_selection["selected_pattern_ids"]),
            "requirement_coverage": list(validated_selection["requirement_coverage"]),
            "uncovered_requirements": list(validated_selection["uncovered_requirements"]),
            "rationale": validated_selection["rationale"],
            "retrieval_authority": "design_evidence_only",
            "retrieval_can_satisfy_proof_endpoint": False,
            "semantic_fidelity_authority": False,
        }
    timeout_seconds = _ports._bounded_int(
        payload.get("timeout_seconds"), default=180, minimum=10, maximum=600
    )
    now = _ports._utc_now()
    workflow_id = uuid.uuid4().hex[:24]
    job = _ports.CanonicalWorkflowJob(
        workflow_kind="sketch",
        payload=_ports.SketchWorkflowPayload(
            workflow_id=workflow_id,
            state="queued",
            created_at=now,
            updated_at=now,
            sketch_id=sketch_id,
            completion=normalized_completion,
            timeout_seconds=timeout_seconds,
            retry_of=retry_of,
            result={
                "current_node": "instantiate_sketch",
                "accepted": False,
                "terminal_reason": "queued",
                "selection_evidence": selection_evidence,
            },
        ),
    )
    with self._lock:
        self._workflow_jobs[workflow_id] = job
    self._update_workflow_job(workflow_id)
    try:
        self._task_executor.submit(
            f"workflow:{workflow_id}",
            lambda cancel_event: self._execute_sketch_workflow(
                workflow_id, cancel_event
            ),
        )
    except _ports.TaskQueueFullError as exc:
        self._update_workflow_job(
            workflow_id,
            state="rejected",
            error="task queue is full",
            result={
                "current_node": "queue",
                "accepted": False,
                "terminal_reason": "task queue is full",
            },
        )
        raise _ports.TaskQueueFullError(
            "bounded task queue is full", task_id=workflow_id
        ) from exc
    return job


def _sketch_proof_endpoint(
    verification: Mapping[str, Any],
    *,
    _ports: Dependencies,
) -> dict[str, Any]:
    stage_rows: list[Mapping[str, Any]] = []
    for row in verification.get("results", []):
        if not isinstance(row, Mapping):
            continue
        nested = row.get("stages")
        if isinstance(nested, list):
            stage_rows.extend(
                stage for stage in nested if isinstance(stage, Mapping)
            )
        elif row.get("name") is not None:
            stage_rows.append(row)
    stages = {
        str(row.get("name")): row
        for row in stage_rows
    }
    syntax = stages.get("syntax_wellformed", {})
    executable = stages.get("executability", {})
    security = stages.get("property_verification", stages.get("security_properties", {}))
    syntax_passed = syntax.get("outcome") == "passed"
    executability_proved = (
        executable.get("outcome") == "passed"
        and executable.get("observed_status") == "verified"
    )
    security_goal_proved = (
        security.get("outcome") == "passed"
        and security.get("observed_status") == "verified"
    )
    return {
        "syntax_wellformed_passed": syntax_passed,
        "executability_proved": executability_proved,
        "security_goal_proved": security_goal_proved,
        "proof_accepted": (
            syntax_passed and executability_proved and security_goal_proved
        ),
    }


def _execute_sketch_workflow(
    self,
    workflow_id: str,
    cancel_event: threading.Event,
    *,
    _ports: Dependencies,
) -> None:
    with self._run_lock:
        job = self.get_generation_workflow(workflow_id)
        if job is None or job.workflow_kind != "sketch":
            return
        initial_selection_evidence = dict(job.result or {}).get("selection_evidence")
        llm_selected = isinstance(initial_selection_evidence, Mapping)
        self._model_call_context.tamarin_call_usage = 0
        self._model_call_context.tamarin_call_budget = 1
        try:
            if cancel_event.is_set():
                raise _ports.TaskCancelledError("workflow cancelled before execution")
            self._update_workflow_job(
                workflow_id,
                state="running",
                result={
                    "current_node": "compile_protocol_sketch",
                    "accepted": False,
                    "terminal_reason": "compiling bounded sketch instance",
                },
            )
            compiled = _ports.compile_protocol_sketch(job.sketch_id, job.completion)
            sketch = _ports.get_protocol_sketch(job.sketch_id)
            selection_evidence = initial_selection_evidence
            directory = self._workflow_job_dir(workflow_id)
            directory.mkdir(parents=True, exist_ok=True)
            completion_validation = {
                "passed": True,
                "sketch_id": job.sketch_id,
                "completion": dict(compiled["completion"]),
                "completion_sha256": compiled["completion_sha256"],
                "undeclared_holes": [],
                "raw_tamarin_from_caller_allowed": False,
                "raw_protocol_dsl_from_caller_allowed": False,
            }
            partial = {
                "current_node": "rule_seal",
                "accepted": False,
                "terminal_reason": "sealing each elaborated rule with Tamarin",
                "sketch": sketch,
                "completion_validation": completion_validation,
                "instance_sha256": compiled["instance_sha256"],
                "protocol_dsl": compiled["protocol_dsl"],
                "protocol_dsl_sha256": compiled["dsl_validation"].get(
                    "protocol_dsl_sha256"
                ),
                "dsl_validation": compiled["dsl_validation"],
                "scoped_ir": compiled["scoped_ir"],
                "local_derivability": compiled["local_derivability"],
                "property_ast": compiled["property_ast"],
                "model_spthy": compiled["model_spthy"],
                "model_sha256": compiled["model_sha256"],
                "compiler_report": compiled["compiler_report"],
                "selection_evidence": selection_evidence,
            }
            self._update_workflow_job(workflow_id, result=partial)
            if cancel_event.is_set():
                raise _ports.TaskCancelledError("workflow cancellation requested")
            rule_seal_report = _ports.seal_compiled_protocol_rules(
                compiled,
                _ports.RuleSealConfig(
                    tamarin=_ports.resolve_tamarin_binary(self.tamarin),
                    artifact_dir=directory / "rule-seals",
                    timeout_seconds=float(min(240, job.timeout_seconds)),
                    extra_args=("--derivcheck-timeout=120",),
                ),
            )
            partial = {
                **partial,
                "rule_seal_report": rule_seal_report,
                "current_node": (
                    "tamarin_verify"
                    if rule_seal_report["passed"]
                    else "rule_seal_rejected"
                ),
                "terminal_reason": (
                    "all rules sealed; running complete property proofs"
                    if rule_seal_report["passed"]
                    else "Tamarin rejected an elaborated rule before final proof"
                ),
            }
            _ports._atomic_write_json(
                directory / "rule-seal-report.json", rule_seal_report
            )
            self._update_workflow_job(workflow_id, result=partial)
            if not rule_seal_report["passed"]:
                rejected = {
                    **partial,
                    "proof_accepted": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "semantic_fidelity_passed": not llm_selected,
                    "acceptance_scope": (
                        "llm_selected_sketch_requires_independent_semantic_fidelity"
                        if llm_selected
                        else "explicit_structured_sketch_contract"
                    ),
                    "security_endpoint": {
                        "schema_version": "sylph-tr.sketch-security-endpoint/2.0",
                        "rule_seal_passed": False,
                        "executability_proved": False,
                        "security_goal_proved": False,
                        "semantic_fidelity_passed": not llm_selected,
                        "accepted": False,
                    },
                    "certificate_semantics": {
                        "proved": [],
                        "checked": [
                            "finite hole completion",
                            "deterministic sketch-to-scoped-IR elaboration",
                            "conservative local derivability",
                            "per-rule Tamarin syntax and wellformedness",
                        ],
                        "assumed": ([
                            "independent natural-language-to-sketch semantic fidelity evidence is still required"
                        ] if llm_selected else [
                            "the explicit sketch selection is the intended structured requirement"
                        ]),
                        "not_established": list(
                            sketch.get("certificate", {}).get(
                                "not_established", []
                            )
                        ),
                    },
                }
                (directory / "model.spthy").write_text(
                    compiled["model_spthy"], encoding="utf-8"
                )
                _ports._atomic_write_json(
                    directory / "scoped-ir.json", compiled["scoped_ir"]
                )
                self._update_workflow_job(
                    workflow_id,
                    state="rejected",
                    result=rejected,
                    error=None,
                )
                return
            if cancel_event.is_set():
                raise _ports.TaskCancelledError("workflow cancellation requested")
            verification = dict(
                self._workflow_verifier(
                    compiled["model_spthy"],
                    workflow_id=workflow_id,
                    timeout_seconds=job.timeout_seconds,
                )
            )
            endpoint = self._sketch_proof_endpoint(verification)
            # Here the user selects the structured sketch contract directly;
            # this is not a claim that free-form natural language was refined.
            semantic_fidelity_passed = not llm_selected
            accepted = bool(endpoint["proof_accepted"] and semantic_fidelity_passed)
            result = {
                **partial,
                **endpoint,
                "current_node": "complete" if accepted else "proof_rejected",
                "accepted": accepted,
                "semantic_fidelity_passed": semantic_fidelity_passed,
                "acceptance_scope": (
                    "llm_selected_sketch_requires_independent_semantic_fidelity"
                    if llm_selected
                    else "explicit_structured_sketch_contract"
                ),
                "verification": verification,
                "security_endpoint": {
                    "schema_version": "sylph-tr.sketch-security-endpoint/2.0",
                    "rule_seal_passed": rule_seal_report["passed"],
                    **endpoint,
                    "semantic_fidelity_passed": semantic_fidelity_passed,
                    "accepted": accepted,
                },
                "certificate_semantics": {
                    "proved": [
                        "declared executability lemma",
                        "declared security lemmas",
                    ] if endpoint["proof_accepted"] else [],
                    "checked": [
                        "finite hole completion",
                        "deterministic sketch-to-scoped-IR elaboration",
                        "typed DSL knowledge and lifecycle constraints",
                        "conservative rule-local derivability",
                        "per-rule Tamarin syntax and wellformedness seals",
                    ],
                    "assumed": ([
                        "independent natural-language-to-sketch semantic fidelity evidence is still required"
                    ] if llm_selected else [
                        "the explicit sketch selection is the intended structured requirement"
                    ]),
                    "not_established": list(
                        sketch.get("certificate", {}).get("not_established", [])
                    ),
                },
                "terminal_reason": (
                    "all sketch, compiler, and Tamarin gates passed"
                    if accepted
                    else (
                        "Tamarin gates passed but independent semantic fidelity evidence is required"
                        if endpoint["proof_accepted"] and llm_selected
                        else "one or more Tamarin proof gates did not pass"
                    )
                ),
            }
            (directory / "model.spthy").write_text(
                compiled["model_spthy"], encoding="utf-8"
            )
            _ports._atomic_write_json(directory / "scoped-ir.json", compiled["scoped_ir"])
            _ports._atomic_write_json(directory / "sketch-instance.json", {
                "sketch_id": job.sketch_id,
                "sketch_sha256": compiled["sketch_sha256"],
                "completion": compiled["completion"],
                "completion_sha256": compiled["completion_sha256"],
                "instance_sha256": compiled["instance_sha256"],
                "protocol_dsl_sha256": result["protocol_dsl_sha256"],
                "scoped_ir_sha256": compiled["scoped_ir"]["scoped_ir_sha256"],
                "rule_seal_report_sha256": rule_seal_report["report_sha256"],
                "model_sha256": compiled["model_sha256"],
            })
            self._update_workflow_job(
                workflow_id,
                state="succeeded" if accepted else "rejected",
                result=result,
                error=None,
            )
        except _ports.TaskCancelledError as exc:
            self._update_workflow_job(
                workflow_id,
                state="cancelled",
                result={
                    **dict(job.result or {}),
                    "accepted": False,
                    "current_node": "cancelled",
                    "terminal_reason": str(exc),
                },
                error=None,
            )
        except Exception as exc:
            self._update_workflow_job(
                workflow_id,
                state="failed",
                result={
                    **dict(job.result or {}),
                    "accepted": False,
                    "current_node": "failed",
                    "terminal_reason": f"{type(exc).__name__}: {exc}",
                },
                error=f"{type(exc).__name__}: {exc}",
            )
