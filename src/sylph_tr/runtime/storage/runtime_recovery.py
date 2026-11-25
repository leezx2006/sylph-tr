"""Persisted runtime restoration and recovery diagnostics.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
from copy import deepcopy
from pathlib import Path
from typing import Any, Mapping
from sylph_tr.runtime.workflow.runtime_repair_policy import validate_policy_input
from sylph_tr.runtime.providers.local_lora_provider import candidate_options
from sylph_tr.requirements.semantic_action_environment import (
    validate_canonical_requirement_environment, requirement_environment_semantic_contract,
)
from sylph_tr.domain.semantic_types import SemanticActionError


def _restore_requirement_checkpoint(validator, checkpoint, source, environment):
    """Keep hash-bound legacy evidence visible when semantics need new answers."""
    try:
        checked, elaboration = validator(checkpoint, source_text=source, allow_environment_migration=True)
        return checked, elaboration, None
    except SemanticActionError as exc:
        if exc.code not in {'requirement_plan.key_initialization', 'requirement_plan.threat_unknown',
                'requirement_plan.threat_unsupported', 'requirement_plan.threat_conflict',
                'requirement_plan.source_semantics_unknown', 'requirement_plan.goal_context_unknown',
                'requirement_plan.shared_key_identity', 'requirement_plan.message_coverage_unknown',
                'requirement_plan.receive_pattern_unknown', 'requirement_plan.state_initialization_unknown',
                'requirement_plan.atomic_scope_unknown','requirement_plan.value_initialization_unknown',
                'requirement.initializer_source_unsupported','requirement.value_source',
                'requirement_plan.semantics_unsupported', 'requirement.mac_key_ambiguous',
                'requirement.signature_key_ambiguous'}:
            raise
        from sylph_tr.hashing import canonical_sha256, text_sha256
        if (checkpoint.get('natural_language_sha256') != text_sha256(source)
                or checkpoint.get('requirement_semantic_plan_sha256') != canonical_sha256(checkpoint.get('requirement_semantic_plan'))
                or checkpoint.get('requirement_environment_sha256') != canonical_sha256(environment)):
            raise ValueError('legacy checkpoint source/plan/environment binding mismatch') from exc
        return deepcopy(dict(checkpoint)), {'requirement_environment': deepcopy(dict(environment))}, str(exc)


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    BenchmarkJob: Any
    CanonicalWorkflowJob: Any
    DEFAULT_CODEX_APP_MODEL: Any
    DEFAULT_CODEX_REASONING_EFFORT: Any
    GENERATION_PROMPT_VERSION: Any
    GenerationRequest: Any
    GenerationWorkflowJob: Any
    LegacyV3RetiredError: Any
    OnlineWorkflowPayload: Any
    SemanticActionWorkflowPayload: Any
    SemanticV3WorkflowPayload: Any
    SketchWorkflowPayload: Any
    _atomic_write_json: Any
    _utc_now: Any
    _validated_requirement_checkpoint: Any
    _validated_semantic_action_checkpoint: Any
    canonical_sha256: Any
    get_protocol_sketch: Any
    validate_document_contract: Any
    validate_requirement_environment: Any
    validate_task_mode: Any
    workflow_acceptance: Any


def _restored_state(value: Any, *, _ports: Dependencies) -> str:
    state = str(value or "")
    return "interrupted" if state in {"queued", "running", "cancelling", "pausing"} else state


def _record_recovery_error(self, path: Path, exc: BaseException, *, _ports: Dependencies) -> None:
    try:
        relative = str(path.resolve().relative_to(self.artifacts_root))
    except (OSError, ValueError):
        relative = path.name
    self._recovery_diagnostics.append({
        "code": "runtime.recovery.invalid_snapshot",
        "artifact": relative,
        "error_type": type(exc).__name__,
    })


def _snapshot_payloads(
    self,
    parent: Path,
    filename: str,
    *,
    _ports: Dependencies,
) -> list[tuple[Path, Mapping[str, Any]]]:
    rows: list[tuple[Path, Mapping[str, Any]]] = []
    root = parent.resolve()
    if not root.is_dir() or root.is_symlink():
        return rows
    for child in sorted(root.iterdir(), key=lambda path: path.name):
        snapshot = child / filename
        try:
            if child.is_symlink() or not child.is_dir() or snapshot.is_symlink() or not snapshot.is_file():
                continue
            if child.resolve().parent != root or snapshot.resolve().parent != child.resolve():
                continue
            payload = json.loads(snapshot.read_text(encoding="utf-8"))
            if not isinstance(payload, Mapping):
                raise ValueError("snapshot must be a JSON object")
            rows.append((snapshot, payload))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            self._record_recovery_error(snapshot, exc)
    return rows


def _restore_runtime_state(self, *, _ports: Dependencies) -> None:
    """Restore metadata only; never restart model or Tamarin work."""

    self.artifacts_root.mkdir(parents=True, exist_ok=True)
    legacy_semantic_snapshots: set[Path] = set()
    for path, payload in self._snapshot_payloads(self.artifacts_root, "job.json"):
        if not (
            payload.get("workflow_kind") == "semantic_action"
            and payload.get("schema_version")
            == "sylph-tr.semantic-action-workflow/1.0"
        ):
            continue
        legacy_semantic_snapshots.add(path.resolve())
        try:
            workflow_id = str(payload["workflow_id"])
            if re.fullmatch(r"[0-9a-f]{24}", workflow_id) is None:
                raise ValueError("invalid legacy semantic action workflow id")
            if not isinstance(payload.get("input"), Mapping) or not isinstance(
                payload.get("options"), Mapping
            ):
                raise ValueError("legacy semantic action input/options are missing")
            canonical = (
                self.artifacts_root
                / "generation-workflows"
                / workflow_id
                / "workflow.json"
            )
            if canonical.is_file():
                existing = json.loads(canonical.read_text(encoding="utf-8"))
                if _ports.canonical_sha256(existing) != _ports.canonical_sha256(payload):
                    raise ValueError("legacy semantic action snapshot conflicts with canonical snapshot")
            else:
                _ports._atomic_write_json(canonical, dict(payload))
        except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
            self._record_recovery_error(path, exc)
    for path, payload in self._snapshot_payloads(
        self.artifacts_root / "direct-generation-workflows", "workflow.json"
    ):
        try:
            workflow_id = str(payload["workflow_id"])
            if path.parent.name != workflow_id or not re.fullmatch(r"[0-9a-f]{24}", workflow_id):
                raise ValueError("invalid direct workflow id")
            raw_input = payload.get("input")
            options = payload.get("options")
            if not isinstance(raw_input, Mapping) or not isinstance(options, Mapping):
                raise ValueError("direct workflow input/options are missing")
            required_actions = raw_input.get("required_actions")
            if not isinstance(required_actions, list):
                raise ValueError("direct workflow required_actions are missing")
            result = {
                "status": payload.get("status"),
                "state": payload.get("current_state"),
                "trace": payload.get("trace", []),
                "metrics": payload.get("metrics", {}),
                "rendered": payload.get("rendered"),
                "result_sha256": payload.get("result_sha256"),
                "model_call_records": payload.get("model_call_records", []),
                "model_call_evidence_root_sha256": payload.get("model_call_evidence_root_sha256"),
                "model_usage_summary": payload.get("model_usage_summary", {}),
                "error": payload.get("error"),
            }
            active = payload.get("state") in {"queued", "running", "cancelling"}
            self._workflow_jobs[workflow_id] = _ports.CanonicalWorkflowJob(
                workflow_kind="online",
                payload=_ports.OnlineWorkflowPayload(
                    workflow_id=workflow_id,
                    state=self._restored_state(payload.get("state")),
                    created_at=str(payload["created_at"]),
                    updated_at=str(payload["updated_at"]),
                    theory_name=str(raw_input["theory_name"]),
                    natural_language=str(raw_input["natural_language"]),
                    required_actions=[dict(row) for row in required_actions if isinstance(row, Mapping)],
                    security_properties=[
                        str(row)
                        for row in raw_input.get("security_properties", [])
                    ],
                    max_model_calls=int(options["max_model_calls"]),
                    max_rejected_proposals=int(options["max_rejected_proposals"]),
                    timeout_seconds=int(options["timeout_seconds"]),
                    provider=str(options.get("provider", "deepseek")),
                    model=str(options["model"]),
                    reasoning_effort=str(
                        options.get("reasoning_effort", _ports.DEFAULT_CODEX_REASONING_EFFORT)
                    ),
                    rag_enabled=bool(options.get("rag_enabled", False)),
                    benchmark_mode=bool(options.get("benchmark_mode", False)),
                    evaluation_case_id=str(options.get("evaluation_case_id", "")),
                    retrieval_excluded_source_sha256=[
                        str(row)
                        for row in options.get(
                            "retrieval_excluded_source_sha256", []
                        )
                    ],
                    result=result,
                    error="service restarted before work completed" if active else payload.get("error"),
                ),
            )
        except (KeyError, TypeError, ValueError) as exc:
            self._record_recovery_error(path, exc)
    for path, payload in self._snapshot_payloads(self.artifacts_root / "generation-requests", "request.json"):
        try:
            request_id = str(payload["request_id"])
            if path.parent.name != request_id or not re.fullmatch(r"[0-9a-f]{24}", request_id):
                raise ValueError("invalid generation request id")
            raw_input = payload.get("input")
            if not isinstance(raw_input, Mapping):
                raise ValueError("generation request input is missing")
            goals = raw_input.get("security_goals")
            if not isinstance(goals, list) or not all(isinstance(row, str) for row in goals):
                raise ValueError("security_goals must be a string list")
            request = _ports.GenerationRequest(
                request_id=request_id, state=self._restored_state(payload.get("state")),
                created_at=str(payload["created_at"]), updated_at=str(payload["updated_at"]),
                natural_language=str(raw_input["natural_language"]), threat_model=str(raw_input.get("threat_model", "")),
                security_goals=list(goals), modeling_notes=str(raw_input.get("modeling_notes", "")),
                source_sha256=str(payload["source_sha256"]), input_sha256=str(payload["input_sha256"]),
                prompt_bundle=dict(payload.get("prompt_bundle", {})),
                agent_result=dict(payload["agent_result"]) if isinstance(payload.get("agent_result"), Mapping) else None,
                error=("service restarted before work completed" if payload.get("state") in {"queued", "running", "cancelling"} else payload.get("error")),
            )
            self._generation_requests[request_id] = request
        except (KeyError, TypeError, ValueError) as exc:
            self._record_recovery_error(path, exc)
    for path, payload in self._snapshot_payloads(self.artifacts_root / "generation-workflows", "workflow.json"):
        try:
            workflow_id = str(payload["workflow_id"])
            if path.parent.name != workflow_id or not re.fullmatch(r"[0-9a-f]{24}", workflow_id):
                raise ValueError("invalid workflow id")
            options = payload.get("options")
            raw_input = payload.get("input")
            if not isinstance(options, Mapping) or not isinstance(raw_input, Mapping):
                raise ValueError("workflow input/options are missing")
            if payload.get("workflow_kind") == "semantic_action":
                if isinstance(payload.get("_host_execution_receipt"), Mapping):
                    self._execution_receipts[workflow_id] = deepcopy(payload["_host_execution_receipt"])
                requirement_environment = raw_input.get("requirement_environment")
                if not isinstance(requirement_environment, Mapping):
                    raise ValueError("semantic action requirement environment is missing")
                snapshot_requirement_environment = deepcopy(
                    dict(requirement_environment)
                )
                requirement_checkpoint = raw_input.get("requirement_checkpoint")
                requirement_checkpoint_elaboration = None
                legacy_semantics_blocker = None
                checkpoint_migration: dict[str, Any] | None = None
                legacy_requirement_environment_sha256: str | None = None
                if requirement_checkpoint is not None:
                    if not isinstance(requirement_checkpoint, Mapping):
                        raise ValueError(
                            "semantic action requirement checkpoint is invalid"
                        )
                    legacy_requirement_environment_sha256 = str(
                        requirement_checkpoint.get(
                            "requirement_environment_sha256", ""
                        )
                    )
                    (
                        requirement_checkpoint,
                        requirement_checkpoint_elaboration,
                        legacy_semantics_blocker,
                    ) = _restore_requirement_checkpoint(
                        _ports._validated_requirement_checkpoint,
                        requirement_checkpoint,
                        str(raw_input.get("natural_language", "")),
                        requirement_environment,
                    )
                    migrated_requirement_environment_sha256 = str(
                        requirement_checkpoint[
                            "requirement_environment_sha256"
                        ]
                    )
                    if (
                        legacy_requirement_environment_sha256
                        != migrated_requirement_environment_sha256
                    ):
                        checkpoint_migration = {
                            "schema_version": (
                                "sylph-tr.checkpoint-migration/1.0"
                            ),
                            "migrated_at": _ports._utc_now(),
                            "from_requirement_environment_sha256": (
                                legacy_requirement_environment_sha256
                            ),
                            "to_requirement_environment_sha256": (
                                migrated_requirement_environment_sha256
                            ),
                            "authority": (
                                "hash_bound_requirement_plan_reelaborated_"
                                "under_current_host_contract"
                            ),
                            "prior_state": str(payload.get("state", "")),
                            "prior_result_sha256": payload.get(
                                "result_sha256"
                            ),
                            "prior_proofs_reusable": False,
                        }
                    # The hash-bound Requirement plan, re-elaborated by the
                    # current host, is authoritative.  Never keep a stale
                    # or independently edited environment from the
                    # snapshot beside a validated checkpoint.
                    requirement_environment = deepcopy(
                        requirement_checkpoint_elaboration[
                            "requirement_environment"
                        ]
                    )
                semantic_action_checkpoint = raw_input.get(
                    "semantic_action_checkpoint"
                )
                if semantic_action_checkpoint is not None and legacy_semantics_blocker is None:
                    if not isinstance(semantic_action_checkpoint, Mapping):
                        raise ValueError(
                            "semantic action candidate checkpoint is invalid"
                        )
                    checkpoint_environment = (
                        dict(requirement_environment)
                        if requirement_environment
                        else None
                    )
                    if checkpoint_environment is None:
                        raise ValueError(
                            "semantic action checkpoint has no Requirement environment"
                        )
                    accepted_legacy_environment_sha256 = (
                        legacy_requirement_environment_sha256
                        if checkpoint_migration is not None
                        else None
                    )
                    snapshot_environment_sha256 = _ports.canonical_sha256(
                        snapshot_requirement_environment
                    )
                    if (
                        accepted_legacy_environment_sha256 is None
                        and snapshot_requirement_environment
                        and semantic_action_checkpoint.get(
                            "requirement_environment_sha256"
                        )
                        == snapshot_environment_sha256
                        and snapshot_environment_sha256
                        != _ports.canonical_sha256(checkpoint_environment)
                    ):
                        _ports.validate_requirement_environment(
                            snapshot_requirement_environment
                        )
                        accepted_legacy_environment_sha256 = (
                            snapshot_environment_sha256
                        )
                        checkpoint_migration = {
                            "schema_version": "sylph-tr.checkpoint-migration/1.0",
                            "migrated_at": _ports._utc_now(),
                            "from_requirement_environment_sha256": (
                                snapshot_environment_sha256
                            ),
                            "to_requirement_environment_sha256": (
                                _ports.canonical_sha256(checkpoint_environment)
                            ),
                            "authority": (
                                "hash_bound_requirement_plan_reelaborated_"
                                "under_current_host_contract"
                            ),
                            "prior_state": str(payload.get("state", "")),
                            "prior_result_sha256": payload.get(
                                "result_sha256"
                            ),
                            "prior_proofs_reusable": False,
                        }
                    semantic_action_checkpoint = (
                        _ports._validated_semantic_action_checkpoint(
                            semantic_action_checkpoint,
                            source_text=str(
                                raw_input.get("natural_language", "")
                            ),
                            requirement_environment=checkpoint_environment,
                            accepted_legacy_environment_sha256=(
                                accepted_legacy_environment_sha256
                            ),
                        )
                    )
                # An empty environment means the public natural-language
                # requirement had not yet completed its constrained
                # requirement-semantic elaboration when the service
                # stopped.  It remains retryable but is never accepted.
                if requirement_environment:
                    try:
                        if isinstance(raw_input.get('signature_goal'), Mapping):
                            from sylph_tr.generation.search.signature_goal_search import validate_signature_goal
                            goal = validate_signature_goal(raw_input['signature_goal'])
                            if goal.get('key_initialization') not in {'repeatable', 'at_most_once'}:
                                raise ValueError('signature Goal requires explicit key_initialization')
                            _ports.validate_requirement_environment(requirement_environment)
                            missing = requirement_environment_semantic_contract(requirement_environment)['missing_explicit_fields']
                            if missing:
                                # The saved Goal root precedes message/state design;
                                # it is not a reviewed complete source model. Retry
                                # resynthesizes from the explicit Goal with the same
                                # cumulative ledger. Never upgrade this root or
                                # retain a proof/review verdict for it.
                                checkpoint_migration = {
                                    'schema_version': 'sylph-tr.checkpoint-migration/1.0',
                                    'reason': 'signature_goal_root_requires_fresh_synthesis',
                                    'missing_complete_model_fields': missing,
                                    'prior_proofs_reusable': False,
                                }
                        elif legacy_semantics_blocker is None:
                            validate_canonical_requirement_environment(requirement_environment,
                                source_text=str(raw_input.get('natural_language', '')).strip())
                            from sylph_tr.requirements.source_semantics import validate_source_task_mode
                            validate_source_task_mode(requirement_environment.get('source_semantics', {}),
                                _ports.validate_task_mode(options.get('task_mode', 'synthesize_new')))
                    except (ValueError, SemanticActionError) as exc:
                        legacy_semantics_blocker = str(exc)
                semantic_action_result = {
                    key: value
                    for key, value in payload.items()
                    if key not in {
                        "schema_version", "canonical_schema_version", "canonical_endpoint",
                        "workflow_kind", "workflow_id", "state", "created_at", "updated_at",
                        "options", "input", "error", "retry_of",
                    }
                }
                stored_result = payload.get("_semantic_action_result")
                if stored_result is not None:
                    if (not isinstance(stored_result, Mapping)
                        or stored_result.get("schema_version") != "sylph-tr.semantic-action-result-snapshot/1.0"
                        or not isinstance(stored_result.get("result"), Mapping)
                        or stored_result.get("sha256") != _ports.canonical_sha256(stored_result["result"])):
                        raise ValueError("semantic action result snapshot hash mismatch or invalid schema")
                    # Public fields are a presentation projection, not the
                    # persisted verifier result. Keep every original field.
                    semantic_action_result = deepcopy(dict(stored_result["result"]))
                if checkpoint_migration is not None:
                    semantic_action_result["checkpoint_migration"] = (
                        checkpoint_migration
                    )
                    semantic_action_result["accepted"] = False
                    semantic_action_result["semantic_fidelity_passed"] = False
                    semantic_action_result["executability_proved"] = False
                    semantic_action_result["security_goal_proved"] = False
                    semantic_action_result["result_sha256"] = None
                    semantic_action_result["terminal_reason"] = (
                        "checkpoint compiler contract changed; retry and "
                        "revalidate all gates"
                    )
                if legacy_semantics_blocker is not None:
                    prior_verdict = {key: deepcopy(semantic_action_result.get(key)) for key in
                        ('status', 'accepted', 'semantic_fidelity_passed', 'executability_proved', 'security_goal_proved', 'result_sha256')}
                    semantic_action_result.update(legacy_semantics_review={
                        'schema_version': 'sylph-tr.legacy-requirement-semantics-review/1.0',
                        'status': 'needs_clarification', 'reason': legacy_semantics_blocker,
                        'prior_state': payload.get('state'), 'prior_verdict': prior_verdict,
                        'prior_proofs_reusable': False, 'historical_snapshot_rewritten': False,
                    }, status='needs_clarification', accepted=False, semantic_fidelity_passed=False,
                        executability_proved=False, security_goal_proved=False, result_sha256=None,
                        terminal_reason='legacy requirement semantics need explicit review before a new workflow')
                active = (
                    payload.get("state") in {"queued", "running", "cancelling"}
                    or checkpoint_migration is not None
                )
                self._workflow_jobs[workflow_id] = _ports.CanonicalWorkflowJob(
                    workflow_kind="semantic_action",
                    payload=_ports.SemanticActionWorkflowPayload(
                        workflow_id=workflow_id,
                        state=(
                            'blocked' if legacy_semantics_blocker is not None else "interrupted"
                            if checkpoint_migration is not None
                            else self._restored_state(payload.get("state"))
                        ),
                        created_at=str(payload["created_at"]),
                        updated_at=str(payload["updated_at"]),
                        natural_language=str(raw_input.get("natural_language", "")),
                        requirement_environment=dict(requirement_environment),
                        signature_goal=(
                            deepcopy(dict(raw_input["signature_goal"]))
                            if isinstance(raw_input.get("signature_goal"), Mapping)
                            else None
                        ),
                        signature_goal_mode=bool(options.get("signature_goal_mode", False)),
                        task_mode=_ports.validate_task_mode(options.get("task_mode", "synthesize_new")),
                        document_contract=(_ports.validate_document_contract(raw_input["document_contract"],
                            source_text=str(raw_input.get("natural_language", "")))
                            if raw_input.get("document_contract") is not None else None),
                        fixed_semantic_action_plan=deepcopy(raw_input.get("fixed_semantic_action_plan")),
                        candidate_generation=candidate_options(options.get("candidate_generation")),
                        candidate_requirement_plan=deepcopy(raw_input.get("candidate_requirement_plan")),
                        clarification_id=raw_input.get("clarification_id"),
                        repair_policy=validate_policy_input(options.get("repair_policy"),
                            benchmark=bool(options.get("benchmark_mode", False)),
                            task_mode=options.get("task_mode", "synthesize_new"),
                            fixed_plan=raw_input.get("fixed_semantic_action_plan")),
                        provider=str(options.get("provider", "codex_app_cli")),
                        model=str(options.get("model", _ports.DEFAULT_CODEX_APP_MODEL)),
                        reasoning_effort=str(options.get("reasoning_effort", _ports.DEFAULT_CODEX_REASONING_EFFORT)),
                        model_timeout_seconds=int(options.get("model_timeout_seconds", 1800)),
                        rule_seal_timeout_seconds=int(options.get("rule_seal_timeout_seconds", 180)),
                        static_timeout_seconds=int(options.get("static_timeout_seconds", 180)),
                        proof_timeout_seconds=int(options.get("proof_timeout_seconds", 180)),
                        benchmark_mode=bool(options.get("benchmark_mode", False)),
                        excluded_family_ids=[str(row) for row in options.get("excluded_family_ids", [])],
                        synthesis_constraints=(
                            deepcopy(dict(options["synthesis_constraints"]))
                            if isinstance(
                                options.get("synthesis_constraints"), Mapping
                            )
                            else {}
                        ),
                        executable_operator_mode=bool(
                            options.get("executable_operator_mode", True)
                        ),
                        operator_cegis_enabled=(
                            options.get("operator_cegis_enabled", True) is True
                        ),
                        text_rag_enabled=bool(
                            options.get("text_rag_enabled", True)
                        ),
                        retrieval_scope=str(options.get("retrieval_scope", "atomic_only")),
                        requirement_checkpoint=(
                            dict(requirement_checkpoint)
                            if isinstance(requirement_checkpoint, Mapping)
                            else None
                        ),
                        semantic_action_checkpoint=(
                            dict(semantic_action_checkpoint)
                            if isinstance(semantic_action_checkpoint, Mapping)
                            else None
                        ),
                        retry_of=(str(payload["retry_of"]) if isinstance(payload.get("retry_of"), str) else None),
                        result=semantic_action_result,
                        error=(
                            'needs_clarification: ' + legacy_semantics_blocker if legacy_semantics_blocker is not None else "checkpoint compiler contract changed; retry the semantic action workflow"
                            if checkpoint_migration is not None
                            else "service restarted before work completed; retry the semantic action workflow"
                            if active
                            else payload.get("error")
                        ),
                    ),
                )
                if isinstance(payload.get("_host_search_budget_owner"), str):
                    self._workflow_search_budget_owners[workflow_id] = payload["_host_search_budget_owner"]
                # Legacy migration is a read-only projection. Never rewrite
                # historical experiment records while restoring the UI.
                continue
            if payload.get("workflow_kind") == "semantic_v3":
                pilot_id = str(raw_input.get("pilot_id", ""))
                # Reading a historical record must not load a hidden oracle
                # through the old catalog certificate path. No trust granted.
                semantic_result = {
                    key: value
                    for key, value in payload.items()
                    if key not in {
                        "schema_version", "canonical_schema_version", "canonical_endpoint",
                        "workflow_kind", "workflow_id", "state", "created_at", "updated_at",
                        "options", "input", "error", "retry_of",
                    }
                }
                active = payload.get("state") in {"queued", "running", "cancelling"}
                self._workflow_jobs[workflow_id] = _ports.CanonicalWorkflowJob(
                    workflow_kind="semantic_v3",
                    payload=_ports.SemanticV3WorkflowPayload(
                        workflow_id=workflow_id,
                        state=self._restored_state(payload.get("state")),
                        created_at=str(payload["created_at"]),
                        updated_at=str(payload["updated_at"]),
                        pilot_id=pilot_id,
                        natural_language=str(raw_input.get("natural_language", "")),
                        provider=str(options.get("provider", "codex_app_cli")),
                        model=str(options.get("model", _ports.DEFAULT_CODEX_APP_MODEL)),
                        reasoning_effort=str(options.get("reasoning_effort", _ports.DEFAULT_CODEX_REASONING_EFFORT)),
                        model_timeout_seconds=int(options.get("model_timeout_seconds", 1800)),
                        rule_seal_timeout_seconds=int(options.get("rule_seal_timeout_seconds", 180)),
                        static_timeout_seconds=int(options.get("static_timeout_seconds", 180)),
                        proof_timeout_seconds=int(options.get("proof_timeout_seconds", 180)),
                        blind_benchmark=bool(options.get("blind_benchmark", False)),
                        excluded_family_ids=[str(row) for row in options.get("excluded_family_ids", [])],
                        online_feedback_enabled=bool(options.get("online_feedback_enabled", True)),
                        counterexample_repair_enabled=bool(options.get("counterexample_repair_enabled", True)),
                        retry_of=(str(payload["retry_of"]) if isinstance(payload.get("retry_of"), str) else None),
                        result=semantic_result,
                        error=(str(_ports.LegacyV3RetiredError()) if active else payload.get("error")),
                    ),
                )
                continue
            if payload.get("workflow_kind") == "sketch":
                sketch_id = str(raw_input.get("sketch_id", ""))
                completion = raw_input.get("completion")
                if not isinstance(completion, Mapping):
                    raise ValueError("sketch workflow completion is missing")
                _ports.get_protocol_sketch(sketch_id)
                sketch_result = {
                    key: value
                    for key, value in payload.items()
                    if key
                    not in {
                        "schema_version", "canonical_schema_version",
                        "canonical_endpoint", "workflow_kind", "workflow_id",
                        "state", "created_at", "updated_at", "options",
                        "input", "error", "retry_of",
                    }
                }
                active = payload.get("state") in {"queued", "running", "cancelling"}
                self._workflow_jobs[workflow_id] = _ports.CanonicalWorkflowJob(
                    workflow_kind="sketch",
                    payload=_ports.SketchWorkflowPayload(
                        workflow_id=workflow_id,
                        state=self._restored_state(payload.get("state")),
                        created_at=str(payload["created_at"]),
                        updated_at=str(payload["updated_at"]),
                        sketch_id=sketch_id,
                        completion=dict(completion),
                        timeout_seconds=int(options["timeout_seconds"]),
                        retry_of=(str(payload["retry_of"]) if isinstance(payload.get("retry_of"), str) else None),
                        result=sketch_result,
                        error=("service restarted before work completed" if active else payload.get("error")),
                    ),
                )
                continue
            result = {
                key: value
                for key, value in payload.items()
                if key
                not in {
                    "schema_version",
                    "workflow_id",
                    "state",
                    "created_at",
                    "updated_at",
                    "options",
                    "input",
                    "error",
                    "pipeline",
                    "retry_of",
                }
            }
            attempt_ids = result.get("attempt_ids")
            if isinstance(attempt_ids, list) and attempt_ids:
                live_attempt = self.obligations.get_attempt(str(attempt_ids[-1]))
                if live_attempt is not None:
                    result["attempt"] = live_attempt
                    result["graph_hash"] = live_attempt.get("graph_hash")
            restored_state = self._restored_state(payload.get("state"))
            restored_error = (
                "service restarted before work completed"
                if payload.get("state") in {"queued", "running", "cancelling"}
                else payload.get("error")
            )
            if payload.get("accepted") is True or payload.get("state") == "succeeded":
                if not _ports.workflow_acceptance(result, raw_input):
                    restored_state = "rejected"
                    restored_error = "workflow recovery rejected: certificate or artifact hash mismatch"
                    result["accepted"] = False
                    result["route"] = "reject"
                    result["terminal_reason"] = restored_error
            restored_ablation = str(
                options.get("search_ablation", "full_verifier_guided_search")
            )
            if restored_ablation == "verifier_feedback_no_dedup":
                restored_ablation = "no_candidate_dedup"
            job = _ports.GenerationWorkflowJob(
                workflow_id=workflow_id, state=restored_state,
                created_at=str(payload["created_at"]), updated_at=str(payload["updated_at"]),
                input_packet=dict(raw_input), max_rounds=int(options["max_rounds"]),
                timeout_seconds=int(options["timeout_seconds"]),
                provider=str(options.get("provider", "deepseek")),
                model=str(options["model"]),
                reasoning_effort=str(
                    options.get("reasoning_effort", _ports.DEFAULT_CODEX_REASONING_EFFORT)
                ),
                reasoning_mode=str(options["reasoning_mode"]),
                extra_instruction=str(options.get("extra_instruction", "")),
                retrieval_mode=str(options.get("retrieval_mode", "hybrid")),
                model_call_budget=int(options.get("model_call_budget", 3)),
                tamarin_call_budget=int(options.get("tamarin_call_budget", 12)),
                search_ablation=restored_ablation,
                obligation_guidance_enabled=bool(options.get("obligation_guidance_enabled", True)),
                prompt_version=str(
                    options.get("prompt_version", _ports.GENERATION_PROMPT_VERSION)
                ),
                retry_of=(
                    str(payload["retry_of"])
                    if isinstance(payload.get("retry_of"), str)
                    else None
                ),
                result=result, error=restored_error,
            )
            self._workflow_jobs[workflow_id] = _ports.CanonicalWorkflowJob(
                workflow_kind="typed_dsl", payload=job
            )
        except (KeyError, TypeError, ValueError) as exc:
            self._record_recovery_error(path, exc)
    for path, payload in self._snapshot_payloads(self.artifacts_root, "job.json"):
        if path.resolve() in legacy_semantic_snapshots:
            continue
        try:
            job_id = str(payload["job_id"])
            if path.parent.name != job_id or not re.fullmatch(r"[0-9a-f]{16}", job_id):
                raise ValueError("invalid benchmark job id")
            options = payload.get("options")
            if not isinstance(options, Mapping):
                raise ValueError("benchmark job options are missing")
            job = _ports.BenchmarkJob(
                job_id=job_id, state=self._restored_state(payload.get("state")),
                created_at=str(payload["created_at"]), updated_at=str(payload["updated_at"]),
                include_variants=bool(options["include_variants"]), timeout_seconds=int(options["timeout_seconds"]),
                jobs=int(options["jobs"]), mode=str(payload.get("mode", "self_test")),
                case_id=str(payload["case_id"]) if payload.get("case_id") is not None else None,
                candidate_filename=str(payload["candidate_filename"]) if payload.get("candidate_filename") is not None else None,
                return_code=payload.get("return_code"),
                error=("service restarted before work completed" if payload.get("state") in {"queued", "running", "cancelling"} else payload.get("error")),
                summary=dict(payload["summary"]) if isinstance(payload.get("summary"), Mapping) else None,
                results=[dict(row) for row in payload["results"] if isinstance(row, Mapping)] if isinstance(payload.get("results"), list) else None,
            )
            self._jobs[job_id] = job
        except (KeyError, TypeError, ValueError) as exc:
            self._record_recovery_error(path, exc)
