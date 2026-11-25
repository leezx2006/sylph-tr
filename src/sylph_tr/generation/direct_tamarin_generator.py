"""LLM-driven, proof-backed direct Tamarin generation loop.

The model can only propose one action admitted by the current closed JSON
schema.  The protocol contract is owned by the host application: the model
cannot add, remove, or weaken required action facts.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Callable, Mapping, Protocol, Sequence

from sylph_tr.compiler.canonical_spthy import render_canonical_spthy
from .direct_tamarin_actions import DIRECT_ACTION_SCHEMA, DecisionStatus
from .direct_tamarin_state import DirectTamarinState, new_direct_tamarin_state
from .direct_tamarin_types import DirectTamarinError, FactKind, canonical_sha256, require_identifier
from .online_constraint_engine import (
    ProofBackedConstraintEngine,
    direct_action_schema,
    generate_dynamic_constraints,
)
from .json_schema import validate_json_schema
from sylph_tr.rag.verifier_conditioned_rag import RetrievalScope
from sylph_tr.rag.verifier_conditioned_rag import VerifierConditionedRag


class DirectGenerationError(RuntimeError):
    """The bounded generation loop could not produce a completed theory."""


class DirectModel(Protocol):
    def __call__(
        self,
        messages: Sequence[Mapping[str, str]],
        response_schema: Mapping[str, Any],
    ) -> Mapping[str, Any]: ...


@dataclass(frozen=True, slots=True)
class RequiredActionSpec:
    name: str
    arity: int

    def __post_init__(self) -> None:
        require_identifier(self.name, path="required_action.name")
        if isinstance(self.arity, bool) or not isinstance(self.arity, int) or not 0 <= self.arity <= 64:
            raise DirectTamarinError("required_action.arity must be an integer from 0 to 64")

    def to_data(self) -> dict[str, Any]:
        return {"name": self.name, "arity": self.arity}


@dataclass(frozen=True, slots=True)
class DirectGenerationResult:
    status: str
    state: DirectTamarinState
    trace: tuple[dict[str, Any], ...]
    model_calls: int
    accepted_proposals: int
    rejected_proposals: int
    lean_checks: int
    error: str = ""
    rendered: dict[str, Any] | None = None

    def to_data(self) -> dict[str, Any]:
        retrieval_events = [
            row.get("retrieval")
            for row in self.trace
            if row.get("event") == "model_proposal" and isinstance(row.get("retrieval"), Mapping)
        ]
        body: dict[str, Any] = {
            "schema_version": "sylph-tr.direct-generation-result/1.0",
            "status": self.status,
            "state": self.state.to_data(),
            "trace": list(self.trace),
            "metrics": {
                "model_calls": self.model_calls,
                "accepted_proposals": self.accepted_proposals,
                "rejected_proposals": self.rejected_proposals,
                "lean_checks": self.lean_checks,
                "kernel_process_calls": sum(int(row.get("proof_boundary", {}).get("kernel_process_calls", 0))
                                            + int(row.get("execution", {}).get("kernel_process_calls", 0)) for row in self.trace),
                "retrieval_calls": len(retrieval_events),
                "retrieval_units": sum(
                    int(row.get("selected_unit_count", 0)) for row in retrieval_events
                ),
            },
            "error": self.error,
            "rendered": self.rendered,
        }
        return {**body, "result_sha256": canonical_sha256(body)}


def _action(kind: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": DIRECT_ACTION_SCHEMA,
        "kind": kind,
        "parameters": dict(parameters),
    }


def _registered_contract_names(
    state: DirectTamarinState, required: Sequence[RequiredActionSpec]
) -> set[tuple[str, int]]:
    registered: set[tuple[str, int]] = set()
    for row in state.required_actions:
        signature = state.fact_by_id(row.fact_id)
        if signature is not None:
            registered.add((signature.name, row.arity))
    requested = {(row.name, row.arity) for row in required}
    return registered & requested


def model_action_schema(
    state: DirectTamarinState,
    required_actions: Sequence[RequiredActionSpec],
) -> dict[str, Any]:
    """Return the current action schema with host-owned operations removed."""

    schema = direct_action_schema(state)
    registered = _registered_contract_names(state, required_actions)
    complete_contract = len(registered) == len(required_actions)
    variants = []
    for variant in schema.get("oneOf", []):
        kind = variant.get("properties", {}).get("kind", {}).get("const")
        if kind == "RequireAction":
            continue
        if kind == "Finish" and not complete_contract:
            continue
        variants.append(variant)
    recommendation = _recommended_operation(state, required_actions, variants)
    if recommendation:
        variants.sort(
            key=lambda variant: variant.get("properties", {}).get("kind", {}).get("const") != recommendation
        )
    schema["oneOf"] = variants
    schema["x-sylph-tr-host-owned-contract"] = [row.to_data() for row in required_actions]
    schema["x-sylph-tr-recommended-operation"] = recommendation
    schema["x-sylph-tr-schema-sha256"] = canonical_sha256(
        {key: value for key, value in schema.items() if key != "x-sylph-tr-schema-sha256"}
    )
    return schema


def _recommended_operation(
    state: DirectTamarinState,
    required_actions: Sequence[RequiredActionSpec],
    variants: Sequence[Mapping[str, Any]],
) -> str | None:
    allowed = {
        row.get("properties", {}).get("kind", {}).get("const")
        for row in variants
    }
    registered = _registered_contract_names(state, required_actions)
    if len(registered) < len(required_actions) and "DeclareFact" in allowed:
        return "DeclareFact"
    if state.draft_rule is None:
        if "Finish" in allowed:
            return "Finish"
        if "OpenRule" in allowed:
            return "OpenRule"
        return next((kind for kind in ("DeclareFact", "DeclareFunction") if kind in allowed), None)
    diagnostics = generate_dynamic_constraints(state).provisional_diagnostics
    diagnostic_codes = {str(row.get("code")) for row in diagnostics}
    if "direct.variable.unbound" in diagnostic_codes and "DeclareBinder" in allowed:
        return "DeclareBinder"
    if diagnostic_codes & {
        "direct.variable.missing_fresh_origin",
        "direct.variable.unconstructible",
    } and "AddPremise" in allowed:
        return "AddPremise"
    action_pairs = {
        (row.signature.name, row.signature.arity)
        for row in state.draft_rule.facts
        if row.position.value == "action"
    }
    if any((row.name, row.arity) not in action_pairs for row in required_actions):
        if "AddAction" in allowed:
            return "AddAction"
    if state.draft_rule.facts and "SealRule" in allowed:
        return "SealRule"
    return next(
        (kind for kind in ("DeclareBinder", "AddPremise", "AddAction", "AddConclusion", "SealRule") if kind in allowed),
        None,
    )


def _messages(
    *,
    requirement: str,
    required_actions: Sequence[RequiredActionSpec],
    state: DirectTamarinState,
    last_feedback: Mapping[str, Any] | None,
    response_schema: Mapping[str, Any],
    retrieval_context: Mapping[str, Any] | None = None,
) -> list[dict[str, str]]:
    constraints = generate_dynamic_constraints(state).to_data()
    draft = state.draft_rule
    compact_state = {
        "theory_name": state.theory_name,
        "revision": state.revision,
        "completed": state.completed,
        "declared_functions": [row.to_data() for row in state.functions],
        "declared_facts": [row.to_data() for row in state.fact_signatures],
        "sealed_rules": [
            {"rule_id": row.rule_id, "name": row.name}
            for row in state.sealed_rules
        ],
        "draft_rule": None
        if draft is None
        else {
            "rule_id": draft.rule_id,
            "name": draft.name,
            "binders": [row.to_data() for row in draft.binders],
            "facts": [row.to_data() for row in draft.facts],
        },
        "required_actions": [row.to_data() for row in state.required_actions],
        "open_obligations": list(state.open_obligations),
    }
    compact_constraints = {
        "allowed_operations": constraints["allowed_operations"],
        "blocking_obligations": constraints["blocking_obligations"],
        "provisional_diagnostics": constraints["provisional_diagnostics"],
        "finish_ready": constraints["finish_ready"],
    }
    context = {
        "natural_language_requirement": requirement,
        "host_owned_required_action_facts": [row.to_data() for row in required_actions],
        "current_state": compact_state,
        "current_constraints": compact_constraints,
        "last_rejection_feedback": last_feedback,
        "required_output_envelope": {
            "schema_version": DIRECT_ACTION_SCHEMA,
            "kind": "one allowed operation name",
            "parameters": "the exact parameter object required by that operation",
        },
        # DeepSeek installations without native json_schema decoding still
        # need the authoritative closed schema in prompt context.
        "required_output_json_schema": response_schema,
        "recommended_next_operation": response_schema.get(
            "x-sylph-tr-recommended-operation"
        ),
        "verifier_conditioned_retrieval": retrieval_context,
        "progress_policy": (
            "Prefer the recommended operation. Never redeclare an ID or name already present "
            "in current_state. After an accepted action, advance to the next construction stage. "
            "For a bounded event-contract rule, the safest arguments are distinct public_constant "
            "terms with exactly the declared fact arity. Do not use a variable unless its binder "
            "and producer premise already exist. Never propose SealRule while provisional "
            "diagnostics remain."
        ),
    }
    return [
        {
            "role": "system",
            "content": (
                "You construct one Tamarin AST action at a time. Return exactly one JSON "
                "object matching the supplied schema. Never emit Tamarin source or prose. "
                "Use only declared numeric IDs. The host owns the required-action contract. "
                "A rejected proposal leaves state unchanged, so correct only the reported issue."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(context, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
        },
    ]


def _contract_registration_action(
    state: DirectTamarinState,
    required_actions: Sequence[RequiredActionSpec],
    proposed_action: Mapping[str, Any],
) -> dict[str, Any] | None:
    if proposed_action.get("kind") != "DeclareFact":
        return None
    parameters = proposed_action.get("parameters")
    if not isinstance(parameters, Mapping):
        return None
    match = next(
        (
            row
            for row in required_actions
            if row.name == parameters.get("name") and row.arity == parameters.get("arity")
        ),
        None,
    )
    if match is None:
        return None
    fact_id = parameters.get("fact_id")
    signature = state.fact_by_id(fact_id) if isinstance(fact_id, int) else None
    if (
        signature is None
        or signature.kind is not FactKind.ORDINARY
        or signature.persistent
        or any(row.fact_id == signature.fact_id for row in state.required_actions)
    ):
        return None
    return _action("RequireAction", {"fact_id": signature.fact_id, "arity": match.arity})


def run_direct_generation(
    *,
    theory_name: str,
    natural_language_requirement: str,
    required_actions: Sequence[RequiredActionSpec | Mapping[str, Any]],
    model: DirectModel,
    engine: ProofBackedConstraintEngine,
    max_model_calls: int = 32,
    max_rejected_proposals: int = 8,
    cancelled: Callable[[], bool] | None = None,
    on_progress: Callable[[Mapping[str, Any]], None] | None = None,
    retriever: VerifierConditionedRag | None = None,
    retrieval_scope: RetrievalScope | Mapping[str, Any] | None = None,
    on_retrieval: Callable[[Mapping[str, Any]], None] | None = None,
) -> DirectGenerationResult:
    """Run a bounded generate/check/feedback loop and fail closed."""

    require_identifier(theory_name, path="theory_name")
    requirement = natural_language_requirement.strip()
    if not requirement:
        raise DirectGenerationError("natural_language_requirement must not be empty")
    if not 1 <= max_model_calls <= 256:
        raise DirectGenerationError("max_model_calls must be from 1 to 256")
    if not 0 <= max_rejected_proposals <= 256:
        raise DirectGenerationError("max_rejected_proposals must be from 0 to 256")
    contract = tuple(
        row
        if isinstance(row, RequiredActionSpec)
        else RequiredActionSpec(name=row.get("name"), arity=row.get("arity"))
        for row in required_actions
    )
    if not contract:
        raise DirectGenerationError("at least one host-owned required action is required")
    if len({(row.name, row.arity) for row in contract}) != len(contract):
        raise DirectGenerationError("required actions must be unique")

    state = new_direct_tamarin_state(theory_name)
    trace: list[dict[str, Any]] = []
    calls = accepted = rejected = lean_checks = 0
    last_feedback: Mapping[str, Any] | None = None
    scope = RetrievalScope.from_value(retrieval_scope)
    contract_sha256 = canonical_sha256({"natural_language_requirement": requirement,
                                      "required_actions": [row.to_data() for row in contract]})
    branch_id = theory_name

    def finish(status: str, error: str = "", rendered: dict[str, Any] | None = None) -> DirectGenerationResult:
        return DirectGenerationResult(
            status, state, tuple(trace), calls, accepted, rejected, lean_checks, error, rendered
        )

    def notify() -> None:
        if on_progress is not None:
            on_progress({
                "schema_version": "sylph-tr.direct-generation-progress/1.0",
                "status": "running",
                "state": state.to_data(),
                "trace": list(trace),
                "metrics": {
                    "model_calls": calls,
                    "accepted_proposals": accepted,
                    "rejected_proposals": rejected,
                    "lean_checks": lean_checks,
                    "retrieval_calls": sum(
                        row.get("event") == "model_proposal" and isinstance(row.get("retrieval"), Mapping)
                        for row in trace
                    ),
                    "retrieval_units": sum(
                        int(row.get("retrieval", {}).get("selected_unit_count", 0))
                        for row in trace
                        if isinstance(row.get("retrieval"), Mapping)
                    ),
                },
                "error": "",
                "rendered": None,
            })

    while calls < max_model_calls:
        from sylph_tr.execution.budget import check_execution_deadline
        check_execution_deadline()
        if cancelled is not None and cancelled():
            return finish("cancelled", "generation was cancelled")
        inspect_prefix = getattr(engine, "check_candidate_states", None)
        prefix = None
        if callable(inspect_prefix):
            prefix = inspect_prefix([state], contract_sha256=contract_sha256, branch_id=branch_id, cancelled=cancelled)
            if prefix["disposition"] != "continue":
                trace.append({"event": "prefix_certificate_check", "status": prefix["disposition"],
                              "state_before_sha256": state.state_sha256, "state_after_sha256": state.state_sha256,
                              "proof_boundary": {"lean_checked": prefix["kernel_invocations"] > 0,
                                                 "kernel_process_calls": prefix["kernel_process_calls"]},
                              "certificate_search_check": prefix})
            if prefix["disposition"] == "semantic_prune" and prefix["branch_prunable"] is True:
                return finish("failed", "independently checked stable error excludes this committed branch")
            if prefix["disposition"] == "stop":
                return finish("cancelled" if prefix.get("stop_reason") == "cancelled" else "failed",
                              "search stopped without semantic pruning: " + prefix.get("stop_reason", "kernel error"))
        schema = model_action_schema(state, contract)
        if not schema["oneOf"]:
            return finish("failed", "no model-visible action is legal in the current state")
        retrieval: Mapping[str, Any] | None = None
        if retriever is not None:
            constraints_for_retrieval = generate_dynamic_constraints(state).to_data()
            try:
                retrieval = retriever.retrieve_online_action(
                    requirement=requirement,
                    state=state,
                    constraints=constraints_for_retrieval,
                    last_feedback=last_feedback,
                    recommended_operation=schema.get("x-sylph-tr-recommended-operation"),
                    scope=scope,
                )
            except Exception as exc:
                return finish("failed", f"verifier-conditioned retrieval failed: {exc}")
            if on_retrieval is not None:
                on_retrieval(retrieval)
        calls += 1
        before = state
        try:
            proposal = model(
                _messages(
                    requirement=requirement,
                    required_actions=contract,
                    state=state,
                    last_feedback=last_feedback,
                    response_schema=schema,
                    retrieval_context=(retrieval or {}).get("prompt_context"),
                ),
                schema,
            )
        except Exception as exc:  # provider failures are terminal and fail closed
            return finish("failed", f"model call failed: {exc}")
        schema_report = validate_json_schema(proposal, schema)
        if not schema_report["passed"]:
            constraints = generate_dynamic_constraints(state).to_data()
            decision = {
                "status": DecisionStatus.PROPOSAL_REJECTED.value,
                "state": state.to_data(),
                "diagnostics": schema_report["violations"],
                "certificates": [],
                "reason": "proposal failed the host-owned dynamic JSON Schema",
                "constraints": constraints,
                "branch_prunable": False,
                "proof_boundary": {"lean_checked": False, "formal_theorems": {}},
            }
        else:
            try:
                decision = engine.check(state, proposal, **({"contract_sha256": contract_sha256, "branch_id": branch_id,
                    "cancelled": cancelled} if isinstance(engine, ProofBackedConstraintEngine) else {}))
            except Exception as exc:
                from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
                trace.append({"event": "kernel_stop", "status": "stop", "branch_prunable": False,
                              "stop_reason": getattr(exc, "status", type(exc).__name__), "diagnostic": str(exc),
                              "execution": getattr(exc, "execution", None) or {}})
                return finish("cancelled" if isinstance(exc, TaskCancelledError) else "failed", f"kernel check stopped without semantic pruning: {exc}")
        check_execution_deadline()
        lean_checked = bool(decision.get("proof_boundary", {}).get("lean_checked"))
        lean_checks += int(lean_checked)
        status = str(decision["status"])
        event = {
            "event": "model_proposal",
            "model_call": calls,
            "action": dict(proposal) if isinstance(proposal, Mapping) else proposal,
            "status": status,
            "reason": decision.get("reason", ""),
            "diagnostics": decision.get("diagnostics", []),
            "certificates": decision.get("certificates", []),
            "state_before_sha256": before.state_sha256,
            "state_after_sha256": decision["state"]["state_sha256"],
            "proof_boundary": decision.get("proof_boundary", {}),
            "constraints": decision.get("constraints", {}),
            "retrieval": retrieval,
            "prefix_certificate_check": prefix,
        }
        trace.append(event)
        if status == DecisionStatus.BRANCH_REJECTED.value:
            rejected += 1
            notify()
            return finish("failed", decision.get("reason", "stable branch rejection"))
        if status == DecisionStatus.PROPOSAL_REJECTED.value:
            rejected += 1
            last_feedback = {
                "reason": decision.get("reason", ""),
                "diagnostics": decision.get("diagnostics", []),
            }
            if rejected > max_rejected_proposals:
                notify()
                return finish("failed", "rejected-proposal budget exhausted")
            notify()
            continue

        state = DirectTamarinState.from_data(decision["state"])
        accepted += 1
        last_feedback = None
        registration = _contract_registration_action(state, contract, proposal)
        if registration is not None:
            system_before = state
            system_decision = engine.check(state, registration)
            if system_decision["status"] != DecisionStatus.ACCEPT.value:
                return finish("failed", "host contract registration was rejected")
            state = DirectTamarinState.from_data(system_decision["state"])
            trace.append(
                {
                    "event": "host_contract_registration",
                    "model_call": calls,
                    "action": registration,
                    "status": system_decision["status"],
                    "reason": "registered immutable host-owned action requirement",
                    "state_before_sha256": system_before.state_sha256,
                    "state_after_sha256": state.state_sha256,
                    "proof_boundary": system_decision.get("proof_boundary", {}),
                    "constraints": system_decision.get("constraints", {}),
                }
            )
        notify()
        if status == DecisionStatus.FINISH_READY.value:
            rendered = render_canonical_spthy(state).to_data()
            return finish("completed", rendered=rendered)

    return finish("failed", "model-call budget exhausted before Finish")


class ScriptedDirectModel:
    """Deterministic model substitute for tests and offline capability runs."""

    def __init__(self, proposals: Sequence[Mapping[str, Any]]) -> None:
        self._proposals = list(proposals)
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self,
        messages: Sequence[Mapping[str, str]],
        response_schema: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        self.calls.append({"messages": list(messages), "response_schema": dict(response_schema)})
        if not self._proposals:
            raise DirectGenerationError("scripted model exhausted")
        return self._proposals.pop(0)


__all__ = [
    "DirectGenerationError",
    "DirectGenerationResult",
    "DirectModel",
    "RequiredActionSpec",
    "ScriptedDirectModel",
    "model_action_schema",
    "run_direct_generation",
]
