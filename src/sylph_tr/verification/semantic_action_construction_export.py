"""Export finite construction-state witnesses from real elaborator observations.

This opt-in development adapter is not a production acceptance gate. It checks
the scope/evidence/state projection, not Python refinement or protocol security.
Static type, role, exact-key, content-binding and scheduling checks remain in
the real elaborator. Unsupported operations and unobserved failures are explicit.
"""
from __future__ import annotations

from copy import deepcopy
import json
from typing import Any, Mapping

from sylph_tr.compiler.semantic_action_elaboration import elaborate_semantic_action_plan
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.generation.planning.semantic_action_types import SemanticActionError
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment


SUPPORTED_OPERATIONS = frozenset({
    "fresh_value", "receive_message", "send_message", "build_transcript",
    "bind_identity", "bind_context", "sign_registered", "verify_registered_signature",
    "create_state", "consume_state", "read_persistent_state", "emit_running",
    "emit_commit", "terminate",
})

# Only failures represented by the finite state projection can be compared.
# E.g. key ownership is deliberately not reduced to a synthetic Lean failure.
PROJECTED_DIAGNOSTICS = frozenset({
    "event.commit_before_verification", "scope.duplicate_binding", "scope.unbound_value",
    "knowledge.message_not_sent", "scope.receive_fresh_conflict",
    "lifecycle.after_terminate", "lifecycle.state_already_exists",
    "capability.unverified_state_write", "lifecycle.same_transition_linear_state",
    "lifecycle.state_unavailable", "lifecycle.linear_read", "lifecycle.persistent_consume",
    "lifecycle.terminal_state_output",
})


def _string(value: str) -> str:
    # Identifiers have already passed the host's closed ASCII identifier grammar.
    return json.dumps(value, ensure_ascii=True)


def _list(values) -> str:
    return "[" + ", ".join(_string(x) for x in values) + "]"


def _action(operation: Mapping[str, Any], env) -> str:
    kind = operation["kind"]
    if kind == "fresh_value":
        return f".fresh {_string(operation['value_ref'])}"
    if kind in {"receive_message", "send_message"}:
        message = operation["message_id"]
        constructor = "receive" if kind == "receive_message" else "send"
        return f".{constructor} {_string(message)} {_list(env.messages[message]['fields'])}"
    if kind in {"build_transcript", "bind_identity", "bind_context"}:
        inputs = operation["components"] if kind == "build_transcript" else [
            operation["transcript_ref"],
            operation["identity_ref" if kind == "bind_identity" else "context_ref"],
        ]
        return f".construct {_string(operation['output_ref'])} {_list(inputs)}"
    if kind == "sign_registered":
        return f".sign {_string(operation['output_ref'])} {_string(operation['message_ref'])}"
    if kind == "verify_registered_signature":
        inputs = [operation["message_ref"], operation["signature_ref"]]
        if "public_key_ref" in operation:
            inputs.append(operation["public_key_ref"])
        return f".verify {_string(operation['output_ref'])} {_list(inputs)}"
    if kind in {"create_state", "consume_state", "read_persistent_state"}:
        state_id = operation["state_id"]
        state = env.states[state_id]
        evidence = [x for x in state["fields"] if env.values[x].kind == "Verified"]
        arguments = f"{_string(state_id)} {_list(state['fields'])} {_list(evidence)}"
        persistent = str(state["persistent"]).lower()
        if kind == "create_state":
            return f".create {arguments} {str(state['initial']).lower()} {persistent}"
        constructor = "consume" if kind == "consume_state" else "read"
        return f".{constructor} {arguments} {persistent}"
    if kind in {"emit_running", "emit_commit"}:
        event = env.events[operation["event_id"]]
        return f".emit {_list(event['arguments'])} {_list(event['guard_verified'])}"
    if kind == "terminate":
        return ".terminate"
    raise ValueError(f"unsupported operation: {kind}")


def export_construction_trace(
    raw_plan: Mapping[str, Any], environment: Mapping[str, Any]
) -> dict[str, Any]:
    """Produce a Lean witness without running Lean, Tamarin, or a model provider.

    Python observations supply expected values, never the Lean successor state.
    The generated program executes the entire action prefix from one initial
    state, including role-local resets, and checks its projections at each step.
    """
    env = validate_requirement_environment(environment)
    plan = deepcopy(raw_plan)
    operation_by_hash = {}
    for step in plan["steps"]:
        for op in step["operations"]:
            if op.get("kind") not in SUPPORTED_OPERATIONS:
                raise ValueError(f"unsupported operation: {op.get('kind')}")
            operation_by_hash[canonical_sha256(op)] = op
    observations: list[dict[str, Any]] = []
    diagnostic = None
    typed_ir = None
    try:
        typed_ir = elaborate_semantic_action_plan(plan, env, _observations=observations)
    except SemanticActionError as error:
        diagnostic = error.to_data()
        if error.code not in PROJECTED_DIAGNOSTICS:
            raise ValueError(f"unsupported diagnostic in finite projection: {error.code}") from error
        if not observations or observations[-1]["checked"]:
            raise ValueError(
                f"unsupported preflight or final-check rejection: {error.code}"
            ) from error
    for observation in observations:
        operation = operation_by_hash.get(observation["operation_sha256"])
        if operation is None:
            raise ValueError("unsupported scheduler-introduced operation")
        observation["operation"] = deepcopy(operation)

    source_hash = canonical_sha256(raw_plan)
    environment_hash = canonical_sha256(env.normalized)
    lines = [
        "import SylphTRFormal.SemanticActionConstruction",
        "open SylphTRFormal.SemanticActionConstruction",
        "set_option maxRecDepth 4096",
        "set_option maxHeartbeats 2000000",
        f"-- Input plan SHA-256: {source_hash}",
        f"-- Normalized environment SHA-256: {environment_hash}",
        "-- Finite construction projection only. No compiler refinement or security certificate.",
        "private def sameMembers (left right : List String) : Bool :=",
        "  left.all right.contains && right.all left.contains",
        "private def observationMatches (result : Except String Config)",
        "    (scope verified available : List String) : Bool :=",
        "  match result with",
        "  | .error _ => false",
        "  | .ok s => sameMembers s.scope scope && sameMembers s.verified verified &&",
        "      sameMembers s.available available",
        "private def hasDiagnostic (result : Except String Config) (expected : String) : Bool :=",
        "  match result with | .error d => d == expected | .ok _ => false",
        "private def finishPasses (result : Except String Config) (linearStates : List String) : Bool :=",
        "  match result.bind (finish linearStates) with | .ok _ => true | .error _ => false",
        "def state0 : Except String Config := .ok { available := "
        + _list(sorted(x for x, row in env.states.items() if row["initial"])) + " }",
    ]
    state_index = 0
    previous_step = None

    def advance(action: str) -> None:
        nonlocal state_index
        next_index = state_index + 1
        lines.append(
            f"def state{next_index} : Except String Config := "
            f"state{state_index}.bind (fun s => runAction s ({action}))"
        )
        state_index = next_index

    def check(observation, prefix):
        args = [observation[f"{prefix}_scope"], observation[f"{prefix}_verified"],
                sorted(x for x, yes in observation[f"{prefix}_states"].items() if yes)]
        lines.append(
            f"example : observationMatches state{state_index} "
            + " ".join(_list(x) for x in args) + " = true := by decide"
        )

    for index, observation in enumerate(observations):
        step = observation["step_id"]
        if step != previous_step:
            initial = sorted(set(env.public_values) | set(env.initial_values[observation["role"]]))
            advance(f".enter {_list(initial)}")
            previous_step = step
        lines.append(f"-- Operation {index}: {step}/{observation['operation']['kind']}")
        check(observation, "before")
        advance(_action(observation["operation"], env))
        if observation["checked"]:
            check(observation, "after")
        else:
            lines.append(
                f"example : hasDiagnostic state{state_index} {_string(diagnostic['code'])} = true := by decide"
            )
    model_hash = None
    model_source = None
    compilation_diagnostic = None
    if diagnostic is None:
        linear_states = sorted(x for x, row in env.states.items() if not row["persistent"])
        lines.append(
            f"example : finishPasses state{state_index} {_list(linear_states)} = true := by decide"
        )
        # Elaboration success is distinct from downstream DSL compilation.
        try:
            compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
            model_hash, model_source = compiled["model_sha256"], compiled["model_spthy"]
        except ValueError as error:
            compilation_diagnostic = str(error)
    lean_source = "\n".join(lines) + "\n"
    return {
        "schema_version": "sylph-tr.semantic-action-construction-witness/1.0",
        "status": "exported_unchecked",
        "python_outcome": "accepted" if diagnostic is None else "rejected",
        "source_plan_sha256": source_hash,
        "requirement_sha256": environment_hash,
        "typed_action_ir_sha256": typed_ir.get("typed_action_ir_sha256") if typed_ir else None,
        "operation_count": len(observations),
        "observations": observations,
        "diagnostic": diagnostic,
        "compilation_diagnostic": compilation_diagnostic,
        "model_sha256": model_hash,
        "model_spthy": model_source,
        "lean_source": lean_source,
        "lean_source_sha256": text_sha256(lean_source),
        "lean_executed": False,
        "full_refinement_proved": False,
        "certification_unlocked": False,
        "excluded": [
            "universal Python implementation refinement",
            "type/role/key/content dependency checks in the full host",
            "scheduler correctness and arbitrary full-plan rejection equivalence",
            "Tamarin operational semantics and cryptographic security",
            "natural-language adequacy and repair correctness",
        ],
    }
