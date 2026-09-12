"""Validated intermediate representation for two-stage Tamarin generation.

The IR is intentionally narrower than Tamarin.  It captures the protocol
objects that are most often silently changed by a one-shot code generator:
roles, ordered messages, action-fact signatures, witnesses, and the exact
mapping from user goals to lemmas.  Validation is deterministic and runs
before any Tamarin source is requested from an LLM.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any, Mapping

from sylph_tr.constraints import normalize_verifier_constraints

ALLOWED_BUILTINS = frozenset(
    {
        "asymmetric-encryption",
        "bilinear-pairing",
        "diffie-hellman",
        "hashing",
        "locations-report",
        "multiset",
        "natural-numbers",
        "reliable-channel",
        "revealing-signing",
        "signing",
        "symmetric-encryption",
        "xor",
    }
)
PROPERTY_KINDS = frozenset(
    {
        "reachability",
        "secrecy",
        "authentication",
        "agreement",
        "injective-agreement",
        "custom",
    }
)
IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
ACTION_IDENTIFIER = re.compile(r"^[A-Z][A-Za-z0-9_]*$")


def _canonical_hash(value: Any) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def protocol_ir_contract(input_packet: Mapping[str, Any]) -> dict[str, Any]:
    """Return the exact JSON contract supplied to the interpretation stage."""

    goals = input_packet.get("security_goals", [])
    exact_goals = [item for item in goals if isinstance(item, str)] if isinstance(goals, list) else []
    return {
        "schema_version": "1.0",
        "theory_name": "Tamarin identifier",
        "roles": [{"name": "Alice", "kind": "honest-role"}],
        "builtins": sorted(ALLOWED_BUILTINS),
        "functions": [{"name": "optional_function", "arity": 1, "private": False}],
        "action_facts": [
            {"name": "Send", "arity": 2, "parameters": ["actor", "message"]}
        ],
        "state_facts": [
            {
                "name": "AliceState",
                "arity": 2,
                "parameters": ["alice", "nonce"],
                "persistent": False,
                "initially_available": False,
            }
        ],
        "messages": [
            {
                "message_id": "message_1",
                "step": 1,
                "sender": "Alice",
                "receiver": "Bob",
                "payload": "symbolic message expression in prose",
                "message_term": {
                    "kind": "tuple",
                    "items": [
                        {"kind": "variable", "name": "Alice", "sort": "public"},
                        {"kind": "variable", "name": "nonce", "sort": "message"},
                    ],
                },
                "fresh": ["nonce"],
                "reads": ["long-term key"],
                "input_state": [],
                "output_state": ["AliceState"],
                "action": "Send",
            }
        ],
        "variable_provenance": {
            "nonce": {
                "sort": "fresh",
                "role": "Alice",
                "introduced_at": "step_1",
                "origin": "fresh",
            }
        },
        "compromises": [
            {"name": "RevealLongTermKey", "target": "role", "action": "RevealKey"}
        ],
        "security_properties": [
            {
                "goal": "one exact input security goal",
                "lemma": "lemma_identifier",
                "kind": "reachability|secrecy|authentication|agreement|injective-agreement|custom",
                "trigger_action": "ActionFactName",
                "peer_action": "optional ActionFactName",
            }
        ],
        "parameter_classes": ["honest-default"],
        "witness_lemma_map": {"honest-default": "executable"},
        "honest_trace_actions": ["Send"],
        "goal_lemma_map": [
            {"goal": goal, "lemma": "unique_lemma_identifier"} for goal in exact_goals
        ],
        "assumptions": ["explicit modeling assumption"],
        "invariants": [
            "message steps are contiguous and start at one",
            "all action names are declared with fixed arity",
            "goal strings are copied exactly from the input packet",
        ],
    }


def validate_protocol_ir(
    raw: Any,
    input_packet: Mapping[str, Any],
) -> dict[str, Any]:
    """Validate and hash a Protocol IR without silently repairing it."""

    violations: list[dict[str, Any]] = []

    def reject(code: str, path: str, message: str, **facts: Any) -> None:
        violations.append(
            {"code": code, "path": path, "message": message, "facts": facts}
        )

    if not isinstance(raw, Mapping):
        reject("ir.object", "$", "protocol_ir must be a JSON object")
        ir: Mapping[str, Any] = {}
    else:
        ir = raw

    if ir.get("schema_version") != "1.0":
        reject("ir.schema_version", "schema_version", "schema_version must equal 1.0")

    theory_name = ir.get("theory_name")
    if not isinstance(theory_name, str) or not IDENTIFIER.fullmatch(theory_name):
        reject("ir.theory_name", "theory_name", "theory_name must be a Tamarin identifier")

    roles = ir.get("roles")
    role_names: list[str] = []
    if not isinstance(roles, list) or not roles:
        reject("ir.roles", "roles", "roles must be a non-empty list")
    else:
        for index, role in enumerate(roles):
            name = role.get("name") if isinstance(role, Mapping) else None
            if not isinstance(name, str) or not IDENTIFIER.fullmatch(name):
                reject("ir.role", f"roles[{index}].name", "role name must be an identifier")
            else:
                role_names.append(name)
        duplicates = sorted(name for name, count in Counter(role_names).items() if count > 1)
        if duplicates:
            reject("ir.role_duplicate", "roles", "role names must be unique", duplicates=duplicates)

    builtins = ir.get("builtins")
    if not isinstance(builtins, list) or any(not isinstance(item, str) for item in builtins):
        reject("ir.builtins", "builtins", "builtins must be a string list")
    else:
        unsupported = sorted(set(builtins) - ALLOWED_BUILTINS)
        if unsupported:
            reject(
                "ir.builtin_unsupported",
                "builtins",
                "IR contains unsupported Tamarin builtins",
                unsupported=unsupported,
            )
        if len(builtins) != len(set(builtins)):
            reject("ir.builtin_duplicate", "builtins", "builtins must be unique")

    functions = ir.get("functions", [])
    if not isinstance(functions, list):
        reject("ir.functions", "functions", "functions must be a list")
    else:
        function_names: list[str] = []
        for index, function in enumerate(functions):
            if not isinstance(function, Mapping):
                reject("ir.function", f"functions[{index}]", "function must be an object")
                continue
            name, arity = function.get("name"), function.get("arity")
            if not isinstance(name, str) or not IDENTIFIER.fullmatch(name):
                reject("ir.function_name", f"functions[{index}].name", "invalid function name")
            else:
                function_names.append(name)
            if isinstance(arity, bool) or not isinstance(arity, int) or not 0 <= arity <= 16:
                reject("ir.function_arity", f"functions[{index}].arity", "arity must be 0..16")
            if not isinstance(function.get("private", False), bool):
                reject("ir.function_private", f"functions[{index}].private", "private must be boolean")
        duplicates = sorted(name for name, count in Counter(function_names).items() if count > 1)
        if duplicates:
            reject("ir.function_duplicate", "functions", "function names must be unique", duplicates=duplicates)

    action_facts = ir.get("action_facts")
    action_arities: dict[str, int] = {}
    if not isinstance(action_facts, list) or not action_facts:
        reject("ir.action_facts", "action_facts", "action_facts must be a non-empty list")
    else:
        for index, fact in enumerate(action_facts):
            if not isinstance(fact, Mapping):
                reject("ir.action_fact", f"action_facts[{index}]", "action fact must be an object")
                continue
            name, arity, parameters = fact.get("name"), fact.get("arity"), fact.get("parameters")
            if not isinstance(name, str) or not ACTION_IDENTIFIER.fullmatch(name):
                reject("ir.action_name", f"action_facts[{index}].name", "action names must start uppercase")
                continue
            if name in action_arities:
                reject("ir.action_duplicate", f"action_facts[{index}].name", "action fact names must be unique", name=name)
            if isinstance(arity, bool) or not isinstance(arity, int) or not 0 <= arity <= 16:
                reject("ir.action_arity", f"action_facts[{index}].arity", "arity must be 0..16")
                continue
            action_arities[name] = arity
            if not isinstance(parameters, list) or len(parameters) != arity or any(
                not isinstance(item, str) or not item for item in parameters
            ):
                reject(
                    "ir.action_parameters",
                    f"action_facts[{index}].parameters",
                    "parameters must be a non-empty string list matching arity",
                    arity=arity,
                )

    state_facts = ir.get("state_facts", [])
    state_fact_arities: dict[str, int] = {}
    state_fact_persistence: dict[str, bool] = {}
    state_fact_initial: dict[str, bool] = {}
    if not isinstance(state_facts, list):
        reject("ir.state_facts", "state_facts", "state_facts must be a list")
    else:
        for index, fact in enumerate(state_facts):
            if not isinstance(fact, Mapping):
                reject("ir.state_fact", f"state_facts[{index}]", "state fact must be an object")
                continue
            name, arity, parameters = fact.get("name"), fact.get("arity"), fact.get("parameters")
            if not isinstance(name, str) or not ACTION_IDENTIFIER.fullmatch(name):
                reject("ir.state_fact_name", f"state_facts[{index}].name", "state fact names must start uppercase")
                continue
            if name in state_fact_arities or name in action_arities:
                reject(
                    "ir.state_fact_duplicate",
                    f"state_facts[{index}].name",
                    "state fact names must be unique and distinct from action facts",
                    name=name,
                )
            if isinstance(arity, bool) or not isinstance(arity, int) or not 0 <= arity <= 16:
                reject("ir.state_fact_arity", f"state_facts[{index}].arity", "arity must be 0..16")
                continue
            state_fact_arities[name] = arity
            if not isinstance(parameters, list) or len(parameters) != arity or any(
                not isinstance(item, str) or not item for item in parameters
            ):
                reject(
                    "ir.state_fact_parameters",
                    f"state_facts[{index}].parameters",
                    "parameters must match state fact arity",
                    arity=arity,
                )
            persistent = fact.get("persistent", False)
            initially_available = fact.get("initially_available", False)
            if not isinstance(persistent, bool):
                reject("ir.state_fact_persistent", f"state_facts[{index}].persistent", "persistent must be boolean")
            else:
                state_fact_persistence[name] = persistent
            if not isinstance(initially_available, bool):
                reject(
                    "ir.state_fact_initial",
                    f"state_facts[{index}].initially_available",
                    "initially_available must be boolean",
                )
            else:
                state_fact_initial[name] = initially_available

    messages = ir.get("messages")
    message_actions: list[str] = []
    if not isinstance(messages, list) or not messages:
        reject("ir.messages", "messages", "messages must be a non-empty list")
    else:
        observed_steps: list[int] = []
        state_producers: dict[str, list[int]] = {name: [] for name in state_fact_arities}
        state_consumers: dict[str, list[int]] = {name: [] for name in state_fact_arities}
        for index, message in enumerate(messages):
            if not isinstance(message, Mapping):
                reject("ir.message", f"messages[{index}]", "message must be an object")
                continue
            step = message.get("step")
            if isinstance(step, bool) or not isinstance(step, int):
                reject("ir.message_step", f"messages[{index}].step", "step must be an integer")
            else:
                observed_steps.append(step)
            for field in ("sender", "receiver"):
                value = message.get(field)
                if not isinstance(value, str) or value not in role_names:
                    reject(
                        "ir.message_role",
                        f"messages[{index}].{field}",
                        "message endpoint must name a declared role",
                        observed=value,
                    )
            if not isinstance(message.get("payload"), str) or not message.get("payload", "").strip():
                reject("ir.message_payload", f"messages[{index}].payload", "payload must be non-empty")
            message_id = message.get("message_id")
            if message_id is not None and (
                not isinstance(message_id, str) or not IDENTIFIER.fullmatch(message_id)
            ):
                reject("ir.message_id", f"messages[{index}].message_id", "message_id must be an identifier")
            if "message_term" in message:
                message_term = message.get("message_term")
                if not isinstance(message_term, (str, Mapping, list)):
                    reject("ir.message_term", f"messages[{index}].message_term", "message_term must be a typed term object, list, or scalar term")
                elif isinstance(message_term, str) and not message_term.strip():
                    reject("ir.message_term", f"messages[{index}].message_term", "message_term cannot be empty")
            for field in ("fresh", "reads"):
                values = message.get(field, [])
                if not isinstance(values, list) or any(not isinstance(item, str) or not item for item in values):
                    reject("ir.message_values", f"messages[{index}].{field}", f"{field} must be a string list")
            for field, lifecycle in (
                ("input_state", state_consumers),
                ("output_state", state_producers),
            ):
                values = message.get(field, [])
                if not isinstance(values, list) or any(not isinstance(item, str) for item in values):
                    reject("ir.message_state", f"messages[{index}].{field}", f"{field} must be a string list")
                    continue
                unknown = sorted(set(values) - set(state_fact_arities))
                if unknown:
                    reject(
                        "ir.message_state_unknown",
                        f"messages[{index}].{field}",
                        "message state references must be declared",
                        unknown=unknown,
                    )
                if isinstance(step, int):
                    for name in values:
                        if name in lifecycle:
                            lifecycle[name].append(step)
            action = message.get("action")
            if not isinstance(action, str) or action not in action_arities:
                reject(
                    "ir.message_action",
                    f"messages[{index}].action",
                    "message action must name a declared action fact",
                    observed=action,
                )
            else:
                message_actions.append(action)
        expected_steps = list(range(1, len(messages) + 1))
        if observed_steps != expected_steps:
            reject(
                "ir.message_order",
                "messages[*].step",
                "message steps must be ordered, contiguous, and start at one",
                expected=expected_steps,
                observed=observed_steps,
            )
        for name in state_fact_arities:
            producers = state_producers[name]
            consumers = state_consumers[name]
            if not producers and not consumers and not state_fact_initial.get(name, False):
                reject(
                    "ir.state_fact_unused",
                    "state_facts",
                    "non-initial state facts must occur in a message transition",
                    state_fact=name,
                )
            for consumer in consumers:
                if not state_fact_initial.get(name, False) and not any(
                    producer < consumer for producer in producers
                ):
                    reject(
                        "ir.state_fact_unproducible",
                        "messages[*].input_state",
                        "a consumed state fact must be initial or produced by an earlier step",
                        state_fact=name,
                        consumer_step=consumer,
                        producer_steps=producers,
                    )

    provenance = ir.get("variable_provenance", {})
    if not isinstance(provenance, (Mapping, list)):
        reject("ir.variable_provenance", "variable_provenance", "variable_provenance must be an object or list")
    else:
        rows = (
            [(key, value) for key, value in provenance.items()]
            if isinstance(provenance, Mapping)
            else [
                (value.get("variable"), value)
                for value in provenance if isinstance(value, Mapping)
            ]
        )
        allowed_origins = {"fresh", "network", "linear_state", "persistent_fact", "public", "term_derived"}
        declared_ids = {
            str(row.get("message_id") or f"message_{index + 1}")
            for index, row in enumerate(messages or []) if isinstance(row, Mapping)
        } if isinstance(messages, list) else set()
        for key, value in rows:
            path = f"variable_provenance.{key}"
            if not isinstance(key, str) or not key or not isinstance(value, Mapping):
                reject("ir.variable_provenance.entry", path, "provenance entry needs a variable and object value")
                continue
            if value.get("origin") not in allowed_origins:
                reject("ir.variable_provenance.origin", path + ".origin", "unsupported variable origin", observed=value.get("origin"))
            role = value.get("role")
            if role is not None and role not in role_names:
                reject("ir.variable_provenance.role", path + ".role", "provenance role must be declared", observed=role)
            fact = value.get("fact")
            if fact is not None and fact not in state_fact_arities:
                reject("ir.variable_provenance.fact", path + ".fact", "provenance fact must be declared", observed=fact)
            message_id = value.get("message_id")
            if message_id is not None and message_id not in declared_ids:
                reject("ir.variable_provenance.message", path + ".message_id", "provenance message_id must be declared", observed=message_id)

    honest_actions = ir.get("honest_trace_actions")
    honest_action_names: list[str] = []
    if not isinstance(honest_actions, list) or not honest_actions:
        reject("ir.honest_actions", "honest_trace_actions", "honest_trace_actions must be non-empty")
    else:
        honest_action_names = [item for item in honest_actions if isinstance(item, str)]
        invalid = [item for item in honest_actions if not isinstance(item, str) or item not in action_arities]
        if invalid:
            reject("ir.honest_action_unknown", "honest_trace_actions", "honest actions must be declared", invalid=invalid)
        if len(honest_action_names) != len(set(honest_action_names)):
            reject("ir.honest_action_duplicate", "honest_trace_actions", "honest actions must be unique")
        missing_message_actions = sorted(set(message_actions) - set(honest_action_names))
        actions_without_transition = sorted(set(honest_action_names) - set(message_actions))
        if missing_message_actions or actions_without_transition:
            reject(
                "ir.message_action_coverage",
                "honest_trace_actions",
                "honest trace actions and ordered transition actions must cover each other",
                missing=missing_message_actions,
                actions_without_transition=actions_without_transition,
            )

    classes = ir.get("parameter_classes")
    parameter_classes: list[str] = []
    if not isinstance(classes, list) or not classes or any(not isinstance(item, str) or not item for item in classes):
        reject("ir.parameter_classes", "parameter_classes", "parameter_classes must be non-empty strings")
    else:
        parameter_classes = list(classes)
        if len(parameter_classes) != len(set(parameter_classes)):
            reject("ir.parameter_class_duplicate", "parameter_classes", "parameter classes must be unique")

    witness_map = ir.get("witness_lemma_map")
    if not isinstance(witness_map, Mapping):
        reject("ir.witness_map", "witness_lemma_map", "witness_lemma_map must be an object")
    else:
        missing = sorted(set(parameter_classes) - set(witness_map))
        extra = sorted(set(witness_map) - set(parameter_classes))
        invalid = {
            key: value
            for key, value in witness_map.items()
            if not isinstance(value, str) or not IDENTIFIER.fullmatch(value)
        }
        if missing or extra or invalid:
            reject(
                "ir.witness_totality",
                "witness_lemma_map",
                "witness map must exactly and validly cover parameter classes",
                missing=missing,
                extra=extra,
                invalid=invalid,
            )

    goals_raw = input_packet.get("security_goals", [])
    exact_goals = [item for item in goals_raw if isinstance(item, str)] if isinstance(goals_raw, list) else []
    goal_map = ir.get("goal_lemma_map")
    mapped_goals: list[str] = []
    mapped_lemmas: list[str] = []
    if not isinstance(goal_map, list):
        reject("ir.goal_map", "goal_lemma_map", "goal_lemma_map must be a list")
    else:
        for index, mapping in enumerate(goal_map):
            if not isinstance(mapping, Mapping):
                reject("ir.goal_mapping", f"goal_lemma_map[{index}]", "goal mapping must be an object")
                continue
            goal, lemma = mapping.get("goal"), mapping.get("lemma")
            if not isinstance(goal, str) or not isinstance(lemma, str) or not IDENTIFIER.fullmatch(lemma):
                reject("ir.goal_mapping", f"goal_lemma_map[{index}]", "goal and lemma must be valid strings")
                continue
            mapped_goals.append(goal)
            mapped_lemmas.append(lemma)
        if Counter(mapped_goals) != Counter(exact_goals):
            reject(
                "ir.goal_bijection",
                "goal_lemma_map",
                "goal map must contain every exact input goal once",
                expected=exact_goals,
                observed=mapped_goals,
            )
        duplicates = sorted(name for name, count in Counter(mapped_lemmas).items() if count > 1)
        if duplicates:
            reject("ir.lemma_duplicate", "goal_lemma_map", "each goal needs a unique lemma", duplicates=duplicates)

    properties = ir.get("security_properties")
    property_goals: list[str] = []
    if not isinstance(properties, list) or not properties:
        reject("ir.security_properties", "security_properties", "security_properties must be non-empty")
    else:
        for index, prop in enumerate(properties):
            if not isinstance(prop, Mapping):
                reject("ir.security_property", f"security_properties[{index}]", "property must be an object")
                continue
            goal, lemma, kind = prop.get("goal"), prop.get("lemma"), prop.get("kind")
            if isinstance(goal, str):
                property_goals.append(goal)
            if not isinstance(lemma, str) or not IDENTIFIER.fullmatch(lemma):
                reject("ir.property_lemma", f"security_properties[{index}].lemma", "invalid lemma identifier")
            if kind not in PROPERTY_KINDS:
                reject("ir.property_kind", f"security_properties[{index}].kind", "unsupported property kind", observed=kind)
            for field in ("trigger_action", "peer_action"):
                value = prop.get(field)
                if value is not None and (not isinstance(value, str) or value not in action_arities):
                    reject(
                        "ir.property_action",
                        f"security_properties[{index}].{field}",
                        "property actions must be declared action facts",
                        observed=value,
                    )
        if Counter(property_goals) != Counter(exact_goals):
            reject(
                "ir.property_goal_bijection",
                "security_properties",
                "security properties must cover every exact input goal once",
                expected=exact_goals,
                observed=property_goals,
            )

    compromises = ir.get("compromises", [])
    if not isinstance(compromises, list):
        reject("ir.compromises", "compromises", "compromises must be a list")
    else:
        for index, compromise in enumerate(compromises):
            if not isinstance(compromise, Mapping):
                reject("ir.compromise", f"compromises[{index}]", "compromise must be an object")
                continue
            action = compromise.get("action")
            if not isinstance(action, str) or action not in action_arities:
                reject(
                    "ir.compromise_action",
                    f"compromises[{index}].action",
                    "compromise action must be declared",
                    observed=action,
                )

    violations = normalize_verifier_constraints(
        violations, source="protocol_ir", phase="static_validation"
    )
    normalized = json.loads(json.dumps(dict(ir), ensure_ascii=False)) if isinstance(raw, Mapping) else {}
    return {
        "schema_version": "1.0",
        "passed": not violations,
        "checked_constraints": [
            "theory_and_roles",
            "supported_builtins_and_functions",
            "fixed_action_fact_arities",
            "state_fact_symbol_table_and_lifecycle",
            "contiguous_message_flow",
            "message_role_and_action_binding",
            "honest_trace_coverage",
            "parameter_witness_totality",
            "exact_goal_bijection",
            "property_action_binding",
            "compromise_action_binding",
        ],
        "violations": violations,
        "protocol_ir": normalized,
        "protocol_ir_sha256": _canonical_hash(normalized),
        "input_packet_sha256": _canonical_hash(dict(input_packet)),
    }
