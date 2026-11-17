"""Deterministic elaboration from Protocol DSL sketches to scoped typed IR.

The model-facing Protocol DSL still uses readable symbolic names.  This module
turns those names into rule-local, non-forgeable references and records the
origin of every value used by a send, state update, or action event.  It also
performs a deliberately conservative knowledge check before Tamarin is ever
invoked.

The checker is sound-by-rejection for the supported constructor fragment.  It
does not attempt to duplicate Tamarin's equational reasoning: opaque received
constructors (hashes, MACs, and DH shares) cannot introduce hidden variables,
while encrypted payloads can be opened only when the transition explicitly
requires the corresponding decryption key.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Iterable, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.compiler.typed_term_walk import walk_terms


SCOPED_PROTOCOL_IR_VERSION = "sylph-tr.scoped-protocol-ir/1.0"
LOCAL_DERIVABILITY_VERSION = "sylph-tr.local-derivability/1.0"


def _walk_terms(value: Any, path: str) -> Iterable[tuple[str, Mapping[str, Any]]]:
    # Fact/state envelopes contain argument terms, not term constructors.
    if not isinstance(value, Mapping):
        return
    if "kind" not in value and ("state" in value or "name" in value):
        for index, child in enumerate(value.get("arguments", [])):
            yield from walk_terms(child, f"{path}.arguments[{index}]", strict=True)
    else:
        yield from walk_terms(value, path, strict=True)


def _variables(value: Any, path: str) -> list[tuple[str, str | None, str]]:
    rows: list[tuple[str, str | None, str]] = []
    if isinstance(value, list):
        for index, child in enumerate(value):
            rows.extend(_variables(child, f"{path}[{index}]"))
        return rows
    for term_path, term in _walk_terms(value, path):
        if term.get("kind") == "variable" and isinstance(term.get("name"), str):
            claimed = term.get("type")
            rows.append(
                (
                    str(term["name"]),
                    str(claimed) if isinstance(claimed, str) else None,
                    term_path,
                )
            )
    return rows


def _key_ids(value: Any) -> set[str]:
    return {
        str(term["key_id"])
        for _, term in _walk_terms(value, "term")
        if term.get("kind") in {
            "public_key",
            "long_term_private_key",
            "shared_key",
        }
        and isinstance(term.get("key_id"), str)
    }


def _secret_key_ids(value: Any) -> set[str]:
    """Keys that must be held, excluding public verification/encryption keys."""

    return {
        str(term["key_id"])
        for _, term in _walk_terms(value, "term")
        if term.get("kind") in {"long_term_private_key", "shared_key"}
        and isinstance(term.get("key_id"), str)
    }


def _violation(
    code: str,
    path: str,
    message: str,
    **facts: Any,
) -> dict[str, Any]:
    return {
        "code": code,
        "category": "derivability",
        "severity": "error",
        "phase": "scoped_ir_elaboration",
        "source": "scoped_protocol_ir",
        "target": path,
        "message": message,
        "facts": facts,
    }


def _receive_bindings(
    value: Any,
    *,
    path: str,
    already_bound: set[str],
    available_keys: set[str],
    opaque: bool = False,
) -> tuple[list[tuple[str, str | None, str]], list[tuple[str, str]]]:
    """Collect readable leaves before checking opaque sibling comparisons.

    Tuple order is not execution order. The first pass never learns an unknown
    variable from an opaque constructor; only that independently readable set
    can discharge the second pass's hidden-variable obligations. Keys remain
    rule-local and unchanged, so no hash/signature inversion is introduced.
    """
    readable, _ = _receive_bindings_pass(value, path=path, already_bound=already_bound,
        available_keys=available_keys, opaque=opaque)
    return _receive_bindings_pass(value, path=path,
        already_bound=already_bound | {row[0] for row in readable},
        available_keys=available_keys, opaque=opaque)


def _receive_bindings_pass(
    value: Any,
    *,
    path: str,
    already_bound: set[str],
    available_keys: set[str],
    opaque: bool = False,
) -> tuple[list[tuple[str, str | None, str]], list[tuple[str, str]]]:
    """Return newly readable variables and hidden pattern-match attempts."""

    if not isinstance(value, Mapping):
        return [], []
    kind = value.get("kind")
    if kind == "variable":
        name = value.get("name")
        if not isinstance(name, str):
            return [], []
        claimed = value.get("type")
        if opaque and name not in already_bound:
            return [], [(name, path)]
        return [
            (
                name,
                str(claimed) if isinstance(claimed, str) else None,
                path,
            )
        ], []
    if kind in {
        "agent",
        "public_constant",
        "public_key",
        "long_term_private_key",
        "shared_key",
    }:
        return [], []
    if kind == "tuple":
        readable: list[tuple[str, str | None, str]] = []
        hidden: list[tuple[str, str]] = []
        for index, child in enumerate(value.get("items", [])):
            child_readable, child_hidden = _receive_bindings_pass(
                child,
                path=f"{path}.items[{index}]",
                already_bound=already_bound | {row[0] for row in readable},
                available_keys=available_keys,
                opaque=opaque,
            )
            readable.extend(child_readable)
            hidden.extend(child_hidden)
        return readable, hidden
    if kind in {"hash", "dh_exponent", "dh_share", "attacker_knowledge"}:
        return _receive_bindings_pass(
            value.get("term"),
            path=f"{path}.term",
            already_bound=already_bound,
            available_keys=available_keys,
            opaque=True,
        )
    if kind == "mac":
        return _receive_bindings_pass(
            value.get("message"),
            path=f"{path}.message",
            already_bound=already_bound,
            available_keys=available_keys,
            opaque=True,
        )
    if kind in {"symmetric_encrypt", "asymmetric_encrypt"}:
        key_ids = _key_ids(value.get("key"))
        can_open = bool(key_ids) and key_ids <= available_keys
        return _receive_bindings_pass(
            value.get("message"),
            path=f"{path}.message",
            already_bound=already_bound,
            available_keys=available_keys,
            opaque=opaque or not can_open,
        )
    if kind == "signature":
        # Ordinary Tamarin `signing` has no message-recovery destructor.  A
        # signature received as an opaque network value therefore cannot bind
        # variables occurring only inside its signed message.
        return _receive_bindings_pass(
            value.get("message"),
            path=f"{path}.message",
            already_bound=already_bound,
            available_keys=available_keys,
            opaque=True,
        )
    if kind == "revealing_signature":
        # This distinct term kind selects Tamarin's `revealing-signing`
        # builtin, whose getMessage destructor deliberately exposes the
        # signed payload.
        return _receive_bindings_pass(
            value.get("message"),
            path=f"{path}.message",
            already_bound=already_bound,
            available_keys=available_keys,
            opaque=opaque,
        )
    # Destructors and projections are not valid receive constructors.  The DSL
    # validator reports their shape; treat every nested variable as opaque here
    # so this layer cannot accidentally authorize it.
    hidden = [
        (name, term_path)
        for name, _, term_path in _variables(value, path)
        if name not in already_bound
    ]
    return [], hidden


def _type_table(dsl: Mapping[str, Any]) -> dict[str, str]:
    table = {
        str(row["id"]): str(row["type"])
        for row in dsl.get("terms", [])
        if isinstance(row, Mapping)
        and isinstance(row.get("id"), str)
        and isinstance(row.get("type"), str)
    }
    for transition in dsl.get("transitions", []):
        if not isinstance(transition, Mapping):
            continue
        for row in transition.get("fresh", []):
            if isinstance(row, Mapping) and isinstance(row.get("name"), str):
                table[str(row["name"])] = str(row.get("type") or "message")
        for row in transition.get("let_bindings", []):
            if isinstance(row, Mapping) and isinstance(row.get("name"), str):
                table[str(row["name"])] = str(row.get("result_type") or "message")
        for field in ("pre_state", "receive", "send", "post_state", "emitted_actions"):
            for name, claimed, _ in _variables(transition.get(field), field):
                if claimed:
                    table.setdefault(name, claimed)
    return table


def elaborate_scoped_protocol_ir(
    dsl: Mapping[str, Any],
    *,
    rule_ast: Mapping[str, Any],
    tamarin_plan: Mapping[str, Any],
    protocol_dsl_sha256: str,
    model_sha256: str,
) -> dict[str, Any]:
    """Elaborate a validated sketch into rule-local typed references."""

    types = _type_table(dsl)
    long_term = {
        str(row["id"]): row
        for row in dsl.get("long_term_keys", [])
        if isinstance(row, Mapping) and isinstance(row.get("id"), str)
    }
    shared = {
        str(row["id"]): row
        for row in dsl.get("shared_keys", [])
        if isinstance(row, Mapping) and isinstance(row.get("id"), str)
    }
    role_rows = {
        str(row["id"]): row
        for row in dsl.get("roles", [])
        if isinstance(row, Mapping) and isinstance(row.get("id"), str)
    }
    states = {
        str(row["id"]): row
        for row in dsl.get("states", [])
        if isinstance(row, Mapping) and isinstance(row.get("id"), str)
    }
    plan_by_transition = {
        str(row["transition_id"]): row
        for row in tamarin_plan.get("rules", [])
        if isinstance(row, Mapping) and isinstance(row.get("transition_id"), str)
    }
    ast_by_name = {
        str(row["name"]): row
        for row in rule_ast.get("units", [])
        if isinstance(row, Mapping) and isinstance(row.get("name"), str)
    }

    rules: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    for transition_index, transition in enumerate(dsl.get("transitions", [])):
        if not isinstance(transition, Mapping):
            continue
        transition_id = str(transition.get("id") or f"transition_{transition_index + 1}")
        role = str(transition.get("role"))
        plan_row = plan_by_transition.get(transition_id, {})
        rule_name = str(plan_row.get("name") or f"Step_{transition_id}")
        context: dict[str, dict[str, Any]] = {}
        rule_violations: list[dict[str, Any]] = []

        def bind(
            name: str,
            *,
            origin: str,
            path: str,
            term_type: str | None = None,
            dependencies: Iterable[str] = (),
        ) -> None:
            current = context.get(name)
            origin_row = {"origin": origin, "path": path}
            if current is not None:
                if origin_row not in current["origins"]:
                    current["origins"].append(origin_row)
                current["dependencies"] = sorted(
                    set(current["dependencies"]) | set(dependencies)
                )
                return
            context[name] = {
                "term_ref": f"{rule_name}::{name}",
                "symbol": name,
                "type": term_type or types.get(name, "message"),
                "role": role,
                "origin": origin,
                "origins": [origin_row],
                "dependencies": sorted(set(dependencies)),
            }

        initial = role_rows.get(role, {}).get("initial_knowledge", [])
        required = {
            str(item)
            for item in transition.get("requires_knowledge", [])
            if isinstance(item, str)
        }
        for public_role in sorted(role_rows):
            bind(
                public_role,
                origin="public",
                path=f"roles.{public_role}.id",
                term_type="agent",
            )
        for item in initial if isinstance(initial, list) else []:
            if isinstance(item, str):
                bind(item, origin="initial", path=f"roles.{role}.initial_knowledge")
        available_keys: set[str] = set()
        for key_id, row in long_term.items():
            public_alias = str(row.get("public") or f"pk_{key_id}")
            bind(public_alias, origin="public", path=f"long_term_keys.{key_id}.public", term_type="public_key")
            if row.get("owner") == role and key_id in required:
                bind(key_id, origin="persistent_fact", path=f"long_term_keys.{key_id}", term_type="private_key")
                available_keys.add(key_id)
        for key_id, row in shared.items():
            if role in row.get("owners", []) and key_id in required:
                bind(key_id, origin="persistent_fact", path=f"shared_keys.{key_id}", term_type="symmetric_key")
                available_keys.add(key_id)

        pre_state = transition.get("pre_state")
        if isinstance(pre_state, Mapping):
            pre_state_id = str(pre_state.get("state", ""))
            pre_state_origin = (
                "persistent_fact"
                if bool(states.get(pre_state_id, {}).get("persistent"))
                else "linear_state"
            )
            for name, claimed, path in _variables(
                pre_state.get("arguments"),
                f"transitions[{transition_index}].pre_state.arguments",
            ):
                bind(name, origin=pre_state_origin, path=path, term_type=claimed)

        for fresh_index, row in enumerate(transition.get("fresh", [])):
            if isinstance(row, Mapping) and isinstance(row.get("name"), str):
                bind(
                    str(row["name"]),
                    origin="fresh",
                    path=f"transitions[{transition_index}].fresh[{fresh_index}]",
                    term_type=str(row.get("type") or "message"),
                )

        for key_id in sorted(required):
            if key_id in long_term or key_id in shared:
                available_keys.add(key_id)
            if key_id not in context:
                rule_violations.append(
                    _violation(
                        "derivability.required_knowledge_unavailable",
                        f"transitions[{transition_index}].requires_knowledge",
                        "transition requires knowledge not present in its rule-local context",
                        transition=transition_id,
                        role=role,
                        symbol=key_id,
                    )
                )

        receive = transition.get("receive")
        if isinstance(receive, Mapping):
            readable, hidden = _receive_bindings(
                receive,
                path=f"transitions[{transition_index}].receive",
                already_bound=set(context),
                available_keys=available_keys,
            )
            for name, claimed, path in readable:
                bind(name, origin="received", path=path, term_type=claimed)
            for name, path in hidden:
                rule_violations.append(
                    _violation(
                        "derivability.noninvertible_receive_binding",
                        path,
                        "received opaque constructor cannot introduce a hidden variable",
                        transition=transition_id,
                        role=role,
                        variable=name,
                    )
                )

        for binding_index, binding in enumerate(transition.get("let_bindings", [])):
            if not isinstance(binding, Mapping) or not isinstance(binding.get("name"), str):
                continue
            binding_name = str(binding["name"])
            dependency_rows = _variables(
                binding.get("term"),
                f"transitions[{transition_index}].let_bindings[{binding_index}].term",
            )
            dependencies = [name for name, _, _ in dependency_rows]
            type_conflicts = False
            for name, claimed, use_path in dependency_rows:
                if name in context and claimed and claimed != context[name]["type"]:
                    type_conflicts = True
                    rule_violations.append(_violation(
                        "derivability.type_mismatch", use_path,
                        "derived term operand conflicts with its rule-local reference type",
                        variable=name, expected=context[name]["type"], actual=claimed))
            missing = sorted(set(dependencies) - set(context))
            missing_keys = sorted(
                _secret_key_ids(binding.get("term")) - available_keys
            )
            if missing or missing_keys:
                rule_violations.append(
                    _violation(
                        "derivability.let_dependency_unavailable",
                        f"transitions[{transition_index}].let_bindings[{binding_index}]",
                        "derived term depends on unavailable rule-local knowledge",
                        transition=transition_id,
                        variable=binding_name,
                        missing=missing,
                        missing_keys=missing_keys,
                    )
                )
            elif not type_conflicts:
                bind(
                    binding_name,
                    origin="derived",
                    path=f"transitions[{transition_index}].let_bindings[{binding_index}]",
                    term_type=str(binding.get("result_type") or types.get(binding_name, "message")),
                    dependencies=dependencies,
                )

        uses: list[dict[str, Any]] = []
        for purpose, value, path in (
            ("send", transition.get("send"), f"transitions[{transition_index}].send"),
            ("post_state", transition.get("post_state"), f"transitions[{transition_index}].post_state"),
            ("event", transition.get("emitted_actions", []), f"transitions[{transition_index}].emitted_actions"),
        ):
            for name, claimed, use_path in _variables(value, path):
                ref = context.get(name)
                if ref is None:
                    rule_violations.append(
                        _violation(
                            "derivability.unbound_use",
                            use_path,
                            "rule output or event uses a value absent from the rule-local context",
                            transition=transition_id,
                            role=role,
                            variable=name,
                            purpose=purpose,
                        )
                    )
                    continue
                if claimed and ref["type"] != claimed:
                    rule_violations.append(
                        _violation(
                            "derivability.type_mismatch",
                            use_path,
                            "term use conflicts with the elaborated reference type",
                            variable=name,
                            expected=ref["type"],
                            actual=claimed,
                        )
                    )
                uses.append(
                    {
                        "term_ref": ref["term_ref"],
                        "symbol": name,
                        "type": ref["type"],
                        "purpose": purpose,
                        "path": use_path,
                    }
                )

        origin_claims = {
            str(row["term"]): str(row["origin"])
            for row in transition.get("knowledge_effects", [])
            if isinstance(row, Mapping)
            and isinstance(row.get("term"), str)
            and isinstance(row.get("origin"), str)
        }
        for name, claimed_origin in sorted(origin_claims.items()):
            ref = context.get(name)
            if ref is None or claimed_origin != ref["origin"]:
                rule_violations.append(
                    _violation(
                        "derivability.origin_claim_mismatch",
                        f"transitions[{transition_index}].knowledge_effects",
                        "declared knowledge origin does not match elaborated provenance",
                        variable=name,
                        expected=ref["origin"] if ref else None,
                        actual=claimed_origin,
                    )
                )

        provenance_edges = [
            {
                "from": f"origin:{origin['origin']}:{origin['path']}",
                "to": ref["term_ref"],
                "kind": "introduces",
            }
            for ref in context.values()
            for origin in ref["origins"]
        ]
        provenance_edges.extend(
            {
                "from": use["term_ref"],
                "to": f"use:{use['path']}",
                "kind": "authorizes",
            }
            for use in uses
        )
        rules.append(
            {
                "rule_name": rule_name,
                "transition_id": transition_id,
                "role": role,
                "rule_ast": deepcopy(ast_by_name.get(rule_name)),
                "context": [context[name] for name in sorted(context)],
                "uses": uses,
                "provenance_edges": provenance_edges,
                "derivability_passed": not rule_violations,
                "violations": rule_violations,
            }
        )
        violations.extend(rule_violations)

    body = {
        "schema_version": SCOPED_PROTOCOL_IR_VERSION,
        "source": "deterministic_protocol_sketch_elaborator",
        "protocol_dsl_sha256": protocol_dsl_sha256,
        "rule_ast_sha256": canonical_sha256(rule_ast),
        "tamarin_plan_sha256": canonical_sha256(tamarin_plan),
        "model_sha256": model_sha256,
        "rules": rules,
        "derivability": {
            "schema_version": LOCAL_DERIVABILITY_VERSION,
            "policy": "conservative_supported_fragment",
            "passed": not violations,
            "checked_rules": len(rules),
            "violations": violations,
            "boundary": (
                "This abstract interpreter is intentionally incomplete; exact syntax and "
                "message derivation remain gated by Tamarin at every sealed rule."
            ),
        },
    }
    body["scoped_ir_sha256"] = canonical_sha256(body)
    return body


__all__ = [
    "LOCAL_DERIVABILITY_VERSION",
    "SCOPED_PROTOCOL_IR_VERSION",
    "elaborate_scoped_protocol_ir",
]
