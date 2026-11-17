"""Contract-relative semantic adequacy certificate."""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping

from sylph_tr.generation.protocol_dsl import canonical_hash, validate_protocol_dsl

from .contracts import validate_requirement_contract


_AGREEMENT_STRENGTH = {
    "aliveness": 1,
    "weak_agreement": 2,
    "noninjective_agreement": 3,
    "injective_agreement": 4,
}


def _same_term(left: Any, right: Any) -> bool:
    return isinstance(left, Mapping) and isinstance(right, Mapping) and canonical_hash(left) == canonical_hash(right)


def _contains_kind(value: Any, kind: str) -> bool:
    if isinstance(value, Mapping):
        return value.get("kind") == kind or any(_contains_kind(item, kind) for item in value.values())
    if isinstance(value, list):
        return any(_contains_kind(item, kind) for item in value)
    return False


def _variable_names(value: Any) -> set[str]:
    if isinstance(value, Mapping):
        names = (
            {str(value.get("name"))}
            if value.get("kind") == "variable" and isinstance(value.get("name"), str)
            else set()
        )
        for item in value.values():
            names.update(_variable_names(item))
        return names
    if isinstance(value, list):
        names: set[str] = set()
        for item in value:
            names.update(_variable_names(item))
        return names
    return set()


def _resolved_transition_field(transition: Mapping[str, Any], field: str) -> Any:
    value = transition.get(field)
    bindings = {
        str(row.get("name")): row.get("term")
        for row in transition.get("let_bindings", [])
        if isinstance(row, Mapping) and isinstance(row.get("name"), str)
    }
    seen: set[str] = set()
    while (
        isinstance(value, Mapping)
        and value.get("kind") == "variable"
        and isinstance(value.get("name"), str)
        and str(value["name"]) in bindings
        and str(value["name"]) not in seen
    ):
        seen.add(str(value["name"]))
        value = bindings[str(value["name"])]
    return value


def _property(dsl: Mapping[str, Any], property_id: str) -> tuple[int | None, Mapping[str, Any] | None]:
    for index, row in enumerate(dsl.get("security_properties", [])):
        if isinstance(row, Mapping) and row.get("id") == property_id:
            return index, row
    return None, None


def _evaluate_obligation(dsl: Mapping[str, Any], obligation: Mapping[str, Any]) -> dict[str, Any]:
    kind = str(obligation.get("kind"))
    evidence: dict[str, Any] = {}
    passed = False

    if kind == "action_binding":
        action_names = [str(row) for row in obligation.get("actions", [])]
        property_ids = [str(row) for row in obligation.get("properties", [])]
        term = obligation.get("term")
        model_hits: dict[str, list[str]] = {name: [] for name in action_names}
        property_hits: dict[str, dict[str, int]] = {pid: {name: 0 for name in action_names} for pid in property_ids}
        for tindex, transition in enumerate(dsl.get("transitions", [])):
            for aindex, action in enumerate(transition.get("emitted_actions", [])):
                name = str(action.get("name"))
                if name in model_hits and any(_same_term(arg, term) for arg in action.get("arguments", [])):
                    model_hits[name].append(f"transitions[{tindex}].emitted_actions[{aindex}]")
        for property_id in property_ids:
            _, prop = _property(dsl, property_id)
            if prop is None:
                continue
            for event in prop.get("events", []):
                name = str(event.get("action"))
                if name in property_hits[property_id] and any(_same_term(arg, term) for arg in event.get("arguments", [])):
                    property_hits[property_id][name] += 1
        passed = bool(action_names) and all(model_hits.values()) and all(
            all(count > 0 for count in action_map.values()) for action_map in property_hits.values()
        )
        evidence = {"model_action_hits": model_hits, "property_event_hits": property_hits, "required_term": deepcopy(term)}

    elif kind == "action_signature":
        expected_rows = [row for row in obligation.get("expected", []) if isinstance(row, Mapping)]
        property_ids = [str(row) for row in obligation.get("properties", [])]
        model_hits: dict[str, int] = {}
        property_hits: dict[str, dict[str, int]] = {}
        for expected in expected_rows:
            action_name = str(expected.get("action", ""))
            arguments = expected.get("arguments", [])
            model_hits[action_name] = sum(
                1
                for transition in dsl.get("transitions", [])
                for action in transition.get("emitted_actions", [])
                if action.get("name") == action_name
                and len(action.get("arguments", [])) == len(arguments)
                and all(_same_term(left, right) for left, right in zip(action.get("arguments", []), arguments))
            )
        for property_id in property_ids:
            _, prop = _property(dsl, property_id)
            property_hits[property_id] = {}
            for expected in expected_rows:
                action_name = str(expected.get("action", ""))
                arguments = expected.get("arguments", [])
                property_hits[property_id][action_name] = (
                    0
                    if prop is None
                    else sum(
                        1
                        for event in prop.get("events", [])
                        if event.get("action") == action_name
                        and len(event.get("arguments", [])) == len(arguments)
                        and all(_same_term(left, right) for left, right in zip(event.get("arguments", []), arguments))
                    )
                )
        passed = bool(expected_rows) and all(count > 0 for count in model_hits.values()) and all(
            all(count > 0 for count in action_map.values()) for action_map in property_hits.values()
        )
        evidence = {"model_signature_hits": model_hits, "property_signature_hits": property_hits, "expected": deepcopy(expected_rows)}

    elif kind == "property_present":
        property_id = str(obligation.get("property_id", ""))
        index, prop = _property(dsl, property_id)
        passed = prop is not None
        evidence = {"property_id": property_id, "path": None if index is None else f"security_properties[{index}]"}

    elif kind == "property_strength":
        property_id = str(obligation.get("property_id", ""))
        minimum = str(obligation.get("minimum_kind", ""))
        _, prop = _property(dsl, property_id)
        observed = None if prop is None else str(prop.get("kind"))
        if minimum in _AGREEMENT_STRENGTH:
            passed = observed in _AGREEMENT_STRENGTH and _AGREEMENT_STRENGTH[observed] >= _AGREEMENT_STRENGTH[minimum]
        else:
            passed = observed == minimum
        evidence = {"property_id": property_id, "minimum_kind": minimum, "observed_kind": observed}

    elif kind == "transition_operator":
        transition_id = str(obligation.get("transition_id", ""))
        role = obligation.get("role")
        term_kind = str(obligation.get("term_kind", ""))
        matches = [
            (index, row)
            for index, row in enumerate(dsl.get("transitions", []))
            if isinstance(row, Mapping)
            and (
                (transition_id and row.get("id") == transition_id)
                or (not transition_id and role is not None and row.get("role") == role)
            )
            and _contains_kind(row, term_kind)
        ]
        passed = bool(term_kind and matches)
        evidence = {
            "transition_id": transition_id or None,
            "role": role,
            "term_kind": term_kind,
            "matching_paths": [f"transitions[{index}]" for index, _ in matches],
            "observed": passed,
        }

    elif kind == "compromise_scope":
        property_id = str(obligation.get("property_id", ""))
        allowed = {str(row) for row in obligation.get("allowed_exceptions", [])}
        _, prop = _property(dsl, property_id)
        observed = set() if prop is None else {str(row) for row in prop.get("compromise_exceptions", [])}
        passed = prop is not None and observed.issubset(allowed)
        evidence = {"property_id": property_id, "allowed_exceptions": sorted(allowed), "observed_exceptions": sorted(observed)}

    elif kind == "honest_trace_contains":
        required = [str(row) for row in obligation.get("transitions", [])]
        observed = [str(row) for row in dsl.get("honest_trace", [])]
        cursor = 0
        for transition_id in observed:
            if cursor < len(required) and transition_id == required[cursor]:
                cursor += 1
        passed = bool(required) and cursor == len(required)
        evidence = {"required_subsequence": required, "observed_trace": observed}

    elif kind == "io_trace_conformance":
        slot_candidates: dict[str, list[str]] = {}
        slot_cardinality_passed = True
        for slot in obligation.get("slots", []):
            if not isinstance(slot, Mapping):
                continue
            slot_id = str(slot.get("id", ""))
            selector = slot.get("selector", {})
            selector = selector if isinstance(selector, Mapping) else {}
            expected_type = selector.get("type")
            expected_owner = selector.get("owner")
            fresh_at_role = selector.get("fresh_at_role")
            names = [
                str(term.get("id"))
                for term in dsl.get("terms", [])
                if isinstance(term, Mapping)
                and isinstance(term.get("id"), str)
                and (expected_type is None or term.get("type") == expected_type)
                and (expected_owner is None or term.get("owner") == expected_owner)
                and (
                    fresh_at_role is None
                    or any(
                        isinstance(transition, Mapping)
                        and transition.get("role") == fresh_at_role
                        and any(
                            isinstance(fresh, Mapping) and fresh.get("name") == term.get("id")
                            for fresh in transition.get("fresh", [])
                        )
                        for transition in dsl.get("transitions", [])
                    )
                )
            ]
            slot_candidates[slot_id] = names
            slot_cardinality_passed = slot_cardinality_passed and len(names) == int(
                slot.get("cardinality", 1)
            )

        transitions = {
            str(row.get("id")): row
            for row in dsl.get("transitions", [])
            if isinstance(row, Mapping) and isinstance(row.get("id"), str)
        }
        projected: list[dict[str, Any]] = []
        for transition_id in dsl.get("honest_trace", []):
            transition = transitions.get(str(transition_id))
            if transition is None:
                continue
            for direction in ("receive", "send"):
                message = transition.get(direction)
                if isinstance(message, Mapping):
                    projected.append(
                        {
                            "transition_id": str(transition_id),
                            "role": transition.get("role"),
                            "direction": direction,
                            "message": message,
                            "root_kind": message.get("kind"),
                        }
                    )

        expected_steps = [
            row for row in obligation.get("steps", []) if isinstance(row, Mapping)
        ]

        def step_matches(expected: Mapping[str, Any], observed: Mapping[str, Any]) -> bool:
            message = observed.get("message")
            return bool(
                expected.get("role") == observed.get("role")
                and expected.get("direction") == observed.get("direction")
                and expected.get("root_kind") == observed.get("root_kind")
                and all(
                    _contains_kind(message, str(operator))
                    for operator in expected.get("contains_operators", [])
                )
                and all(
                    any(
                        candidate in _variable_names(message)
                        for candidate in slot_candidates.get(str(slot_id), [])
                    )
                    for slot_id in expected.get("contains_slots", [])
                )
            )

        exact = obligation.get("exact", True) is True
        matched_positions: list[int] = []
        if exact:
            io_passed = len(expected_steps) == len(projected) and all(
                step_matches(expected, observed)
                for expected, observed in zip(expected_steps, projected)
            )
            if io_passed:
                matched_positions = list(range(len(projected)))
        else:
            cursor = 0
            for index, observed in enumerate(projected):
                if cursor < len(expected_steps) and step_matches(
                    expected_steps[cursor], observed
                ):
                    matched_positions.append(index)
                    cursor += 1
            io_passed = bool(expected_steps) and cursor == len(expected_steps)
        passed = bool(slot_cardinality_passed and expected_steps and io_passed)
        evidence = {
            "exact": exact,
            "slot_candidates": slot_candidates,
            "slot_cardinality_passed": slot_cardinality_passed,
            "expected_steps": deepcopy(expected_steps),
            "observed_projection": [
                {
                    "transition_id": row["transition_id"],
                    "role": row["role"],
                    "direction": row["direction"],
                    "root_kind": row["root_kind"],
                    "variable_names": sorted(_variable_names(row["message"])),
                }
                for row in projected
            ],
            "matched_positions": matched_positions,
        }

    elif kind == "secret_binding":
        property_id = str(obligation.get("property_id", ""))
        term = obligation.get("term")
        _, prop = _property(dsl, property_id)
        observed = None if prop is None else prop.get("secret")
        passed = _same_term(observed, term)
        evidence = {"property_id": property_id, "required_term": deepcopy(term), "observed_term": deepcopy(observed)}

    elif kind == "goal_property":
        goal = str(obligation.get("goal", ""))
        minimum = str(obligation.get("minimum_kind", ""))
        exact_kind = str(obligation.get("kind_equals", ""))
        matches = [
            (index, prop)
            for index, prop in enumerate(dsl.get("security_properties", []))
            if isinstance(prop, Mapping) and prop.get("goal") == goal
        ]
        observed_kinds = [str(prop.get("kind")) for _, prop in matches]
        if exact_kind:
            passed = len(matches) == 1 and observed_kinds[0] == exact_kind
        elif minimum in _AGREEMENT_STRENGTH:
            passed = len(matches) == 1 and observed_kinds[0] in _AGREEMENT_STRENGTH and _AGREEMENT_STRENGTH[observed_kinds[0]] >= _AGREEMENT_STRENGTH[minimum]
        else:
            passed = len(matches) == 1
        evidence = {
            "goal": goal,
            "matching_paths": [f"security_properties[{index}]" for index, _ in matches],
            "observed_kinds": observed_kinds,
            "minimum_kind": minimum or None,
            "kind_equals": exact_kind or None,
        }

    elif kind == "semantic_slot":
        selector = obligation.get("selector", {})
        selector = selector if isinstance(selector, Mapping) else {}
        expected_type = selector.get("type")
        expected_owner = selector.get("owner")
        fresh_at_role = selector.get("fresh_at_role")
        declared = [
            row
            for row in dsl.get("terms", [])
            if isinstance(row, Mapping)
            and (expected_type is None or row.get("type") == expected_type)
            and (expected_owner is None or row.get("owner") == expected_owner)
        ]
        candidate_evidence: list[dict[str, Any]] = []
        passing_names: list[str] = []
        for term_row in declared:
            name = str(term_row.get("id", ""))
            fresh_paths = [
                f"transitions[{index}].fresh"
                for index, transition in enumerate(dsl.get("transitions", []))
                if (fresh_at_role is None or transition.get("role") == fresh_at_role)
                and any(fresh.get("name") == name for fresh in transition.get("fresh", []) if isinstance(fresh, Mapping))
            ]
            transition_checks: list[dict[str, Any]] = []
            for binding in obligation.get("transition_bindings", []):
                if not isinstance(binding, Mapping):
                    continue
                role = binding.get("role")
                field = str(binding.get("field", ""))
                operator = str(binding.get("operator", ""))
                paths = [
                    f"transitions[{index}].{field}"
                    for index, transition in enumerate(dsl.get("transitions", []))
                    if (role is None or transition.get("role") == role)
                    and operator
                    and _contains_kind(_resolved_transition_field(transition, field), operator)
                    and name in _variable_names(_resolved_transition_field(transition, field))
                ]
                transition_checks.append(
                    {"role": role, "field": field, "operator": operator, "passed": bool(paths), "paths": paths}
                )
            action_checks: list[dict[str, Any]] = []
            for binding in obligation.get("action_bindings", []):
                if not isinstance(binding, Mapping):
                    continue
                role = binding.get("role")
                minimum = int(binding.get("minimum", 1))
                paths = [
                    f"transitions[{tindex}].emitted_actions[{aindex}]"
                    for tindex, transition in enumerate(dsl.get("transitions", []))
                    if isinstance(transition, Mapping)
                    and (role is None or transition.get("role") == role)
                    for aindex, action in enumerate(transition.get("emitted_actions", []))
                    if isinstance(action, Mapping)
                    and name in _variable_names(action.get("arguments", []))
                ]
                action_checks.append(
                    {
                        "role": role,
                        "minimum": minimum,
                        "passed": len(paths) >= minimum,
                        "paths": paths,
                    }
                )
            property_checks: list[dict[str, Any]] = []
            for binding in obligation.get("property_bindings", []):
                if not isinstance(binding, Mapping):
                    continue
                goal = str(binding.get("goal", ""))
                mode = str(binding.get("mode", "all_events"))
                matches = [
                    (index, prop)
                    for index, prop in enumerate(dsl.get("security_properties", []))
                    if isinstance(prop, Mapping) and prop.get("goal") == goal
                ]
                checks: list[bool] = []
                for _, prop in matches:
                    if mode == "secret":
                        checks.append(name in _variable_names(prop.get("secret")))
                    elif mode == "any_event":
                        checks.append(any(name in _variable_names(event.get("arguments", [])) for event in prop.get("events", [])))
                    else:
                        events = prop.get("events", [])
                        checks.append(bool(events) and all(name in _variable_names(event.get("arguments", [])) for event in events))
                property_checks.append(
                    {
                        "goal": goal,
                        "mode": mode,
                        "passed": len(matches) == 1 and all(checks),
                        "paths": [f"security_properties[{index}]" for index, _ in matches],
                    }
                )
            term_passed = (
                bool(fresh_paths)
                and all(row["passed"] for row in transition_checks)
                and all(row["passed"] for row in action_checks)
                and all(row["passed"] for row in property_checks)
            )
            if term_passed:
                passing_names.append(name)
            candidate_evidence.append(
                {
                    "term": name,
                    "fresh_paths": fresh_paths,
                    "transition_checks": transition_checks,
                    "action_checks": action_checks,
                    "property_checks": property_checks,
                    "passed": term_passed,
                }
            )
        expected_cardinality = int(obligation.get("cardinality", 1))
        passed = len(passing_names) == expected_cardinality
        evidence = {
            "selector": deepcopy(selector),
            "expected_cardinality": expected_cardinality,
            "passing_terms": passing_names,
            "candidates": candidate_evidence,
        }

    elif kind == "state_linearity":
        state_id = str(obligation.get("state_id", ""))
        state_rows = [
            (index, row)
            for index, row in enumerate(dsl.get("states", []))
            if isinstance(row, Mapping) and row.get("id") == state_id
        ]
        producers = [
            str(row.get("id"))
            for row in dsl.get("transitions", [])
            if isinstance(row, Mapping)
            and isinstance(row.get("post_state"), Mapping)
            and row["post_state"].get("state") == state_id
        ]
        consumers = [
            str(row.get("id"))
            for row in dsl.get("transitions", [])
            if isinstance(row, Mapping)
            and isinstance(row.get("pre_state"), Mapping)
            and row["pre_state"].get("state") == state_id
        ]
        observed_persistent = None if len(state_rows) != 1 else bool(state_rows[0][1].get("persistent"))
        required_producers = {str(row) for row in obligation.get("producers", [])}
        required_consumers = {str(row) for row in obligation.get("consumers", [])}
        passed = bool(
            len(state_rows) == 1
            and observed_persistent is False
            and required_producers.issubset(set(producers))
            and required_consumers.issubset(set(consumers))
        )
        evidence = {
            "state_id": state_id,
            "state_path": None if len(state_rows) != 1 else f"states[{state_rows[0][0]}]",
            "observed_persistent": observed_persistent,
            "producers": producers,
            "consumers": consumers,
            "required_producers": sorted(required_producers),
            "required_consumers": sorted(required_consumers),
        }

    result = {
        "id": obligation.get("id"),
        "kind": kind,
        "passed": bool(passed),
        "evidence_status": "satisfied" if passed else "violated",
        "evidence": evidence,
    }
    if not passed:
        result["diagnostic"] = {
            "code": f"adequacy.obligation.{obligation.get('id')}",
            "path": evidence.get("path") or "$",
            "actual": deepcopy(evidence),
            "expected": {
                key: deepcopy(value)
                for key, value in obligation.items()
                if key not in {"rationale", "annotator_note"}
            },
            "semantic_impact": str(
                obligation.get("semantic_impact")
                or "The declared requirement obligation is not established."
            ),
        }
    return result


def _evaluator_error(
    obligation: Mapping[str, Any], error: Exception
) -> dict[str, Any]:
    """Convert evaluator failures into an auditable fail-closed result."""

    return {
        "id": obligation.get("id"),
        "kind": str(obligation.get("kind")),
        "passed": False,
        "evidence_status": "evaluator_error",
        "evidence": {
            "error_type": type(error).__name__,
            "error_message": str(error),
        },
        "diagnostic": {
            "code": "adequacy.evaluator_error",
            "path": "$",
            "actual": {
                "error_type": type(error).__name__,
                "error_message": str(error),
            },
            "expected": deepcopy(dict(obligation)),
            "semantic_impact": (
                "The certificate cannot establish this obligation; acceptance "
                "fails closed."
            ),
        },
    }


def assess_semantic_adequacy(
    protocol_dsl: Mapping[str, Any], requirement_contract: Mapping[str, Any]
) -> dict[str, Any]:
    """Evaluate a generated model against an independently stored contract.

    ``adequacy_passed`` is the substantive result.  ``publication_eligible`` is
    intentionally stricter and requires an adjudicated, candidate-blind oracle.
    """

    dsl_validation = validate_protocol_dsl(protocol_dsl)
    contract_validation = validate_requirement_contract(requirement_contract)
    normalized_dsl = dsl_validation.get("protocol_dsl") if dsl_validation.get("passed") else dict(protocol_dsl)
    obligations: list[dict[str, Any]] = []
    if contract_validation.get("passed"):
        for row in contract_validation["contract"].get("obligations", []):
            if not isinstance(row, Mapping):
                continue
            try:
                obligations.append(_evaluate_obligation(normalized_dsl, row))
            except Exception as error:  # certificate boundary must fail closed
                obligations.append(_evaluator_error(row, error))
    substantive = bool(dsl_validation.get("passed") and contract_validation.get("passed") and obligations and all(row["passed"] for row in obligations))
    provenance = requirement_contract.get("oracle_provenance", {})
    publication_eligible = bool(
        substantive
        and provenance.get("independence_level") == "dual_annotator_adjudicated"
        and provenance.get("candidate_model_access") is False
    )
    report = {
        "schema_version": "1.0",
        "adequacy_passed": substantive,
        "publication_eligible": publication_eligible,
        "oracle_independence": {
            "level": provenance.get("independence_level"),
            "candidate_model_access": provenance.get("candidate_model_access"),
            "status": "eligible" if publication_eligible else "pilot_or_unverified",
        },
        "dsl_validation_passed": bool(dsl_validation.get("passed")),
        "dsl_violations": deepcopy(dsl_validation.get("violations", [])),
        "contract_validation_passed": bool(contract_validation.get("passed")),
        "contract_violations": deepcopy(contract_validation.get("violations", [])),
        "obligations": obligations,
        "failed_obligation_ids": [str(row["id"]) for row in obligations if not row["passed"]],
        "protocol_dsl_sha256": canonical_hash(protocol_dsl),
        "contract_sha256": contract_validation.get("contract_sha256"),
    }
    report["certificate_sha256"] = canonical_hash(report)
    return report
