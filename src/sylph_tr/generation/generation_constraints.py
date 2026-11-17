"""Deterministic pre-generation constraints for Protocol DSL proposals."""

from __future__ import annotations

from collections import Counter
import json
import re
from typing import Any, Mapping, Sequence

from sylph_tr.constraints import make_verifier_constraint, normalize_verifier_constraint
from sylph_tr.hashing import canonical_sha256

from .dsl_repair import REPAIR_REGISTRY, normalize_failure
from .protocol_dsl import validate_protocol_dsl, validate_protocol_intent


GENERATION_CONSTRAINT_SET_VERSION = "sylph-tr.generation-constraints/1.0"
_RANKING_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_]{2,}")
_RANKING_STOPWORDS = frozenset(
    {"the", "and", "for", "with", "from", "this", "that", "rule", "lemma", "theory", "begin", "end"}
)


def _mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _strings(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple, set, frozenset)):
        return []
    return [str(item) for item in value if isinstance(item, str) and item]


def exact_goal_coverage(
    expected: Sequence[str], observed: Sequence[str]
) -> dict[str, Any]:
    """Check exact-text coverage while permitting one-to-many obligations.

    A compound requirement may legitimately compile to authentication,
    agreement, and executability properties. Repeating the exact source goal
    for those distinct obligations is not semantic drift. Missing goals,
    paraphrases, and invented goals remain hard failures.
    """

    expected_set = {str(item) for item in expected if isinstance(item, str)}
    observed_set = {str(item) for item in observed if isinstance(item, str)}
    missing = sorted(expected_set - observed_set)
    unexpected = sorted(observed_set - expected_set)
    return {
        "passed": not missing and not unexpected,
        "missing": missing,
        "unexpected": unexpected,
        "expected": list(expected),
        "observed": list(observed),
    }


def _tag(
    row: Mapping[str, Any],
    *,
    kind: str,
    enforcement: str,
    authority: str,
    evidence_required: bool,
) -> dict[str, Any]:
    tagged = dict(row)
    tagged.update(
        {
            "constraint_kind": kind,
            "enforcement": enforcement,
            "authority": authority,
            "evidence_required": evidence_required,
            "evidence_status": "pending" if evidence_required else "not_applicable",
        }
    )
    return tagged


def _hard(row: Mapping[str, Any], *, authority: str = "backend_policy") -> dict[str, Any]:
    return _tag(
        row,
        kind="hard",
        enforcement="reject_candidate",
        authority=authority,
        evidence_required=False,
    )


def _soft(row: Mapping[str, Any]) -> dict[str, Any]:
    return _tag(
        row,
        kind="soft",
        enforcement="rank_candidate_only",
        authority="untrusted_retrieval_design_context",
        evidence_required=False,
    )


def _obligation(row: Mapping[str, Any], *, authority: str) -> dict[str, Any]:
    return _tag(
        row,
        kind="verification_obligation",
        enforcement="require_trusted_evidence",
        authority=authority,
        evidence_required=True,
    )


def extract_known_protocol_symbols(
    *,
    protocol_intent: Mapping[str, Any] | None = None,
    protocol_dsl: Mapping[str, Any] | None = None,
    requirement_analysis: Mapping[str, Any] | None = None,
) -> dict[str, list[str]]:
    """Project known names without inferring new protocol semantics."""

    intent = _mapping(protocol_intent)
    dsl = _mapping(protocol_dsl)
    analysis = _mapping(requirement_analysis)

    def ids(field: str) -> list[str]:
        return sorted(
            {
                str(row["id"])
                for row in dsl.get(field, [])
                if isinstance(row, Mapping) and isinstance(row.get("id"), str)
            }
        )

    roles = set(_strings(intent.get("roles")))
    roles.update(_strings(analysis.get("roles")))
    roles.update(ids("roles"))
    events = {
        str(action["name"])
        for transition in dsl.get("transitions", [])
        if isinstance(transition, Mapping)
        for action in transition.get("emitted_actions", [])
        if isinstance(action, Mapping) and isinstance(action.get("name"), str)
    }
    messages = {
        str(row.get("id") or row.get("step"))
        for row in intent.get("message_topology", [])
        if isinstance(row, Mapping) and (row.get("id") is not None or row.get("step") is not None)
    }
    messages.update(ids("transitions"))
    return {
        "roles": sorted(roles),
        "messages": sorted(messages),
        "events": sorted(events),
        "states": ids("states"),
        "properties": ids("security_properties"),
        "terms": ids("terms"),
    }


def protocol_intent_from_requirement_analysis(
    requirement_analysis: Mapping[str, Any],
    user_requirements: Mapping[str, Any],
) -> dict[str, Any]:
    """Project a validated requirement analysis into a pre-DSL intent seed."""

    analysis = dict(requirement_analysis)
    ambiguities = [
        {
            "id": f"ambiguity_{index + 1}",
            "question": str(row.get("issue", "")),
            "resolution": row.get("resolution"),
            "blocking": row.get("severity") == "blocking",
        }
        for index, row in enumerate(analysis.get("ambiguities", []))
        if isinstance(row, Mapping)
    ]
    return {
        "schema_version": "1.0",
        "protocol_family": "RequirementDerivedProtocol",
        "roles": _strings(analysis.get("roles")),
        "message_topology": [
            {
                "step": row.get("step"),
                "sender": row.get("sender"),
                "receiver": row.get("receiver"),
                "purpose": row.get("summary"),
            }
            for row in analysis.get("ordered_steps", [])
            if isinstance(row, Mapping)
        ],
        "primitives": [],
        "threat_model": _strings(analysis.get("threat_assumptions")),
        "security_goals": _strings(user_requirements.get("security_goals")),
        "ambiguities": ambiguities,
        "source": "validated_requirement_analysis_projection",
        "requirement_analysis_sha256": canonical_sha256(analysis),
    }


def _graph_payload(obligation_graph: Any) -> dict[str, Any]:
    if isinstance(obligation_graph, Mapping):
        return dict(obligation_graph)
    to_dict = getattr(obligation_graph, "to_dict", None)
    if callable(to_dict):
        value = to_dict()
        return dict(value) if isinstance(value, Mapping) else {}
    return {}


def allowed_repair_templates_for_failures(
    failures: Sequence[Mapping[str, Any]],
    *,
    repair_registry: Mapping[str, Mapping[str, Any]] = REPAIR_REGISTRY,
) -> list[str]:
    """Return only registered templates compatible with observed failure codes."""

    normalized_codes = {
        normalize_failure(
            str(
                row.get("constraint_id")
                or row.get("code")
                or (
                    row.get("facts", {}).get("constraint_code")
                    if isinstance(row.get("facts"), Mapping)
                    else ""
                )
            )
        )
        for row in failures
        if isinstance(row, Mapping)
    }
    return sorted(
        template_id
        for template_id, metadata in repair_registry.items()
        if isinstance(metadata, Mapping)
        and metadata.get("failure_code") in normalized_codes
    )


def build_generation_constraint_set(
    *,
    user_requirements: Mapping[str, Any],
    protocol_intent: Mapping[str, Any] | None,
    dsl_contract: Mapping[str, Any],
    retrieval_context: Mapping[str, Any] | None,
    obligation_graph: Any,
    required_obligations: Sequence[str] = (),
    known_symbols: Mapping[str, Sequence[str]] | None = None,
    previous_failures: Sequence[Mapping[str, Any]] = (),
    allowed_repair_templates: Sequence[str] = (),
    repair_registry: Mapping[str, Mapping[str, Any]] = REPAIR_REGISTRY,
) -> dict[str, Any]:
    """Build the complete, non-evidentiary constraint set before DSL generation."""

    requirements = dict(user_requirements)
    intent = _mapping(protocol_intent)
    retrieval = _mapping(retrieval_context)
    graph = _graph_payload(obligation_graph)
    symbols = {
        str(kind): sorted(dict.fromkeys(_strings(values)))
        for kind, values in (known_symbols or {}).items()
    }
    requested_templates = sorted(dict.fromkeys(_strings(allowed_repair_templates)))
    unknown_templates = sorted(set(requested_templates) - set(repair_registry))
    if unknown_templates:
        raise ValueError(
            "allowed repair templates are not registered: " + ", ".join(unknown_templates)
        )

    expected_goals = _strings(requirements.get("security_goals"))
    intent_goals = _strings(intent.get("security_goals"))
    hard: list[dict[str, Any]] = [
        _hard(
            make_verifier_constraint(
                "generation.requirement.anchor",
                "The candidate must preserve the exact user requirement packet.",
                category="provenance",
                phase="protocol_dsl_generation",
                source="user_requirements",
                target="protocol_dsl",
                expected=canonical_sha256(requirements),
                facts={"binding": "exact_input_packet_sha256"},
            ),
            authority="user_input_anchor",
        ),
        _hard(
            make_verifier_constraint(
                "generation.goal.exact_bijection",
                "Every exact user security goal must appear in one or more obligations and must not be weakened.",
                category="semantic",
                phase="protocol_dsl_generation",
                source="user_requirements",
                target="security_properties[*].goal",
                expected=expected_goals,
                actual=intent_goals or None,
                related_symbols=expected_goals,
                related_obligations=list(required_obligations),
                facts={
                    "comparison": "exact_set_coverage",
                    "current_intent_matches": exact_goal_coverage(
                        expected_goals, intent_goals
                    )["passed"],
                },
            ),
            authority="user_input_anchor",
        ),
        _hard(
            make_verifier_constraint(
                "generation.dsl.contract",
                "The candidate must conform to the backend-owned Protocol DSL contract.",
                category="schema",
                phase="protocol_dsl_generation",
                source="protocol_dsl_contract",
                target="protocol_dsl",
                expected=canonical_sha256(dsl_contract),
                facts={"contract_sha256": canonical_sha256(dsl_contract)},
            )
        ),
        _hard(
            make_verifier_constraint(
                "generation.output.scope",
                "The model may propose only ProtocolIntent and Protocol DSL artifacts.",
                category="schema",
                phase="protocol_dsl_generation",
                source="backend_policy",
                target="model_output",
                allowed_values=["protocol_intent", "protocol_dsl"],
                facts={"forbidden": ["model_spthy", "RuleAST", "PropertyAST", "proof", "certificate", "free_form_patch"]},
            )
        ),
        _hard(
            make_verifier_constraint(
                "generation.symbol.closed_world",
                "Roles, messages, events, states, properties, and terms must use declared symbols.",
                category="semantic",
                phase="protocol_dsl_generation",
                source="known_protocol_symbols",
                target="protocol_dsl",
                allowed_values=[symbols],
                related_symbols=[item for values in symbols.values() for item in values],
                facts={"symbol_table": symbols},
            )
        ),
        _hard(
            make_verifier_constraint(
                "generation.property.no_weakening",
                "A repair or regeneration must not delete, paraphrase, or weaken a security property.",
                category="semantic",
                phase="protocol_dsl_generation",
                source="backend_policy",
                target="security_properties",
                expected=expected_goals,
                related_obligations=list(required_obligations),
            )
        ),
        _hard(
            make_verifier_constraint(
                "generation.threat_model.no_expansion",
                "A candidate must not silently expand attacker capabilities or compromise assumptions.",
                category="semantic",
                phase="protocol_dsl_generation",
                source="backend_policy",
                target="compromise_capabilities",
                expected=_strings(intent.get("threat_model")),
            )
        ),
        _hard(
            make_verifier_constraint(
                "generation.repair.registered_only",
                "Only currently authorized backend repair templates and their typed slots may be used.",
                category="schema",
                phase="repair",
                source="repair_registry",
                target="repair_decision.template_id",
                allowed_values=requested_templates,
                repair_templates=requested_templates,
                facts={
                    "registered_template_ids": sorted(repair_registry),
                    "model_may_apply_patch": False,
                },
            )
        ),
    ]

    for raw in previous_failures:
        if not isinstance(raw, Mapping):
            continue
        row = normalize_verifier_constraint(raw, source="previous_validation", phase="protocol_dsl_generation")
        row["repair_templates"] = [
            template_id
            for template_id in requested_templates
            if repair_registry[template_id].get("failure_code")
            == normalize_failure(str(row["constraint_id"]))
        ]
        hard.append(_hard(row, authority="trusted_previous_checker_output"))

    soft: list[dict[str, Any]] = []
    for index, raw in enumerate(retrieval.get("hits", [])):
        if not isinstance(raw, Mapping):
            continue
        context_id = str(raw.get("chunk_id") or raw.get("model_id") or raw.get("template_id") or f"context-{index + 1}")
        text = raw.get("text")
        soft.append(
            _soft(
                make_verifier_constraint(
                    "generation.retrieval.design_hint",
                    "Retrieved material may guide candidate ranking but is not a validation fact.",
                    category="semantic",
                    severity="info",
                    phase="protocol_dsl_generation",
                    source="retrieval",
                    target=context_id,
                    facts={
                        "context_id": context_id,
                        "context_type": raw.get("context_type"),
                        "design_hint": str(text)[:8_000] if isinstance(text, str) else "",
                        "source_sha256": raw.get("source_sha256"),
                        "verification_hash": raw.get("verification_hash"),
                        "proof_authority": "none",
                        "ranking_tokens": sorted(
                            {
                                token.lower()
                                for token in _RANKING_TOKEN.findall(str(text))
                                if token.lower() not in _RANKING_STOPWORDS
                            }
                        )[:128] if isinstance(text, str) else [],
                    },
                )
            )
        )

    for ambiguity in intent.get("ambiguities", []):
        if not isinstance(ambiguity, Mapping) or ambiguity.get("blocking") is True:
            continue
        soft.append(
            _soft(
                make_verifier_constraint(
                    "generation.intent.nonblocking_ambiguity",
                    "Prefer candidates consistent with the recorded non-blocking ambiguity resolution.",
                    category="semantic",
                    severity="warning",
                    phase="protocol_dsl_generation",
                    source="protocol_intent",
                    target=str(ambiguity.get("id") or "ambiguity"),
                    expected=ambiguity.get("resolution"),
                    facts={"question": ambiguity.get("question")},
                )
            )
        )

    verification: list[dict[str, Any]] = []
    static_checks = (
        ("generation.verify.dsl_static", "Protocol DSL syntax, schema, types, and semantics must pass deterministic validation.", "static_analyzer"),
        ("generation.verify.knowledge_flow", "Every role use must have a valid knowledge-flow derivation.", "static_analyzer"),
        ("generation.verify.state_lifecycle", "State production, consumption, ordering, and payload liveness must pass.", "static_analyzer"),
        ("generation.verify.deterministic_compile", "The accepted DSL must compile deterministically to the bound Tamarin source.", "deterministic_compiler"),
        ("generation.verify.tamarin", "Tamarin syntax, well-formedness, executability, and required lemmas must pass.", "tamarin_prover"),
        ("generation.verify.provenance", "Accepted artifacts and evidence must remain hash-bound through obligation closure.", "obligation_runtime"),
    )
    for code, message, authority in static_checks:
        verification.append(
            _obligation(
                make_verifier_constraint(
                    code,
                    message,
                    category="proof_obligation",
                    phase="post_generation_verification",
                    source=authority,
                    target="protocol_dsl",
                    related_obligations=list(required_obligations),
                ),
                authority=authority,
            )
        )

    graph_nodes = {
        str(row.get("id")): row
        for row in graph.get("nodes", [])
        if isinstance(row, Mapping) and isinstance(row.get("id"), str)
    }
    selected_obligations = list(dict.fromkeys(_strings(required_obligations)))
    if not selected_obligations:
        selected_obligations = sorted(graph_nodes)
    for obligation_id in selected_obligations:
        node = graph_nodes.get(obligation_id, {})
        verification.append(
            _obligation(
                make_verifier_constraint(
                    "generation.obligation.required",
                    str(node.get("claim") or f"Obligation {obligation_id} must be discharged by a trusted checker."),
                    category="proof_obligation",
                    phase="post_generation_verification",
                    source="obligation_graph",
                    target=obligation_id,
                    related_obligations=[obligation_id],
                    facts={
                        "kind": node.get("kind"),
                        "description": node.get("description"),
                        "graph_hash": canonical_sha256(graph) if graph else None,
                    },
                ),
                authority="obligation_graph_requires_evidence_but_does_not_supply_it",
            )
        )

    payload = {
        "schema_version": GENERATION_CONSTRAINT_SET_VERSION,
        "hard_constraints": hard,
        "soft_constraints": soft,
        "verification_obligations": verification,
        "all_constraints": [*hard, *soft, *verification],
        "counts": {
            "hard": len(hard),
            "soft": len(soft),
            "verification_obligation": len(verification),
        },
        "input_bindings": {
            "user_requirements_sha256": canonical_sha256(requirements),
            "protocol_intent_sha256": canonical_sha256(intent),
            "dsl_contract_sha256": canonical_sha256(dsl_contract),
            "retrieval_context_sha256": canonical_sha256(retrieval),
            "obligation_graph_sha256": canonical_sha256(graph),
            "known_symbols_sha256": canonical_sha256(symbols),
            "previous_failures_sha256": canonical_sha256(list(previous_failures)),
            "repair_allowlist_sha256": canonical_sha256(requested_templates),
        },
        "authority_policy": {
            "model_output": "candidate_only",
            "retrieval": "ranking_and_design_context_only",
            "protocol_intent": "candidate_semantic_artifact",
            "verification_facts": ["deterministic_static_analyzer", "tamarin_prover", "obligation_runtime"],
            "retrieval_may_close_obligation": False,
            "model_may_declare_verification_success": False,
        },
        "generation_context": {
            "protocol_intent": intent,
            "known_symbols": symbols,
            "allowed_repair_templates": requested_templates,
        },
    }
    payload["constraint_set_sha256"] = canonical_sha256(payload)
    return payload


def evaluate_generation_hard_constraints(
    constraint_set: Mapping[str, Any],
    *,
    user_requirements: Mapping[str, Any],
    protocol_intent: Any,
    protocol_dsl: Any,
    model_output: Mapping[str, Any],
    intent_report: Mapping[str, Any] | None = None,
    dsl_report: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Reject a DSL candidate using only deterministic validators and policy."""

    checked_intent = dict(intent_report or validate_protocol_intent(protocol_intent, user_requirements))
    checked_dsl = dict(dsl_report or validate_protocol_dsl(protocol_dsl))
    violations = [
        {**dict(row), "stage": "protocol_intent"}
        for row in checked_intent.get("violations", [])
        if isinstance(row, Mapping)
    ]
    violations.extend(
        {**dict(row), "stage": "protocol_dsl"}
        for row in checked_dsl.get("violations", [])
        if isinstance(row, Mapping)
    )

    forbidden_fields = sorted(
        field
        for field in (
            "model_spthy", "source", "rule_ast", "RuleAST", "property_ast",
            "PropertyAST", "patch", "parent_hash", "proof", "certificate",
            "verification", "verification_success", "verified",
        )
        if field in model_output
    )
    if forbidden_fields:
        violations.append(
            make_verifier_constraint(
                "generation.output.scope",
                "The model emitted backend-owned artifacts.",
                category="schema",
                phase="protocol_dsl_generation",
                source="backend_policy",
                target="model_output",
                actual=forbidden_fields,
                allowed_values=["protocol_intent", "protocol_dsl"],
                facts={"forbidden_fields": forbidden_fields},
            )
        )

    expected_goals = _strings(user_requirements.get("security_goals"))
    observed_goals = [
        str(row.get("goal"))
        for row in (_mapping(protocol_dsl).get("security_properties", []))
        if isinstance(row, Mapping) and isinstance(row.get("goal"), str)
    ]
    goal_coverage = exact_goal_coverage(expected_goals, observed_goals)
    if not goal_coverage["passed"]:
        violations.append(
            make_verifier_constraint(
                "generation.goal.exact_bijection",
                "The candidate changed, omitted, or invented an exact security goal.",
                category="semantic",
                phase="protocol_dsl_generation",
                source="user_requirements",
                target="security_properties[*].goal",
                expected=expected_goals,
                actual=observed_goals,
                facts={
                    "comparison": "exact_set_coverage",
                    "missing": goal_coverage["missing"],
                    "unexpected": goal_coverage["unexpected"],
                },
            )
        )

    seed = constraint_set.get("generation_context", {}).get("protocol_intent", {})
    seed = seed if isinstance(seed, Mapping) else {}
    allowed_threats = set(_strings(seed.get("threat_model")))
    observed_threats = set(_strings(_mapping(protocol_intent).get("threat_model")))
    expanded_threats = sorted(observed_threats - allowed_threats)
    if allowed_threats and expanded_threats:
        violations.append(
            make_verifier_constraint(
                "generation.threat_model.no_expansion",
                "The candidate silently expanded the attacker or compromise assumptions.",
                category="semantic",
                phase="protocol_dsl_generation",
                source="backend_policy",
                target="protocol_intent.threat_model",
                expected=sorted(allowed_threats),
                actual=sorted(observed_threats),
                facts={"unauthorized_additions": expanded_threats},
            )
        )

    report = {
        "schema_version": "sylph-tr.generation-hard-constraint-evaluation/1.0",
        "passed": not violations,
        "constraint_set_sha256": constraint_set.get("constraint_set_sha256"),
        "evaluated_constraint_ids": sorted(
            {
                str(row.get("constraint_id"))
                for row in constraint_set.get("hard_constraints", [])
                if isinstance(row, Mapping) and row.get("constraint_id")
            }
        ),
        "violations": violations,
        "authority": "deterministic_backend_validators",
        "model_verdict_ignored": True,
    }
    report["evaluation_sha256"] = canonical_sha256(report)
    return report


def score_generation_soft_constraints(
    constraint_set: Mapping[str, Any],
    *,
    protocol_intent: Mapping[str, Any] | None,
    protocol_dsl: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Score advisory constraints without producing validation evidence."""

    intent = _mapping(protocol_intent)
    dsl = _mapping(protocol_dsl)
    candidate_text = json.dumps(
        {"protocol_intent": intent, "protocol_dsl": dsl},
        ensure_ascii=False,
        sort_keys=True,
    ).lower()
    candidate_tokens = set(_RANKING_TOKEN.findall(candidate_text))
    rows: list[dict[str, Any]] = []
    score = 0.0
    for constraint in constraint_set.get("soft_constraints", []):
        if not isinstance(constraint, Mapping):
            continue
        code = str(constraint.get("constraint_id", ""))
        points = 0.0
        reason = "advisory_only"
        if code == "generation.retrieval.design_hint":
            facts = constraint.get("facts") if isinstance(constraint.get("facts"), Mapping) else {}
            tokens = set(_strings(facts.get("ranking_tokens")))
            if tokens:
                points = round(len(tokens & candidate_tokens) / len(tokens), 6)
                reason = "deterministic_lexical_design_alignment"
        elif code == "generation.intent.nonblocking_ambiguity":
            target = constraint.get("target")
            expected = constraint.get("expected")
            matched = any(
                isinstance(row, Mapping)
                and str(row.get("id") or "ambiguity") == str(target)
                and row.get("resolution") == expected
                for row in intent.get("ambiguities", [])
            )
            points = 1.0 if matched else 0.0
            reason = "recorded_ambiguity_resolution_match"
        score += points
        rows.append(
            {
                "constraint_id": code,
                "target": constraint.get("target"),
                "points": points,
                "reason": reason,
                "evidence_refs": [],
                "verification_effect": "none",
            }
        )
    report = {
        "schema_version": "sylph-tr.generation-soft-score/1.0",
        "score": round(score, 6),
        "evaluations": rows,
        "ranking_only": True,
        "may_satisfy_verification_obligation": False,
        "constraint_set_sha256": constraint_set.get("constraint_set_sha256"),
    }
    report["score_sha256"] = canonical_sha256(report)
    return report


__all__ = [
    "GENERATION_CONSTRAINT_SET_VERSION",
    "allowed_repair_templates_for_failures",
    "build_generation_constraint_set",
    "evaluate_generation_hard_constraints",
    "extract_known_protocol_symbols",
    "protocol_intent_from_requirement_analysis",
    "score_generation_soft_constraints",
]
