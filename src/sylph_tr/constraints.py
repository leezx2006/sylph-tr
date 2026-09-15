"""Stable, machine-readable constraints shared by generation and verification.

The public dictionary representation intentionally retains the legacy
``code``, ``path``, ``facts``, and ``obligation_id`` keys.  Existing callers
can therefore migrate incrementally while new consumers use the complete
``VerifierConstraint`` contract.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re
from typing import Any, Iterable, Mapping, Sequence


CONSTRAINT_SCHEMA_VERSION = "sylph-tr.verifier-constraint/1.0"
CONSTRAINT_CATEGORIES = frozenset(
    {
        "syntax",
        "schema",
        "type",
        "lifecycle",
        "knowledge_flow",
        "semantic",
        "proof_obligation",
        "provenance",
    }
)
CONSTRAINT_SEVERITIES = frozenset({"info", "warning", "error", "fatal"})
CONSTRAINT_ID = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$")


def _list(value: Sequence[Any] | None) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (str, bytes)):
        return [value]
    return list(value)


@dataclass(frozen=True)
class VerifierConstraint:
    """One stable verifier constraint or violation instance."""

    constraint_id: str
    category: str
    severity: str
    phase: str
    source: str
    target: str | None
    message: str
    expected: Any | None = None
    actual: Any | None = None
    allowed_values: list[Any] = field(default_factory=list)
    related_symbols: list[str] = field(default_factory=list)
    related_obligations: list[str] = field(default_factory=list)
    repair_templates: list[str] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not CONSTRAINT_ID.fullmatch(self.constraint_id):
            raise ValueError(f"invalid stable constraint id: {self.constraint_id!r}")
        if self.category not in CONSTRAINT_CATEGORIES:
            raise ValueError(f"unknown constraint category: {self.category!r}")
        if self.severity not in CONSTRAINT_SEVERITIES:
            raise ValueError(f"unknown constraint severity: {self.severity!r}")
        if not self.phase.strip():
            raise ValueError("constraint phase must not be empty")
        if not self.source.strip():
            raise ValueError("constraint source must not be empty")
        if not self.message.strip():
            raise ValueError("constraint message must not be empty")

    def to_dict(
        self,
        *,
        facts: Mapping[str, Any] | None = None,
        compatibility: bool = True,
    ) -> dict[str, Any]:
        payload = asdict(self)
        if compatibility:
            legacy_facts = dict(facts or {})
            if self.expected is not None:
                legacy_facts.setdefault("expected", self.expected)
            if self.actual is not None:
                legacy_facts.setdefault("actual", self.actual)
                legacy_facts.setdefault("observed", self.actual)
            if self.allowed_values:
                legacy_facts.setdefault("allowed_values", list(self.allowed_values))
            payload.update(
                {
                    "code": self.constraint_id,
                    "path": self.target,
                    "facts": legacy_facts,
                }
            )
            if len(self.related_obligations) == 1:
                payload["obligation_id"] = self.related_obligations[0]
        return payload


def infer_constraint_category(constraint_id: str) -> str:
    """Classify legacy stable codes without changing their identity."""

    code = constraint_id.lower()
    if any(token in code for token in ("source_binding", "hash_binding", "provenance", "digest", "artifact_binding")):
        return "provenance"
    if code.startswith("knowledge.") or "knowledge" in code:
        return "knowledge_flow"
    if any(token in code for token in ("parse", "syntax", "markdown_fence")):
        return "syntax"
    if any(token in code for token in (".arity", "_arity", ".type", "variable", "fact_shape", "term.unsafe")):
        return "type"
    if code.startswith("lifecycle.") or ".state_lifecycle" in code or "state.lifecycle" in code or code.startswith("source.state."):
        return "lifecycle"
    if any(token in code for token in ("lemma", "proof", "obligation", "secrecy", "authentication", "executability")):
        return "proof_obligation"
    if any(token in code for token in ("goal", "property", "event", "action", "message_order", "honest_trace", "role")):
        return "semantic"
    return "schema"


def infer_constraint_phase(category: str, constraint_id: str) -> str:
    if constraint_id.startswith("repair."):
        return "repair"
    if category == "syntax":
        return "parse"
    if category == "proof_obligation":
        return "tamarin_verification"
    if category == "provenance":
        return "acceptance"
    return "static_validation"


def infer_constraint_source(constraint_id: str) -> str:
    prefix = constraint_id.split(".", 1)[0]
    return {
        "dsl": "protocol_dsl",
        "intent": "protocol_intent",
        "knowledge": "variable_origin",
        "lifecycle": "variable_origin",
        "source": "variable_origin",
        "codegen": "deterministic_codegen",
        "ir": "protocol_ir",
        "cot": "tamarin_plan",
        "plan": "tamarin_plan",
        "property": "property_ast",
        "verifier": "tamarin",
        "parse_error": "tamarin",
        "well_formedness_error": "tamarin",
        "repair": "repair_decision",
        "vost": "typed_patch",
        "search": "verifier_search",
    }.get(prefix, "constraint_gate")


def make_verifier_constraint(
    constraint_id: str,
    message: str,
    *,
    category: str | None = None,
    severity: str = "error",
    phase: str | None = None,
    source: str | None = None,
    target: str | None = None,
    expected: Any | None = None,
    actual: Any | None = None,
    allowed_values: Sequence[Any] | None = None,
    related_symbols: Sequence[str] | None = None,
    related_obligations: Sequence[str] | None = None,
    repair_templates: Sequence[str] | None = None,
    evidence_refs: Sequence[str] | None = None,
    facts: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    resolved_category = category or infer_constraint_category(constraint_id)
    constraint = VerifierConstraint(
        constraint_id=constraint_id,
        category=resolved_category,
        severity=severity,
        phase=phase or infer_constraint_phase(resolved_category, constraint_id),
        source=source or infer_constraint_source(constraint_id),
        target=target,
        message=message,
        expected=expected,
        actual=actual,
        allowed_values=_list(allowed_values),
        related_symbols=[str(item) for item in _list(related_symbols)],
        related_obligations=[str(item) for item in _list(related_obligations)],
        repair_templates=[str(item) for item in _list(repair_templates)],
        evidence_refs=[str(item) for item in _list(evidence_refs)],
    )
    return constraint.to_dict(facts=facts)


def normalize_verifier_constraint(
    raw: Mapping[str, Any],
    *,
    source: str | None = None,
    phase: str | None = None,
) -> dict[str, Any]:
    """Upgrade a legacy violation dictionary to the unified representation."""

    constraint_id = str(raw.get("constraint_id") or raw.get("code") or "schema.unknown")
    facts = raw.get("facts") if isinstance(raw.get("facts"), Mapping) else {}
    related_obligations = raw.get("related_obligations")
    if not isinstance(related_obligations, list):
        obligation = raw.get("obligation_id")
        related_obligations = [str(obligation)] if obligation else []
    result = make_verifier_constraint(
        constraint_id,
        str(raw.get("message") or constraint_id),
        category=str(raw["category"]) if raw.get("category") else None,
        severity=str(raw.get("severity") or "error"),
        phase=str(raw.get("phase") or phase) if raw.get("phase") or phase else None,
        source=str(raw.get("source") or source) if raw.get("source") or source else None,
        target=(str(raw.get("target") or raw.get("path")) if raw.get("target") or raw.get("path") else None),
        expected=raw.get("expected", facts.get("expected")),
        actual=raw.get("actual", facts.get("actual", facts.get("observed"))),
        allowed_values=raw.get("allowed_values") if isinstance(raw.get("allowed_values"), list) else facts.get("allowed_values", []),
        related_symbols=raw.get("related_symbols") if isinstance(raw.get("related_symbols"), list) else [],
        related_obligations=related_obligations,
        repair_templates=raw.get("repair_templates") if isinstance(raw.get("repair_templates"), list) else [],
        evidence_refs=raw.get("evidence_refs") if isinstance(raw.get("evidence_refs"), list) else [],
        facts=facts,
    )
    known = set(result) | {"constraint_id", "category", "severity", "phase", "source", "target", "message", "expected", "actual", "allowed_values", "related_symbols", "related_obligations", "repair_templates", "evidence_refs"}
    result.update({key: value for key, value in raw.items() if key not in known})
    if raw.get("obligation_id"):
        result["obligation_id"] = raw["obligation_id"]
    return result


def normalize_verifier_constraints(
    rows: Iterable[Mapping[str, Any]],
    *,
    source: str | None = None,
    phase: str | None = None,
) -> list[dict[str, Any]]:
    return [
        normalize_verifier_constraint(row, source=source, phase=phase)
        for row in rows
        if isinstance(row, Mapping)
    ]


def verifier_constraint_contract() -> dict[str, Any]:
    """Return the model/tool-facing JSON contract for one constraint."""

    return {
        "schema_version": CONSTRAINT_SCHEMA_VERSION,
        "type": "object",
        "additionalProperties": False,
        "required": [
            "constraint_id", "category", "severity", "phase", "source", "target",
            "message", "expected", "actual", "allowed_values", "related_symbols",
            "related_obligations", "repair_templates", "evidence_refs",
        ],
        "properties": {
            "constraint_id": {"type": "string", "pattern": CONSTRAINT_ID.pattern},
            "category": {"enum": sorted(CONSTRAINT_CATEGORIES)},
            "severity": {"enum": sorted(CONSTRAINT_SEVERITIES)},
            "phase": {"type": "string", "minLength": 1},
            "source": {"type": "string", "minLength": 1},
            "target": {"type": ["string", "null"]},
            "message": {"type": "string", "minLength": 1},
            "expected": {},
            "actual": {},
            "allowed_values": {"type": "array"},
            "related_symbols": {"type": "array", "items": {"type": "string"}},
            "related_obligations": {"type": "array", "items": {"type": "string"}},
            "repair_templates": {"type": "array", "items": {"type": "string"}},
            "evidence_refs": {"type": "array", "items": {"type": "string"}},
        },
    }
