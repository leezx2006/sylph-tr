"""Independent requirement-contract schema used by adequacy certificates.

The contract deliberately does not reuse the generated property AST.  It is a
small observation basis authored from the protocol requirement and evaluated
against the generated DSL only after generation.
"""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from typing import Any, Mapping


CONTRACT_SCHEMA_VERSION = "1.0"
OBLIGATION_KINDS = frozenset(
    {
        "action_binding",
        "action_signature",
        "property_present",
        "property_strength",
        "transition_operator",
        "compromise_scope",
        "honest_trace_contains",
        "io_trace_conformance",
        "secret_binding",
        "goal_property",
        "semantic_slot",
        "state_linearity",
        "tamarin_action_producer_coverage",
        "tamarin_positive_trace",
        "tamarin_reference_action_coverage",
        "tamarin_formal_certificate",
        "tamarin_formula_pattern",
        "contract_component_policy",
        "native_action_argument",
        "native_formula_action",
        "native_formula_action_absent",
    }
)
INDEPENDENCE_LEVELS = frozenset(
    {"structural_only", "single_annotator", "dual_annotator_adjudicated"}
)
_SHA256_RE = __import__("re").compile(r"[0-9a-f]{64}\Z")


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def contract_sha256(value: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(dict(value)).encode("utf-8")).hexdigest()


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def requirement_contract(
    *,
    contract_id: str,
    protocol_id: str,
    requirement_text: str,
    obligations: list[dict[str, Any]],
    independence_level: str = "structural_only",
    candidate_model_access: bool = False,
) -> dict[str, Any]:
    """Build a normalized contract without inferring obligations from a DSL."""

    return {
        "schema_version": CONTRACT_SCHEMA_VERSION,
        "contract_id": contract_id,
        "protocol_id": protocol_id,
        "requirement_text": requirement_text,
        "requirement_sha256": hashlib.sha256(requirement_text.encode("utf-8")).hexdigest(),
        "oracle_provenance": {
            "independence_level": independence_level,
            "candidate_model_access": bool(candidate_model_access),
        },
        "obligations": deepcopy(obligations),
    }


def validate_requirement_contract(raw: Any) -> dict[str, Any]:
    violations: list[dict[str, Any]] = []
    if not isinstance(raw, Mapping):
        return {
            "schema_version": CONTRACT_SCHEMA_VERSION,
            "passed": False,
            "violations": [
                {"code": "contract.not_object", "path": "$", "message": "contract must be an object"}
            ],
            "contract": None,
        }

    contract = deepcopy(dict(raw))

    def require_text(field: str) -> None:
        if not isinstance(contract.get(field), str) or not contract[field].strip():
            violations.append(
                {"code": "contract.required_text", "path": field, "message": f"{field} must be non-empty text"}
            )

    if contract.get("schema_version") != CONTRACT_SCHEMA_VERSION:
        violations.append(
            {
                "code": "contract.schema_version",
                "path": "schema_version",
                "message": f"schema_version must be {CONTRACT_SCHEMA_VERSION}",
            }
        )
    for field in ("contract_id", "protocol_id", "requirement_text", "requirement_sha256"):
        require_text(field)

    requirement = contract.get("requirement_text")
    if isinstance(requirement, str):
        expected = hashlib.sha256(requirement.encode("utf-8")).hexdigest()
        if contract.get("requirement_sha256") != expected:
            violations.append(
                {
                    "code": "contract.requirement_hash",
                    "path": "requirement_sha256",
                    "message": "requirement_sha256 does not bind requirement_text",
                }
            )

    provenance = contract.get("oracle_provenance")
    oracle_independence_verified = False
    if not isinstance(provenance, Mapping):
        violations.append(
            {"code": "contract.provenance", "path": "oracle_provenance", "message": "oracle provenance is required"}
        )
    else:
        if provenance.get("independence_level") not in INDEPENDENCE_LEVELS:
            violations.append(
                {
                    "code": "contract.independence_level",
                    "path": "oracle_provenance.independence_level",
                    "message": "unsupported independence level",
                }
            )
        if not isinstance(provenance.get("candidate_model_access"), bool):
            violations.append(
                {
                    "code": "contract.candidate_access",
                    "path": "oracle_provenance.candidate_model_access",
                    "message": "candidate_model_access must be boolean",
                }
            )
        if provenance.get("independence_level") == "dual_annotator_adjudicated":
            dual_start = len(violations)
            if provenance.get("candidate_model_access") is not False:
                violations.append(
                    {
                        "code": "contract.dual_candidate_access",
                        "path": "oracle_provenance.candidate_model_access",
                        "message": "adjudicated publication contracts require candidate_model_access=false",
                    }
                )
            if not _is_sha256(provenance.get("packet_sha256")):
                violations.append(
                    {
                        "code": "contract.dual_packet_hash",
                        "path": "oracle_provenance.packet_sha256",
                        "message": "dual annotation must bind the candidate-free packet",
                    }
                )
            submission_hashes = provenance.get("annotator_submission_sha256")
            if (
                not isinstance(submission_hashes, list)
                or len(submission_hashes) != 2
                or len(set(str(item) for item in submission_hashes)) != 2
                or any(not _is_sha256(item) for item in submission_hashes)
            ):
                violations.append(
                    {
                        "code": "contract.dual_submission_hashes",
                        "path": "oracle_provenance.annotator_submission_sha256",
                        "message": "exactly two distinct hash-bound annotation submissions are required",
                    }
                )
            annotator_codes = provenance.get("annotator_codes")
            if (
                not isinstance(annotator_codes, list)
                or len(annotator_codes) != 2
                or len(set(str(item) for item in annotator_codes)) != 2
                or any(not isinstance(item, str) or not item.strip() for item in annotator_codes)
            ):
                violations.append(
                    {
                        "code": "contract.dual_annotators",
                        "path": "oracle_provenance.annotator_codes",
                        "message": "dual annotation requires two distinct non-empty annotator codes",
                    }
                )
            adjudicator = provenance.get("adjudicator_code")
            if not isinstance(adjudicator, str) or not adjudicator.strip():
                violations.append(
                    {
                        "code": "contract.dual_adjudicator",
                        "path": "oracle_provenance.adjudicator_code",
                        "message": "an adjudicator code is required",
                    }
                )
            elif isinstance(annotator_codes, list) and adjudicator in annotator_codes:
                violations.append(
                    {
                        "code": "contract.dual_adjudicator_independence",
                        "path": "oracle_provenance.adjudicator_code",
                        "message": "the adjudicator must be distinct from both annotators",
                    }
                )
            agreement = provenance.get("agreement")
            if not isinstance(agreement, Mapping):
                violations.append(
                    {
                        "code": "contract.dual_agreement",
                        "path": "oracle_provenance.agreement",
                        "message": "the pre-adjudication agreement record is required",
                    }
                )
            else:
                jaccard = agreement.get("jaccard")
                if isinstance(jaccard, bool) or not isinstance(jaccard, (int, float)) or not 0 <= float(jaccard) <= 1:
                    violations.append(
                        {
                            "code": "contract.dual_agreement_value",
                            "path": "oracle_provenance.agreement.jaccard",
                            "message": "agreement jaccard must be between zero and one",
                        }
                    )
            if not _is_sha256(provenance.get("adjudication_rationale_sha256")):
                violations.append(
                    {
                        "code": "contract.dual_rationale_hash",
                        "path": "oracle_provenance.adjudication_rationale_sha256",
                        "message": "the adjudication rationale must be hash-bound",
                    }
                )
            if not _is_sha256(provenance.get("oracle_evidence_sha256")):
                violations.append(
                    {
                        "code": "contract.dual_oracle_evidence_hash",
                        "path": "oracle_provenance.oracle_evidence_sha256",
                        "message": "the complete candidate-blind oracle evidence bundle must be committed",
                    }
                )
            supplied_provenance_hash = provenance.get("provenance_sha256")
            normalized_provenance = deepcopy(dict(provenance))
            normalized_provenance.pop("provenance_sha256", None)
            expected_provenance_hash = hashlib.sha256(
                _canonical_json(normalized_provenance).encode("utf-8")
            ).hexdigest()
            if supplied_provenance_hash != expected_provenance_hash:
                violations.append(
                    {
                        "code": "contract.dual_provenance_hash",
                        "path": "oracle_provenance.provenance_sha256",
                        "message": "oracle provenance fields are not hash-bound",
                    }
                )
            oracle_independence_verified = len(violations) == dual_start

    obligations = contract.get("obligations")
    if not isinstance(obligations, list) or not obligations:
        violations.append(
            {"code": "contract.obligations", "path": "obligations", "message": "at least one obligation is required"}
        )
    else:
        seen: set[str] = set()
        for index, row in enumerate(obligations):
            path = f"obligations[{index}]"
            if not isinstance(row, Mapping):
                violations.append({"code": "contract.obligation_object", "path": path, "message": "obligation must be an object"})
                continue
            obligation_id = row.get("id")
            if not isinstance(obligation_id, str) or not obligation_id:
                violations.append({"code": "contract.obligation_id", "path": f"{path}.id", "message": "id is required"})
            elif obligation_id in seen:
                violations.append({"code": "contract.obligation_duplicate", "path": f"{path}.id", "message": "duplicate id"})
            else:
                seen.add(obligation_id)
            if row.get("kind") not in OBLIGATION_KINDS:
                violations.append(
                    {"code": "contract.obligation_kind", "path": f"{path}.kind", "message": "unsupported obligation kind"}
                )
            if row.get("kind") == "tamarin_formal_certificate":
                required_slots = row.get("required_slots")
                expected_slots = {"identity", "session", "payload", "freshness"}
                if (
                    not isinstance(required_slots, list)
                    or any(not isinstance(item, str) for item in required_slots)
                    or set(required_slots) != expected_slots
                ):
                    violations.append(
                        {
                            "code": "contract.formal_slots",
                            "path": f"{path}.required_slots",
                            "message": "formal T7 mode requires identity, session, payload, and freshness",
                        }
                    )
                if not isinstance(row.get("positive_lemma"), str) or not row["positive_lemma"].strip():
                    violations.append(
                        {
                            "code": "contract.formal_positive_lemma",
                            "path": f"{path}.positive_lemma",
                            "message": "formal T8 mode requires an independently named exists-trace lemma",
                        }
                    )
                universal = row.get("universal_lemmas")
                if (
                    not isinstance(universal, list)
                    or not universal
                    or any(not isinstance(item, str) or not item.strip() for item in universal)
                    or len(universal) != len(set(universal))
                ):
                    violations.append(
                        {
                            "code": "contract.formal_universal_lemmas",
                            "path": f"{path}.universal_lemmas",
                            "message": "formal T8 mode requires unique non-empty all-traces lemma names",
                        }
                    )
                for field in ("commit_action", "freshness_action", "freshness_lemma"):
                    if not isinstance(row.get(field), str) or not row[field].strip():
                        violations.append(
                            {
                                "code": f"contract.formal_{field}",
                                "path": f"{path}.{field}",
                                "message": f"formal cross-rule freshness mode requires {field}",
                            }
                        )
                if (
                    isinstance(universal, list)
                    and isinstance(row.get("freshness_lemma"), str)
                    and row["freshness_lemma"] not in universal
                ):
                    violations.append(
                        {
                            "code": "contract.formal_freshness_lemma_binding",
                            "path": f"{path}.freshness_lemma",
                            "message": "freshness_lemma must be one of universal_lemmas",
                        }
                    )
                for field in ("freshness_commit_argument", "freshness_action_argument"):
                    value = row.get(field)
                    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                        violations.append(
                            {
                                "code": f"contract.formal_{field}",
                                "path": f"{path}.{field}",
                                "message": f"{field} must be a non-negative argument index",
                            }
                        )
            if row.get("kind") == "tamarin_formula_pattern":
                if row.get("component") not in {"forbidden_traces", "exceptions"}:
                    violations.append(
                        {
                            "code": "contract.formula_component",
                            "path": f"{path}.component",
                            "message": "formula patterns may discharge forbidden_traces or exceptions",
                        }
                    )
                if not isinstance(row.get("lemma"), str) or not row["lemma"].strip():
                    violations.append(
                        {
                            "code": "contract.formula_lemma",
                            "path": f"{path}.lemma",
                            "message": "a bound Tamarin lemma name is required",
                        }
                    )
                if row.get("trace_quantifier") not in {"all-traces", "exists-trace"}:
                    violations.append(
                        {
                            "code": "contract.formula_quantifier",
                            "path": f"{path}.trace_quantifier",
                            "message": "trace_quantifier must be all-traces or exists-trace",
                        }
                    )
                if not isinstance(row.get("pattern"), Mapping) or not row["pattern"]:
                    violations.append(
                        {
                            "code": "contract.formula_pattern",
                            "path": f"{path}.pattern",
                            "message": "a non-empty candidate-independent formula pattern is required",
                        }
                    )
                if not isinstance(row.get("require_verified", True), bool):
                    violations.append(
                        {
                            "code": "contract.formula_require_verified",
                            "path": f"{path}.require_verified",
                            "message": "require_verified must be boolean",
                        }
                    )
            if row.get("kind") == "contract_component_policy":
                component = row.get("component")
                if component not in {"forbidden_traces", "exceptions"}:
                    violations.append(
                        {
                            "code": "contract.component_policy_scope",
                            "path": f"{path}.component",
                            "message": "only forbidden_traces or exceptions may be explicitly unconstrained",
                        }
                    )
                if row.get("predicate") != "true":
                    violations.append(
                        {
                            "code": "contract.component_policy_predicate",
                            "path": f"{path}.predicate",
                            "message": "the only built-in trivial predicate is explicit true",
                        }
                    )
                if not isinstance(row.get("rationale"), str) or not row["rationale"].strip():
                    violations.append(
                        {
                            "code": "contract.component_policy_rationale",
                            "path": f"{path}.rationale",
                            "message": "an explicit candidate-independent rationale is required",
                        }
                    )
            if row.get("kind") == "io_trace_conformance":
                slots = row.get("slots")
                steps = row.get("steps")
                slot_ids: set[str] = set()
                if not isinstance(slots, list) or not slots:
                    violations.append(
                        {
                            "code": "contract.io_slots",
                            "path": f"{path}.slots",
                            "message": "I/O conformance requires at least one semantic slot",
                        }
                    )
                    slots = []
                for sindex, slot in enumerate(slots):
                    slot_path = f"{path}.slots[{sindex}]"
                    if not isinstance(slot, Mapping):
                        violations.append(
                            {"code": "contract.io_slot_object", "path": slot_path, "message": "I/O slot must be an object"}
                        )
                        continue
                    slot_id = slot.get("id")
                    selector = slot.get("selector")
                    if not isinstance(slot_id, str) or not slot_id or slot_id in slot_ids:
                        violations.append(
                            {"code": "contract.io_slot_id", "path": f"{slot_path}.id", "message": "I/O slot id must be unique non-empty text"}
                        )
                    else:
                        slot_ids.add(slot_id)
                    if not isinstance(selector, Mapping) or not selector or set(selector) - {
                        "type", "owner", "fresh_at_role"
                    }:
                        violations.append(
                            {
                                "code": "contract.io_slot_selector",
                                "path": f"{slot_path}.selector",
                                "message": "I/O slot selector must use only type, owner, and fresh_at_role",
                            }
                        )
                    cardinality = slot.get("cardinality", 1)
                    if isinstance(cardinality, bool) or not isinstance(cardinality, int) or cardinality < 1:
                        violations.append(
                            {"code": "contract.io_slot_cardinality", "path": f"{slot_path}.cardinality", "message": "I/O slot cardinality must be positive"}
                        )
                if not isinstance(steps, list) or not steps:
                    violations.append(
                        {"code": "contract.io_steps", "path": f"{path}.steps", "message": "I/O conformance requires an ordered step list"}
                    )
                    steps = []
                for step_index, step in enumerate(steps):
                    step_path = f"{path}.steps[{step_index}]"
                    if not isinstance(step, Mapping):
                        violations.append(
                            {"code": "contract.io_step_object", "path": step_path, "message": "I/O step must be an object"}
                        )
                        continue
                    if not isinstance(step.get("role"), str) or not step["role"]:
                        violations.append(
                            {"code": "contract.io_step_role", "path": f"{step_path}.role", "message": "I/O step role is required"}
                        )
                    if step.get("direction") not in {"send", "receive"}:
                        violations.append(
                            {"code": "contract.io_step_direction", "path": f"{step_path}.direction", "message": "I/O direction must be send or receive"}
                        )
                    if not isinstance(step.get("root_kind"), str) or not step["root_kind"]:
                        violations.append(
                            {"code": "contract.io_step_root", "path": f"{step_path}.root_kind", "message": "I/O step root_kind is required"}
                        )
                    referenced = step.get("contains_slots", [])
                    operators = step.get("contains_operators", [])
                    if not isinstance(referenced, list) or any(
                        not isinstance(item, str) or item not in slot_ids for item in referenced
                    ):
                        violations.append(
                            {"code": "contract.io_step_slots", "path": f"{step_path}.contains_slots", "message": "I/O step must reference declared semantic slots"}
                        )
                    if not isinstance(operators, list) or any(
                        not isinstance(item, str) or not item for item in operators
                    ):
                        violations.append(
                            {"code": "contract.io_step_operators", "path": f"{step_path}.contains_operators", "message": "I/O operators must be non-empty strings"}
                        )
                if not isinstance(row.get("exact", True), bool):
                    violations.append(
                        {"code": "contract.io_exact", "path": f"{path}.exact", "message": "I/O exact must be boolean"}
                    )

    return {
        "schema_version": CONTRACT_SCHEMA_VERSION,
        "passed": not violations,
        "violations": violations,
        "contract": contract,
        "contract_sha256": contract_sha256(contract),
        "oracle_independence_verified": oracle_independence_verified,
    }
