"""Backend-owned constrained repair decisions for verifier-guided search.

The language model chooses a registered repair template and fills only values
enumerated by a dynamic schema.  This module owns all patch metadata, copies
the parent AST, performs the bounded mutation, and checks its exact footprint
before the existing typed-patch and verifier gates run.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from copy import deepcopy
from dataclasses import asdict, dataclass
import hashlib
import json
import re
from typing import Any, Mapping, Sequence

from .property_ast import compile_property_ast
from .variable_origin import analyze_theory_variable_origins
from .vost import canonical_hash, source_sha256, validate_typed_patch


DECISION_SCHEMA_VERSION = "1.0"
FORBIDDEN_MODEL_FIELDS = frozenset(
    {"typed_patch", "changes", "unit_ast", "content", "base_source_sha256", "model_spthy"}
)


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _hash(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _reason(code: str, message: str, **facts: Any) -> dict[str, Any]:
    return {"code": code, "message": message, "facts": facts}


@dataclass(frozen=True)
class RepairTemplate:
    template_id: str
    failure_codes: tuple[str, ...]
    target_unit_kind: str
    allowed_actions: tuple[str, ...]
    mutation_footprint: Mapping[str, Any]
    postconditions: tuple[str, ...]
    forbidden_changes: tuple[str, ...]
    backend_only: bool = False
    preconditions: tuple[str, ...] = ()

    def payload(self) -> dict[str, Any]:
        value = asdict(self)
        if not value["preconditions"]:
            value["preconditions"] = (
                "failure code is compatible",
                "target unit exists in parent AST",
                "all slot values are machine-derived",
                "frozen semantics remain unchanged",
            )
        return value


class RepairTemplateRegistry:
    """Versioned, sample-independent registry of deterministic repair programs."""

    schema_version = "1.0"

    def __init__(self, templates: Sequence[RepairTemplate] | None = None) -> None:
        rows = list(templates or self.default_templates())
        self._templates = {row.template_id: row for row in rows}
        if len(self._templates) != len(rows):
            raise ValueError("repair template ids must be unique")

    @staticmethod
    def default_templates() -> tuple[RepairTemplate, ...]:
        frozen = (
            "protocol_ir", "tamarin_plan", "message_order", "roles", "builtins",
            "security_goals", "fact_signatures", "action_signatures",
        )
        return (
            RepairTemplate("rule.bind_fresh_variable.v1", ("source.rule_variable_binding", "source.missing_fresh", "source.fresh.missing"), "rule", ("replace_rule",), {"max_changed_units": 1, "allowed_paths": ["premises"]}, ("selected variable is bound by Fr",), frozen),
            RepairTemplate("rule.bind_input_variable.v1", ("source.rule_variable_binding", "source.network_input_binding", "source.network.missing"), "rule", ("replace_rule",), {"max_changed_units": 1, "allowed_paths": ["premises"]}, ("selected variable is bound by In",), frozen),
            RepairTemplate("rule.bind_from_state_fact.v1", ("source.rule_variable_binding", "source.state_binding", "source.variable.unbound"), "rule", ("replace_rule",), {"max_changed_units": 1, "allowed_paths": ["premises"]}, ("selected predecessor state is consumed",), frozen),
            RepairTemplate("rule.bind_persistent_fact.v1", ("source.persistent_fact.missing", "source.variable.unbound"), "rule", ("replace_rule",), {"max_changed_units": 1, "allowed_paths": ["premises"]}, ("selected persistent fact is consumed with frozen ownership",), frozen),
            RepairTemplate("rule.correct_fact_arity.v1", ("codegen.fact.action_shape", "codegen.fact.state_shape", "search.patch.action_signature", "search.patch.state_signature", "source.fact_arity"), "rule", ("replace_rule",), {"max_changed_units": 1, "allowed_paths": ["premises", "actions", "conclusions"]}, ("fact arity matches frozen signature",), frozen),
            RepairTemplate("rule.restore_linear_state_flow.v1", ("codegen.rule.consumes", "codegen.rule.produces", "source.state_lifecycle"), "rule", ("replace_rule",), {"max_changed_units": 1, "allowed_paths": ["premises", "conclusions"]}, ("linear state flow matches frozen plan",), frozen),
            RepairTemplate("rule.restore_state_argument.v1", ("source.state.variable_dropped", "source.fact.arity", "source.fact.argument_mapping"), "rule", ("replace_rule",), {"max_changed_units": 1, "allowed_paths": ["premises", "conclusions"]}, ("required state payload is preserved at its frozen semantic position",), frozen),
            RepairTemplate("lemma.recompile_from_property_ast.v1", ("codegen.lemma.actions", "codegen.lemma.action_shape", "source.lemma_mapping"), "lemma", ("replace_lemma",), {"max_changed_units": 1, "allowed_paths": ["formula", "trace_quantifier", "attributes"]}, ("lemma equals backend PropertyAST compilation",), frozen),
            RepairTemplate("lemma.correct_action_mapping.v1", ("codegen.lemma.actions", "source.lemma_mapping"), "lemma", ("replace_lemma",), {"max_changed_units": 1, "allowed_paths": ["formula"]}, ("lemma action set matches frozen plan",), frozen),
            RepairTemplate("patch.rebind_parent_metadata.v1", ("vost.patch.base_hash", "vost.patch.obligation", "vost.patch.schema", "vost.patch.effects"), "metadata", (), {"max_changed_units": 0, "allowed_paths": []}, ("metadata is supplied by backend",), frozen, True),
        )

    def get(self, template_id: str) -> RepairTemplate | None:
        return self._templates.get(template_id)

    def all(self) -> list[dict[str, Any]]:
        return [self._templates[key].payload() for key in sorted(self._templates)]


class FailureNormalizer:
    """Normalize checker aliases and classify whether a source patch is allowed."""

    _ALIASES = {
        "ir.compromise_action": "ir.compromise_action",
        "ir.message_order": "ir.message_order",
        "ir.roles": "ir.roles",
        "ir.builtins": "ir.crypto_primitive",
        "ir.goal_lemma_map": "ir.security_goal",
        "cot.tamarin_plan": "plan.ir_mismatch",
        "search.patch.frozen_lemma": "repair.target.frozen",
        "vost.patch.base_hash": "vost.patch.base_hash",
        "vost.patch.obligation": "vost.patch.obligation",
        "vost.patch.obligation_unknown": "vost.patch.obligation",
        "vost.patch.schema": "vost.patch.schema",
        "vost.patch.effects": "vost.patch.effects",
    }
    UPSTREAM = frozenset(
        {"ir.compromise_action", "ir.message_order", "ir.roles", "ir.crypto_primitive", "ir.security_goal", "plan.ir_mismatch", "repair.target.frozen"}
    )
    BACKEND_METADATA = frozenset(
        {"vost.patch.base_hash", "vost.patch.obligation", "vost.patch.schema", "vost.patch.effects"}
    )

    def normalize(self, codes: Sequence[str], diagnostics: Mapping[str, Any] | None = None) -> dict[str, Any]:
        values: list[str] = []
        for raw in codes:
            code = str(raw).strip()
            if not code:
                continue
            normalized = self._ALIASES.get(code, code)
            if code.startswith("verifier.") and code.endswith(".timeout"):
                normalized = "verifier.timeout_unstructured"
            values.append(normalized)
        for item in _diagnostic_violations(diagnostics or {}):
            code = item.get("code")
            if isinstance(code, str):
                values.append(self._ALIASES.get(code, code))
        unique = list(dict.fromkeys(values))
        upstream = [code for code in unique if code in self.UPSTREAM]
        metadata = [code for code in unique if code in self.BACKEND_METADATA]
        timeout_only = bool(unique) and all("timeout" in code for code in unique)
        return {
            "schema_version": "1.0",
            "failure_codes": unique,
            "classification": (
                "upstream_regeneration_required" if upstream else
                "no_safe_template" if timeout_only else
                "constrained_repair"
            ),
            "upstream_codes": upstream,
            "backend_repaired_codes": metadata,
            "backend_repair": (
                {"template_id": "patch.rebind_parent_metadata.v1", "changed_source_units": 0}
                if metadata else None
            ),
        }


def _diagnostic_violations(raw: Any) -> list[Mapping[str, Any]]:
    found: list[Mapping[str, Any]] = []
    if isinstance(raw, Mapping):
        if isinstance(raw.get("code"), str):
            found.append(raw)
        for value in raw.values():
            found.extend(_diagnostic_violations(value))
    elif isinstance(raw, list):
        for value in raw:
            found.extend(_diagnostic_violations(value))
    return found


_TERM_VAR = re.compile(r"(?<![A-Za-z0-9_])([~$]?[A-Za-z][A-Za-z0-9_]*)")
_RESERVED = frozenset({"Fr", "In", "Out", "K", "T", "F"})


def _term_variables(value: Any) -> set[str]:
    if not isinstance(value, str):
        return set()
    return {token for token in _TERM_VAR.findall(value) if token not in _RESERVED and not token.startswith("'")}


def _fact_args(fact: Mapping[str, Any]) -> list[str]:
    args = fact.get("arguments", [])
    return [str(item) for item in args] if isinstance(args, list) else []


def _unit_map(parent_node: Mapping[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    units = parent_node.get("codegen_units", [])
    result: dict[tuple[str, str], dict[str, Any]] = {}
    if isinstance(units, list):
        for unit in units:
            if isinstance(unit, Mapping) and unit.get("kind") in {"rule", "lemma", "source_lemma"} and isinstance(unit.get("name"), str):
                kind = "lemma" if unit.get("kind") == "source_lemma" else str(unit["kind"])
                result[(kind, str(unit["name"]))] = deepcopy(dict(unit))
    return result


def _rule_analysis(unit: Mapping[str, Any]) -> dict[str, Any]:
    premises = [row for row in unit.get("premises", []) if isinstance(row, Mapping)] if isinstance(unit.get("premises"), list) else []
    actions = [row for row in unit.get("actions", []) if isinstance(row, Mapping)] if isinstance(unit.get("actions"), list) else []
    conclusions = [row for row in unit.get("conclusions", []) if isinstance(row, Mapping)] if isinstance(unit.get("conclusions"), list) else []
    bound: set[str] = set()
    used: set[str] = set()
    for row in premises:
        for arg in _fact_args(row):
            bound.update(_term_variables(arg))
    for binding in unit.get("let_bindings", []):
        if isinstance(binding, Mapping):
            if isinstance(binding.get("name"), str):
                bound.add(str(binding["name"]))
            used.update(_term_variables(binding.get("term")))
    for row in [*actions, *conclusions]:
        for arg in _fact_args(row):
            used.update(_term_variables(arg))
    return {"bound": sorted(bound), "used": sorted(used), "unbound": sorted(used - bound)}


def _fact_signatures(protocol_ir: Mapping[str, Any]) -> dict[str, tuple[int, bool, str]]:
    result: dict[str, tuple[int, bool, str]] = {}
    for kind, field in (("action", "action_facts"), ("state", "state_facts")):
        for row in protocol_ir.get(field, []):
            if isinstance(row, Mapping) and isinstance(row.get("name"), str) and isinstance(row.get("arity"), int):
                result[str(row["name"])] = (int(row["arity"]), bool(row.get("persistent", False)), kind)
    return result


def _slot_schema(properties: Mapping[str, Any], required: Sequence[str]) -> dict[str, Any]:
    return {"type": "object", "properties": dict(properties), "required": list(required), "additionalProperties": False}


class ConstrainedRepairDecisionEngine:
    """Eligibility, schema, validation, compilation, and diff gate in one facade."""

    def __init__(self, registry: RepairTemplateRegistry | None = None) -> None:
        self.registry = registry or RepairTemplateRegistry()
        self.normalizer = FailureNormalizer()

    def prepare(
        self, *, parent_node: Mapping[str, Any], protocol_ir: Mapping[str, Any],
        tamarin_plan: Mapping[str, Any], property_ast: Mapping[str, Any] | None,
        machine_diagnostics: Mapping[str, Any], target_obligation: str,
        frozen_lemmas: Sequence[str], strategy: str,
    ) -> dict[str, Any]:
        normalized = self.normalizer.normalize(parent_node.get("failure_codes", []), machine_diagnostics)
        requested_failure_codes = set(normalized["failure_codes"])
        origin_analysis = analyze_theory_variable_origins(
            [row for row in parent_node.get("codegen_units", []) if isinstance(row, Mapping)],
            protocol_ir=protocol_ir, tamarin_plan=tamarin_plan,
        )
        if normalized["classification"] == "upstream_regeneration_required":
            return {"failure_normalization": normalized, "origin_analysis": origin_analysis, "available_templates": [], "decision_schema": self._terminal_schema(), "automatic_decision": {"schema_version": "1.0", "decision": "upstream_regeneration_required", "upstream_stage": self._upstream_stage(normalized["upstream_codes"]), "reason_codes": ["repair.upstream_required", *normalized["upstream_codes"]], "public_explanation": "The failure changes frozen upstream semantics."}}
        if normalized["classification"] == "no_safe_template":
            return {"failure_normalization": normalized, "origin_analysis": origin_analysis, "available_templates": [], "decision_schema": self._terminal_schema(), "automatic_decision": {"schema_version": "1.0", "decision": "no_safe_template", "reason_codes": ["repair.source.ambiguous"], "public_explanation": "No deterministic structural diagnosis is available."}}

        normalized["failure_codes"] = list(dict.fromkeys([
            *normalized["failure_codes"], *origin_analysis["failure_codes"]
        ]))
        candidates = self._candidates(parent_node, protocol_ir, tamarin_plan, property_ast, target_obligation, frozen_lemmas)
        origin_candidates = [
            dict(row) for row in origin_analysis.get("repair_candidates", [])
            if isinstance(row, Mapping) and row.get("repairability") in {"deterministic", "slot_filling"}
        ]
        deterministic_candidates = [row for row in origin_candidates if row.get("repairability") == "deterministic"]
        specific_origin_codes = {
            code for code in requested_failure_codes
            if code.startswith("source.") and code != "source.rule_variable_binding"
        }
        matching_candidates = [
            row for row in deterministic_candidates
            if specific_origin_codes & set(row.get("reason_codes", []))
        ]
        if matching_candidates:
            deterministic_candidates = matching_candidates
        if len(deterministic_candidates) == 1:
            candidate = deterministic_candidates[0]
            option = {"target_unit": candidate["target_unit"], **dict(candidate["payload"])}
            option["origin_proof"] = dict(candidate.get("origin_proof", {}))
            option["option_id"] = str(candidate["candidate_id"])
            candidates[str(candidate["template_id"])] = [option]
        else:
            grouped_origin_options: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for candidate in origin_candidates:
                if candidate.get("repairability") != "slot_filling":
                    continue
                option = {"target_unit": candidate["target_unit"], **dict(candidate["payload"])}
                option["origin_proof"] = dict(candidate.get("origin_proof", {}))
                option["option_id"] = str(candidate["candidate_id"])
                grouped_origin_options[str(candidate["template_id"])].append(option)
            for template_id, options in grouped_origin_options.items():
                if len(options) > 1:
                    candidates[template_id] = sorted(options, key=lambda row: row["option_id"])
        codes = set(normalized["failure_codes"])
        available: list[dict[str, Any]] = []
        for template_id in sorted(candidates):
            template = self.registry.get(template_id)
            if template is None:
                continue
            matched = sorted(codes & set(template.failure_codes))
            # Verifier failures may select structural candidates only when a
            # deterministic candidate exists; no free-form structural rewrite.
            verifier_failure = any(code.startswith("verifier.") for code in codes)
            if not matched and not verifier_failure and not template.backend_only:
                continue
            if template.backend_only:
                continue
            if strategy == "property_mapping_repair" and template.target_unit_kind != "lemma":
                continue
            if strategy == "binding_and_lifecycle_repair" and template.target_unit_kind != "rule":
                continue
            slot_rows = candidates[template_id]
            if slot_rows:
                available.append({"template": template.payload(), "failure_code_matches": matched, "options": slot_rows})
        schema = self._decision_schema(available)
        automatic = None
        if len(deterministic_candidates) == 1 and available:
            selected_id = str(deterministic_candidates[0]["template_id"])
            selected = next((row for row in available if row["template"]["template_id"] == selected_id), None)
            if selected:
                option = selected["options"][0]
                automatic = {
                    "schema_version": "1.0", "decision": "apply_template",
                    "template_id": selected_id, "target_unit": option["target_unit"],
                    "slots": {"option_id": option["option_id"]},
                    "reason_codes": list(deterministic_candidates[0].get("reason_codes", [])),
                    "public_explanation": "Machine provenance proves one deterministic repair.",
                }
        elif not available:
            upstream_records = [
                record
                for report in origin_analysis.get("rules", [])
                if isinstance(report, Mapping)
                for record in report.get("variables", {}).values()
                if isinstance(record, Mapping)
                and record.get("repairability") == "upstream_required"
                and record.get("status") != "bound"
            ]
            lifecycle_upstream = [
                row for row in origin_analysis.get("state_lifecycle", {}).get("violations", [])
                if isinstance(row, Mapping)
                and row.get("facts", {}).get("repairability") == "upstream_required"
            ]
            if upstream_records or lifecycle_upstream:
                state_related = bool(lifecycle_upstream) or any(
                    record.get("expected_origin", {}).get("origin") == "linear_state"
                    for record in upstream_records
                )
                automatic = {
                    "schema_version": "1.0", "decision": "upstream_regeneration_required",
                    "upstream_stage": "tamarin_plan" if state_related else "protocol_ir",
                    "reason_codes": ["repair.upstream_required", *normalized["failure_codes"]],
                    "public_explanation": "The frozen provenance is missing, conflicting, or insufficient for a unique local repair.",
                }
            else:
                automatic = {"schema_version": "1.0", "decision": "no_safe_template", "reason_codes": ["repair.template.ineligible"], "public_explanation": "No registered template satisfies the machine-derived preconditions."}
        return {"failure_normalization": normalized, "origin_analysis": origin_analysis, "available_templates": available, "decision_schema": schema, "automatic_decision": automatic}

    @staticmethod
    def _upstream_stage(codes: Sequence[str]) -> str:
        if any(code.startswith("plan.") for code in codes):
            return "tamarin_plan"
        if any(code.startswith("repair.target") for code in codes):
            return "property_ast"
        return "protocol_ir"

    @staticmethod
    def _terminal_schema() -> dict[str, Any]:
        common = {
            "schema_version": {"const": "1.0"},
            "reason_codes": {"type": "array", "items": {"type": "string"}},
            "public_explanation": {"type": "string"},
        }
        return {
            "oneOf": [
                {"type": "object", "additionalProperties": False, "properties": {**common, "decision": {"const": "no_safe_template"}}, "required": ["schema_version", "decision", "reason_codes", "public_explanation"]},
                {"type": "object", "additionalProperties": False, "properties": {**common, "decision": {"const": "upstream_regeneration_required"}, "upstream_stage": {"enum": ["protocol_ir", "tamarin_plan", "property_ast"]}}, "required": ["schema_version", "decision", "upstream_stage", "reason_codes", "public_explanation"]},
            ]
        }

    def _decision_schema(self, available: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        choices: list[dict[str, Any]] = []
        for row in available:
            template = row["template"]
            options = row["options"]
            targets = sorted({str(option["target_unit"]) for option in options})
            option_ids = sorted(str(option["option_id"]) for option in options)
            choices.append({"type": "object", "additionalProperties": False, "properties": {"schema_version": {"const": "1.0"}, "decision": {"const": "apply_template"}, "template_id": {"const": template["template_id"]}, "target_unit": {"enum": targets}, "slots": _slot_schema({"option_id": {"enum": option_ids}}, ["option_id"]), "reason_codes": {"type": "array", "items": {"type": "string"}}, "public_explanation": {"type": "string"}}, "required": ["schema_version", "decision", "template_id", "target_unit", "slots", "reason_codes", "public_explanation"]})
        return {"$schema": "https://json-schema.org/draft/2020-12/schema", "oneOf": [*choices, self._terminal_schema()]}

    def _candidates(self, parent_node: Mapping[str, Any], protocol_ir: Mapping[str, Any], tamarin_plan: Mapping[str, Any], property_ast: Mapping[str, Any] | None, target_obligation: str, frozen_lemmas: Sequence[str]) -> dict[str, list[dict[str, Any]]]:
        units = _unit_map(parent_node)
        plan_rules = {str(row.get("name")): row for row in tamarin_plan.get("rules", []) if isinstance(row, Mapping) and isinstance(row.get("name"), str)}
        state_specs = {str(row.get("name")): row for row in protocol_ir.get("state_facts", []) if isinstance(row, Mapping) and isinstance(row.get("name"), str)}
        signatures = _fact_signatures(protocol_ir)
        result: dict[str, list[dict[str, Any]]] = {row["template_id"]: [] for row in self.registry.all()}
        for (kind, name), unit in sorted(units.items()):
            if kind != "rule":
                continue
            analysis = _rule_analysis(unit)
            plan = plan_rules.get(name, {})
            unbound = analysis["unbound"]
            fresh_names = [str(value) for value in plan.get("fresh_values", []) if isinstance(value, str)]
            for variable in unbound:
                canonical = variable.lstrip("~$")
                if variable.startswith("~") and canonical in {value.lstrip("~$") for value in fresh_names}:
                    self._add_option(result, "rule.bind_fresh_variable.v1", name, {"kind": "fresh", "variable": variable, "term": "~" + canonical})
                if plan.get("network_inputs"):
                    self._add_option(result, "rule.bind_input_variable.v1", name, {"kind": "network_input", "variable": variable, "term": variable})
                for state_name in plan.get("consumes_state", []):
                    spec = state_specs.get(str(state_name))
                    if not spec:
                        continue
                    args = [str(item) for item in spec.get("parameters", [])]
                    if canonical in {item.lstrip("~$") for item in args}:
                        mapped = [variable if item.lstrip("~$") == canonical else item for item in args]
                        self._add_option(result, "rule.bind_from_state_fact.v1", name, {"kind": "state", "variable": variable, "fact": str(state_name), "arguments": mapped, "persistent": bool(spec.get("persistent", False))})
            for field in ("premises", "actions", "conclusions"):
                rows = unit.get(field, [])
                if not isinstance(rows, list):
                    continue
                for index, fact in enumerate(rows):
                    if not isinstance(fact, Mapping) or str(fact.get("name")) not in signatures:
                        continue
                    fact_name = str(fact["name"])
                    arity, persistent, fact_kind = signatures[fact_name]
                    args = _fact_args(fact)
                    if len(args) == arity:
                        continue
                    safe_existing = [
                        value for value in args
                        if not _term_variables(value) or _term_variables(value) <= set(analysis["bound"])
                    ]
                    pool = list(dict.fromkeys([*safe_existing, *analysis["bound"]]))
                    # Never synthesize a variable name.  An arity repair is
                    # eligible only when every argument comes from the parent
                    # AST or an explicitly declared IR parameter.
                    if len(pool) >= arity:
                        corrected = pool[:arity]
                        self._add_option(result, "rule.correct_fact_arity.v1", name, {"kind": "fact_arity", "field": field, "index": index, "fact": fact_name, "arguments": corrected, "persistent": persistent})
            expected = (("premises", "consumes_state"), ("conclusions", "produces_state"))
            for field, plan_field in expected:
                rows = unit.get(field, []) if isinstance(unit.get(field), list) else []
                observed = {str(row.get("name")) for row in rows if isinstance(row, Mapping)}
                for fact_name in plan.get(plan_field, []):
                    if str(fact_name) in observed or str(fact_name) not in state_specs:
                        continue
                    spec = state_specs[str(fact_name)]
                    args = [str(value) for value in spec.get("parameters", [])]
                    self._add_option(result, "rule.restore_linear_state_flow.v1", name, {"kind": "state_flow", "field": field, "fact": str(fact_name), "arguments": args, "persistent": bool(spec.get("persistent", False))})

        if isinstance(property_ast, Mapping):
            compiled = compile_property_ast(property_ast, protocol_ir, expected_lemmas=[str(row.get("name")) for row in tamarin_plan.get("lemmas", []) if isinstance(row, Mapping) and isinstance(row.get("name"), str)])
            if compiled.get("passed"):
                frozen = set(frozen_lemmas)
                for unit in compiled.get("lemma_units", []):
                    if not isinstance(unit, Mapping) or not isinstance(unit.get("name"), str):
                        continue
                    name = str(unit["name"])
                    if name in frozen:
                        continue
                    option = {"kind": "property_ast", "lemma": name, "unit_ast": dict(unit)}
                    self._add_option(result, "lemma.recompile_from_property_ast.v1", name, option)
                    self._add_option(result, "lemma.correct_action_mapping.v1", name, option)
        return result

    @staticmethod
    def _add_option(result: dict[str, list[dict[str, Any]]], template_id: str, target: str, payload: Mapping[str, Any]) -> None:
        option = {"target_unit": target, **deepcopy(dict(payload))}
        option["option_id"] = _hash({"template_id": template_id, **option})[:20]
        result[template_id].append(option)

    def validate_decision(self, raw: Any, prepared: Mapping[str, Any]) -> dict[str, Any]:
        violations: list[dict[str, Any]] = []
        if not isinstance(raw, Mapping):
            return {"passed": False, "violations": [_reason("repair.decision.object", "decision must be an object")], "decision": {}}
        decision = deepcopy(dict(raw))
        forbidden = sorted(set(decision) & FORBIDDEN_MODEL_FIELDS)
        if forbidden:
            violations.append(_reason("repair.decision.forbidden", "model output contains backend-owned fields", fields=forbidden))
        kind = decision.get("decision")
        common = {"schema_version", "decision", "reason_codes", "public_explanation"}
        allowed = common | ({"template_id", "target_unit", "slots"} if kind == "apply_template" else {"upstream_stage"} if kind == "upstream_regeneration_required" else set())
        extra = sorted(set(decision) - allowed)
        if extra:
            violations.append(_reason("repair.slot.extra", "decision contains extra fields", fields=extra))
        if decision.get("schema_version") != DECISION_SCHEMA_VERSION:
            violations.append(_reason("repair.decision.schema", "schema_version must equal 1.0"))
        if kind not in {"apply_template", "upstream_regeneration_required", "no_safe_template"}:
            violations.append(_reason("repair.decision.kind", "unknown repair decision"))
        if kind == "upstream_regeneration_required" and decision.get("upstream_stage") not in {
            "protocol_ir", "tamarin_plan", "property_ast"
        }:
            violations.append(_reason("repair.slot.enum", "upstream_stage is outside the allowed enum"))
        if not isinstance(decision.get("reason_codes"), list) or any(not isinstance(x, str) for x in decision.get("reason_codes", [])):
            violations.append(_reason("repair.slot.type", "reason_codes must be a string list"))
        if not isinstance(decision.get("public_explanation"), str):
            violations.append(_reason("repair.slot.type", "public_explanation must be a string"))
        if kind == "apply_template":
            available = {str(row["template"]["template_id"]): row for row in prepared.get("available_templates", []) if isinstance(row, Mapping)}
            template_id = decision.get("template_id")
            if self.registry.get(str(template_id)) is None:
                violations.append(_reason("repair.template.unknown", "template_id is not registered", template_id=template_id))
            elif str(template_id) not in available:
                violations.append(_reason("repair.template.ineligible", "template preconditions are not satisfied", template_id=template_id))
            else:
                row = available[str(template_id)]
                slots = decision.get("slots")
                if not isinstance(slots, Mapping):
                    violations.append(_reason("repair.slot.type", "slots must be an object"))
                else:
                    extra_slots = sorted(set(slots) - {"option_id"})
                    if extra_slots:
                        violations.append(_reason("repair.slot.extra", "slots contains extra fields", fields=extra_slots))
                    option_id = slots.get("option_id")
                    options = {str(option["option_id"]): option for option in row["options"]}
                    if option_id not in options:
                        violations.append(_reason("repair.slot.enum", "option_id is outside the dynamic enum", observed=option_id, allowed=sorted(options)))
                    elif decision.get("target_unit") != options[str(option_id)]["target_unit"]:
                        violations.append(_reason("repair.target.diagnostic_mismatch", "target unit does not match selected machine option"))
        return {"schema_version": "1.0", "passed": not violations, "violations": violations, "decision": decision, "decision_signature": self.decision_signature(decision)}

    @staticmethod
    def decision_signature(decision: Mapping[str, Any]) -> str:
        return _hash({key: decision.get(key) for key in ("decision", "template_id", "target_unit", "slots", "upstream_stage")})

    def compile_repair_decision(self, decision: Mapping[str, Any], prepared: Mapping[str, Any], parent_node: Mapping[str, Any], protocol_ir: Mapping[str, Any], tamarin_plan: Mapping[str, Any], property_ast: Mapping[str, Any] | None, machine_diagnostics: Mapping[str, Any]) -> dict[str, Any]:
        validation = self.validate_decision(decision, prepared)
        if not validation["passed"]:
            raise ValueError("invalid repair decision: " + ", ".join(item["code"] for item in validation["violations"]))
        if decision.get("decision") != "apply_template":
            raise ValueError("terminal repair decisions do not compile to patches")
        template_id = str(decision["template_id"])
        available = {str(row["template"]["template_id"]): row for row in prepared["available_templates"]}
        options = {str(row["option_id"]): row for row in available[template_id]["options"]}
        option = options[str(decision["slots"]["option_id"])]
        units = _unit_map(parent_node)
        target = str(option["target_unit"])
        kind = "lemma" if template_id.startswith("lemma.") else "rule"
        parent_unit = units.get((kind, target))
        if parent_unit is None:
            raise ValueError("repair target AST is not present in parent node")
        new_unit = deepcopy(parent_unit)
        if template_id in {"rule.bind_fresh_variable.v1", "rule.bind_input_variable.v1"}:
            fact = {"name": "Fr" if option["kind"] == "fresh" else "In", "arguments": [deepcopy(option["term"])], "persistent": False}
            if fact not in new_unit.setdefault("premises", []):
                new_unit["premises"].append(fact)
        elif template_id in {"rule.bind_from_state_fact.v1", "rule.bind_persistent_fact.v1"}:
            fact = {"name": option["fact"], "arguments": list(option["arguments"]), "persistent": bool(option["persistent"])}
            if fact not in new_unit.setdefault("premises", []):
                new_unit["premises"].append(fact)
        elif template_id == "rule.correct_fact_arity.v1":
            new_unit[str(option["field"])][int(option["index"])] = {"name": option["fact"], "arguments": list(option["arguments"]), "persistent": bool(option["persistent"])}
        elif template_id == "rule.restore_linear_state_flow.v1":
            new_unit.setdefault(str(option["field"]), []).append({"name": option["fact"], "arguments": list(option["arguments"]), "persistent": bool(option["persistent"])})
        elif template_id == "rule.restore_state_argument.v1":
            field = str(option["field"])
            index = int(option["index"])
            fact = deepcopy(dict(new_unit[field][index]))
            arguments = list(fact.get("arguments", []))
            position = int(option["argument_index"])
            if position > len(arguments):
                raise ValueError("state argument repair cannot skip semantic positions")
            if position == len(arguments):
                arguments.append(str(option["term"]))
            else:
                arguments[position] = str(option["term"])
            fact["arguments"] = arguments
            new_unit[field][index] = fact
        elif template_id.startswith("lemma."):
            new_unit = deepcopy(dict(option["unit_ast"]))
        template = self.registry.get(template_id)
        assert template is not None
        operation = template.allowed_actions[0]
        patch = {"schema_version": "2.0", "target_obligation": str(parent_node.get("target_obligation") or (parent_node.get("open_obligations") or ["Tamarin_check"])[0]), "base_source_sha256": source_sha256(str(parent_node["source"])), "changes": [{"operation": operation, "target_name": target, "unit_ast": new_unit}], "expected_effects": list(template.postconditions)}
        report = validate_typed_patch(patch, base_source=str(parent_node["source"]), allowed_obligations=parent_node.get("open_obligations", []))
        if not report["passed"]:
            raise ValueError("compiled patch failed typed schema: " + ", ".join(item["code"] for item in report["violations"]))
        return patch

    def diff_invariant_report(self, *, decision: Mapping[str, Any], patch: Mapping[str, Any], parent_node: Mapping[str, Any], protocol_ir: Mapping[str, Any], tamarin_plan: Mapping[str, Any], frozen_lemmas: Sequence[str]) -> dict[str, Any]:
        violations: list[dict[str, Any]] = []
        template = self.registry.get(str(decision.get("template_id")))
        if template is None:
            return {"passed": False, "violations": [_reason("repair.template.unknown", "unknown template")]}
        changes = patch.get("changes", [])
        if not isinstance(changes, list) or len(changes) > int(template.mutation_footprint["max_changed_units"]):
            violations.append(_reason("repair.diff.changed_units", "compiled patch exceeds template unit limit"))
        units = _unit_map(parent_node)
        for change in changes if isinstance(changes, list) else []:
            if not isinstance(change, Mapping) or not isinstance(change.get("unit_ast"), Mapping):
                continue
            target = str(change.get("target_name"))
            kind = "lemma" if "lemma" in str(change.get("operation")) else "rule"
            before = units.get((kind, target), {})
            after = change["unit_ast"]
            changed = sorted(_changed_paths(before, after))
            allowed = tuple(str(path) for path in template.mutation_footprint["allowed_paths"])
            outside = [path for path in changed if not any(path == prefix or path.startswith(prefix + ".") or path.startswith(prefix + "[") for prefix in allowed)]
            if outside:
                violations.append(_reason("repair.diff.outside_footprint", "AST fields changed outside template footprint", paths=outside))
            if kind == "lemma" and target in set(frozen_lemmas) and _canonical(before) != _canonical(after):
                violations.append(_reason("repair.target.frozen", "frozen lemma cannot be modified", lemma=target))
            if kind == "rule":
                violations.extend(_signature_diff(before, after, protocol_ir, tamarin_plan))
                before_builtins = Counter(
                    str(row.get("name")) for row in before.get("premises", [])
                    if isinstance(row, Mapping) and row.get("name") in {"Fr", "In"}
                )
                after_builtins = Counter(
                    str(row.get("name")) for row in after.get("premises", [])
                    if isinstance(row, Mapping) and row.get("name") in {"Fr", "In"}
                )
                added_fr = after_builtins["Fr"] - before_builtins["Fr"]
                added_in = after_builtins["In"] - before_builtins["In"]
                if template.template_id == "rule.bind_fresh_variable.v1":
                    if added_fr != 1 or added_in != 0:
                        violations.append(_reason("repair.diff.fresh_binding", "fresh template may add exactly one Fr and no In", added_fr=added_fr, added_in=added_in))
                elif template.template_id == "rule.bind_input_variable.v1":
                    if added_in != 1 or added_fr != 0:
                        violations.append(_reason("repair.diff.network_binding", "network template may add exactly one complete In and no Fr", added_fr=added_fr, added_in=added_in))
                elif added_in > 0:
                    violations.append(_reason("repair.diff.extra_network_input", "non-network template cannot add an In premise", added_in=added_in))
        frozen_semantics = {
            "messages": protocol_ir.get("messages", []),
            "roles": protocol_ir.get("roles", []),
            "builtins": protocol_ir.get("builtins", []),
            "security_goals": protocol_ir.get("security_goals", protocol_ir.get("goal_lemma_map", [])),
            "action_facts": protocol_ir.get("action_facts", []),
            "state_facts": protocol_ir.get("state_facts", []),
        }
        return {"schema_version": "1.0", "passed": not violations, "violations": violations, "protocol_ir_sha256": canonical_hash(protocol_ir), "tamarin_plan_sha256": canonical_hash(tamarin_plan), "frozen_semantics_sha256": canonical_hash(frozen_semantics), "template_id": template.template_id, "mutation_footprint": deepcopy(dict(template.mutation_footprint))}


def _changed_paths(before: Any, after: Any, prefix: str = "") -> set[str]:
    if type(before) is not type(after):
        return {prefix or "$"}
    if isinstance(before, Mapping):
        found: set[str] = set()
        for key in set(before) | set(after):
            child = f"{prefix}.{key}" if prefix else str(key)
            if key not in before or key not in after:
                found.add(child)
            else:
                found.update(_changed_paths(before[key], after[key], child))
        return found
    if isinstance(before, list):
        found: set[str] = set()
        for index in range(max(len(before), len(after))):
            child = f"{prefix}[{index}]"
            if index >= len(before) or index >= len(after):
                found.add(child)
            else:
                found.update(_changed_paths(before[index], after[index], child))
        return found
    return set() if before == after else {prefix or "$"}


def _signature_diff(before: Mapping[str, Any], after: Mapping[str, Any], protocol_ir: Mapping[str, Any], tamarin_plan: Mapping[str, Any]) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    signatures = _fact_signatures(protocol_ir)
    for field in ("premises", "actions", "conclusions"):
        for fact in after.get(field, []) if isinstance(after.get(field), list) else []:
            if not isinstance(fact, Mapping):
                continue
            name = str(fact.get("name"))
            if name in {"Fr", "In", "Out"}:
                continue
            expected = signatures.get(name)
            observed = len(_fact_args(fact))
            if expected is None or expected[0] != observed:
                code = "repair.diff.action_signature" if field == "actions" else "repair.diff.fact_signature"
                violations.append(_reason(code, "compiled repair changes a frozen signature", name=name, expected=expected[0] if expected else None, observed=observed))
    planned = next((row for row in tamarin_plan.get("rules", []) if isinstance(row, Mapping) and row.get("name") == after.get("name")), {})
    required_actions = {str(x) for x in planned.get("emits_actions", [])}
    observed_actions = {str(row.get("name")) for row in after.get("actions", []) if isinstance(row, Mapping)} if isinstance(after.get("actions"), list) else set()
    missing = sorted(required_actions - observed_actions)
    if missing:
        violations.append(_reason("repair.diff.honest_action_removed", "honest trace actions were removed", actions=missing))
    return violations


def repair_decision_system_prompt() -> str:
    return (
        "You are a constrained repair decision selector. Return exactly one JSON object. "
        "Choose only an available template and only slot values allowed by the supplied dynamic schema. "
        "Never output Tamarin source, a theory, changes, unit_ast, content, base_source_sha256, a typed patch, "
        "private chain-of-thought, a score, or a verification claim. Never guess a variable source or modify "
        "frozen semantics. For IR/Plan errors return upstream_regeneration_required; when uncertain return "
        "no_safe_template."
    )


def compile_repair_decision(
    decision: Mapping[str, Any], prepared: Mapping[str, Any], parent_node: Mapping[str, Any],
    protocol_ir: Mapping[str, Any], tamarin_plan: Mapping[str, Any],
    property_ast: Mapping[str, Any] | None, machine_diagnostics: Mapping[str, Any],
    *, engine: ConstrainedRepairDecisionEngine | None = None,
) -> dict[str, Any]:
    """Public deterministic compiler entry point used by search and tests."""

    return (engine or ConstrainedRepairDecisionEngine()).compile_repair_decision(
        decision, prepared, parent_node, protocol_ir, tamarin_plan, property_ast,
        machine_diagnostics,
    )


class TemplateEligibilityEngine:
    """Named architecture boundary for eligibility plus precondition checks."""

    def __init__(self, engine: ConstrainedRepairDecisionEngine | None = None) -> None:
        self.engine = engine or ConstrainedRepairDecisionEngine()

    def evaluate(self, **kwargs: Any) -> dict[str, Any]:
        return self.engine.prepare(**kwargs)


class DynamicSlotSchemaBuilder(TemplateEligibilityEngine):
    """Expose the per-state JSON Schema produced by eligibility analysis."""

    def build(self, **kwargs: Any) -> dict[str, Any]:
        return self.evaluate(**kwargs)["decision_schema"]


class RepairDecisionValidator:
    def __init__(self, engine: ConstrainedRepairDecisionEngine | None = None) -> None:
        self.engine = engine or ConstrainedRepairDecisionEngine()

    def validate(self, decision: Any, prepared: Mapping[str, Any]) -> dict[str, Any]:
        return self.engine.validate_decision(decision, prepared)


class TypedPatchCompiler:
    def __init__(self, engine: ConstrainedRepairDecisionEngine | None = None) -> None:
        self.engine = engine or ConstrainedRepairDecisionEngine()

    def compile(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return self.engine.compile_repair_decision(*args, **kwargs)


class PatchDiffInvariantChecker:
    def __init__(self, engine: ConstrainedRepairDecisionEngine | None = None) -> None:
        self.engine = engine or ConstrainedRepairDecisionEngine()

    def check(self, **kwargs: Any) -> dict[str, Any]:
        return self.engine.diff_invariant_report(**kwargs)


def compile_origin_repair(
    candidate: Mapping[str, Any], *, parent_ast: Sequence[Mapping[str, Any]] | Mapping[str, Any],
    parent_source_sha256: str, target_obligation: str,
    registry: RepairTemplateRegistry | None = None,
) -> dict[str, Any]:
    """Compile one machine-proven Level-1 origin candidate without a model call."""

    template_registry = registry or RepairTemplateRegistry()
    template_id = str(candidate.get("template_id", ""))
    template = template_registry.get(template_id)
    if template is None or template.backend_only or candidate.get("repairability") != "deterministic":
        raise ValueError("origin repair candidate is not a deterministic registered template")
    units_raw = (
        parent_ast.get("codegen_units", parent_ast.get("units", []))
        if isinstance(parent_ast, Mapping) else parent_ast
    )
    units = [row for row in units_raw if isinstance(row, Mapping)] if isinstance(units_raw, Sequence) else []
    target = str(candidate.get("target_unit", ""))
    parent_unit = next((deepcopy(dict(row)) for row in units if row.get("kind") == "rule" and row.get("name") == target), None)
    if parent_unit is None:
        raise ValueError("origin repair target rule is missing")
    payload = candidate.get("payload")
    if not isinstance(payload, Mapping):
        raise ValueError("origin repair payload must be machine-derived")
    new_unit = deepcopy(parent_unit)
    if template_id == "rule.bind_fresh_variable.v1":
        new_unit.setdefault("premises", []).append({"name": "Fr", "arguments": [deepcopy(payload["term"])], "persistent": False})
    elif template_id == "rule.bind_input_variable.v1":
        new_unit.setdefault("premises", []).append({"name": "In", "arguments": [deepcopy(payload["term"])], "persistent": False})
    elif template_id in {"rule.bind_from_state_fact.v1", "rule.bind_persistent_fact.v1"}:
        new_unit.setdefault("premises", []).append({"name": str(payload["fact"]), "arguments": deepcopy(list(payload["arguments"])), "persistent": bool(payload["persistent"])})
    elif template_id == "rule.restore_state_argument.v1":
        field, index, position = str(payload["field"]), int(payload["index"]), int(payload["argument_index"])
        fact = deepcopy(dict(new_unit[field][index]))
        arguments = list(fact.get("arguments", []))
        if position != len(arguments):
            raise ValueError("origin repair may append only the uniquely missing semantic position")
        arguments.append(deepcopy(payload["term"]))
        fact["arguments"] = arguments
        new_unit[field][index] = fact
    else:
        raise ValueError("template is not an origin Level-1 compiler target")
    return {
        "schema_version": "2.0",
        "target_obligation": str(target_obligation),
        "base_source_sha256": str(parent_source_sha256),
        "changes": [{"operation": "replace_rule", "target_name": target, "unit_ast": new_unit}],
        "expected_effects": list(template.postconditions),
    }


__all__ = [
    "ConstrainedRepairDecisionEngine", "DECISION_SCHEMA_VERSION", "DynamicSlotSchemaBuilder",
    "FailureNormalizer", "PatchDiffInvariantChecker", "RepairDecisionValidator",
    "RepairTemplate", "RepairTemplateRegistry", "TemplateEligibilityEngine",
    "TypedPatchCompiler", "compile_origin_repair", "compile_repair_decision",
    "repair_decision_system_prompt",
]
