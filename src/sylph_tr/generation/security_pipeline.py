"""Closed security-semantics, property, proof, attack, and repair pipeline.

The model-facing protocol layer contains typed rule AST only.  PropertyAST is
validated against frozen action signatures and compiled by the backend; model
repairs may change protocol rules but can never rewrite or weaken properties.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Callable, Mapping, Protocol, Sequence

from sylph_tr.constraints import make_verifier_constraint
from sylph_tr.verification import (
    CheckConfig,
    CheckStatus,
    ProofConfig,
    ProofStatus,
    check_file,
    run_proof,
)

from sylph_tr.generation.repair.attack_causality import AttackCausalityError
from sylph_tr.generation.repair.attack_causality import analyze_attack_causality
from sylph_tr.compiler.property_ast import compile_property_ast
from sylph_tr.compiler.protocol_ir import ALLOWED_BUILTINS
from sylph_tr.compiler.tamarin_ast import TamarinAstError
from sylph_tr.compiler.tamarin_ast import render_tamarin_unit
from sylph_tr.compiler.tamarin_ast import unit_ast_identity
from sylph_tr.rag.verifier_conditioned_rag import RetrievalScope
from sylph_tr.rag.verifier_conditioned_rag import VerifierConditionedRag


SECURITY_PROTOCOL_AST_VERSION = "1.0"
SECURITY_REPAIR_PATCH_VERSION = "1.0"
_IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_ACTION_IDENTIFIER = re.compile(r"^[A-Z][A-Za-z0-9_]*$")
_ROOT_FIELDS = {
    "schema_version",
    "theory_name",
    "builtins",
    "functions",
    "action_facts",
    "state_facts",
    "rules",
    "required_lemmas",
    "goal_lemma_map",
    "threat_model",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_hash(value: Any) -> str:
    payload = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _violation(code: str, target: str, message: str, **facts: Any) -> dict[str, Any]:
    return make_verifier_constraint(
        code,
        message,
        category="semantic",
        source="security_protocol_ast",
        phase="security_protocol_validation",
        target=target,
        expected=facts.get("expected"),
        actual=facts.get("actual", facts.get("observed")),
        allowed_values=facts.get("allowed_values"),
        facts=facts,
    )


def security_protocol_ast_contract() -> dict[str, Any]:
    """Return the stable model-facing semantic AST contract."""

    return {
        "schema_version": SECURITY_PROTOCOL_AST_VERSION,
        "theory_name": "Tamarin identifier",
        "builtins": sorted(ALLOWED_BUILTINS),
        "functions": [{"name": "senc", "arity": 2, "private": False}],
        "action_facts": [
            {"name": "Commit", "arity": 3, "parameters": ["actor", "peer", "data"]}
        ],
        "state_facts": [
            {"name": "Pending", "arity": 1, "persistent": False}
        ],
        "rules": [
            {
                "kind": "rule",
                "name": "ProtocolStep",
                "let_bindings": [],
                "premises": [{"name": "Fr", "arguments": ["~n"], "persistent": False}],
                "actions": [{"name": "Commit", "arguments": ["'a'", "'b'", "~n"]}],
                "conclusions": [{"name": "Out", "arguments": ["~n"], "persistent": False}],
            }
        ],
        "required_lemmas": ["executable", "authentication"],
        "goal_lemma_map": [
            {"goal": "exact user security goal", "lemma": "authentication"}
        ],
        "threat_model": {
            "attacker": "dolev_yao",
            "compromise_actions": [],
            "assumptions": [],
        },
        "backend_owned": [
            "theory envelope and layout",
            "all lemma FormulaAST and rendering",
            "per-lemma Tamarin invocation",
            "property immutability during repair",
        ],
    }


def _signature_table(
    rows: Any,
    *,
    path: str,
    action: bool,
    violations: list[dict[str, Any]],
) -> tuple[dict[str, tuple[int, bool]], list[dict[str, Any]]]:
    table: dict[str, tuple[int, bool]] = {}
    normalized: list[dict[str, Any]] = []
    if not isinstance(rows, list):
        violations.append(_violation("security.symbols.list", path, f"{path} must be a list"))
        return table, normalized
    for index, raw in enumerate(rows):
        target = f"{path}[{index}]"
        if not isinstance(raw, Mapping):
            violations.append(_violation("security.symbol.object", target, "fact declaration must be an object"))
            continue
        allowed = {"name", "arity", "parameters"} if action else {"name", "arity", "persistent"}
        unknown = sorted(set(raw) - allowed)
        if unknown:
            violations.append(_violation("security.symbol.fields", target, "fact declaration contains unknown fields", actual=unknown))
        name = raw.get("name")
        arity = raw.get("arity")
        persistent = False if action else raw.get("persistent", False)
        pattern = _ACTION_IDENTIFIER
        if not isinstance(name, str) or not pattern.fullmatch(name):
            violations.append(_violation("security.symbol.name", f"{target}.name", "fact name must start uppercase", actual=name))
            continue
        if name in table:
            violations.append(_violation("security.symbol.duplicate", f"{target}.name", "fact names must be unique", actual=name))
            continue
        if isinstance(arity, bool) or not isinstance(arity, int) or not 0 <= arity <= 32:
            violations.append(_violation("security.symbol.arity", f"{target}.arity", "fact arity must be 0..32", actual=arity))
            continue
        if not isinstance(persistent, bool):
            violations.append(_violation("security.symbol.persistence", f"{target}.persistent", "persistent must be boolean", actual=persistent))
            persistent = False
        row = {"name": name, "arity": arity}
        if action:
            parameters = raw.get("parameters")
            if not isinstance(parameters, list) or len(parameters) != arity or any(
                not isinstance(item, str) or not _IDENTIFIER.fullmatch(item)
                for item in parameters
            ):
                violations.append(_violation("security.action.parameters", f"{target}.parameters", "action parameters must be identifiers matching arity"))
                parameters = []
            row["parameters"] = list(parameters)
        else:
            row["persistent"] = persistent
        table[name] = (arity, bool(persistent))
        normalized.append(row)
    return table, normalized


def validate_security_protocol_ast(raw: Any) -> dict[str, Any]:
    """Validate protocol semantics without accepting model-written lemmas."""

    violations: list[dict[str, Any]] = []
    if not isinstance(raw, Mapping):
        raw = {}
        violations.append(_violation("security.document.object", "$", "protocol AST must be an object"))
    unknown_root = sorted(set(raw) - _ROOT_FIELDS)
    if unknown_root:
        violations.append(_violation("security.document.fields", "$", "protocol AST contains unknown fields", actual=unknown_root))
    if raw.get("schema_version") != SECURITY_PROTOCOL_AST_VERSION:
        violations.append(_violation("security.document.schema", "schema_version", f"schema_version must equal {SECURITY_PROTOCOL_AST_VERSION}"))
    theory_name = raw.get("theory_name")
    if not isinstance(theory_name, str) or not _IDENTIFIER.fullmatch(theory_name):
        violations.append(_violation("security.theory.name", "theory_name", "theory_name must be a Tamarin identifier", actual=theory_name))

    builtins_raw = raw.get("builtins", [])
    if not isinstance(builtins_raw, list) or any(not isinstance(item, str) for item in builtins_raw):
        violations.append(_violation("security.builtins.list", "builtins", "builtins must be a string list"))
        builtins: list[str] = []
    else:
        builtins = list(builtins_raw)
        unsupported = sorted(set(builtins) - ALLOWED_BUILTINS)
        if unsupported:
            violations.append(_violation("security.builtins.unsupported", "builtins", "unsupported Tamarin builtins", actual=unsupported))
        if len(builtins) != len(set(builtins)):
            violations.append(_violation("security.builtins.duplicate", "builtins", "builtins must be unique"))

    functions_raw = raw.get("functions", [])
    functions: list[dict[str, Any]] = []
    seen_functions: set[str] = set()
    if not isinstance(functions_raw, list):
        violations.append(_violation("security.functions.list", "functions", "functions must be a list"))
    else:
        for index, item in enumerate(functions_raw):
            target = f"functions[{index}]"
            if not isinstance(item, Mapping) or set(item) - {"name", "arity", "private"}:
                violations.append(_violation("security.function.object", target, "function must contain only name, arity, private"))
                continue
            name, arity, private = item.get("name"), item.get("arity"), item.get("private", False)
            if not isinstance(name, str) or not _IDENTIFIER.fullmatch(name) or name in seen_functions:
                violations.append(_violation("security.function.name", f"{target}.name", "function name must be a unique identifier", actual=name))
                continue
            if isinstance(arity, bool) or not isinstance(arity, int) or not 0 <= arity <= 16 or not isinstance(private, bool):
                violations.append(_violation("security.function.shape", target, "function arity must be 0..16 and private must be boolean"))
                continue
            seen_functions.add(name)
            functions.append({"name": name, "arity": arity, "private": private})

    actions, action_rows = _signature_table(
        raw.get("action_facts"), path="action_facts", action=True, violations=violations
    )
    states, state_rows = _signature_table(
        raw.get("state_facts", []), path="state_facts", action=False, violations=violations
    )
    overlap = sorted(set(actions) & set(states))
    if overlap:
        violations.append(_violation("security.symbol.overlap", "state_facts", "action and state facts must be disjoint", actual=overlap))

    required_raw = raw.get("required_lemmas")
    required_lemmas: list[str] = []
    if not isinstance(required_raw, list) or not required_raw:
        violations.append(_violation("security.lemmas.required", "required_lemmas", "at least one required lemma is mandatory"))
    else:
        for index, name in enumerate(required_raw):
            if not isinstance(name, str) or not _IDENTIFIER.fullmatch(name):
                violations.append(_violation("security.lemma.name", f"required_lemmas[{index}]", "lemma must be an identifier", actual=name))
            else:
                required_lemmas.append(name)
        if len(required_lemmas) != len(set(required_lemmas)):
            violations.append(_violation("security.lemma.duplicate", "required_lemmas", "required lemmas must be unique"))

    goal_map_raw = raw.get("goal_lemma_map", [])
    goal_map: list[dict[str, str]] = []
    if not isinstance(goal_map_raw, list):
        violations.append(_violation("security.goal_map.list", "goal_lemma_map", "goal_lemma_map must be a list"))
    else:
        for index, item in enumerate(goal_map_raw):
            if not isinstance(item, Mapping) or set(item) != {"goal", "lemma"}:
                violations.append(_violation("security.goal_map.object", f"goal_lemma_map[{index}]", "goal map needs exactly goal and lemma"))
                continue
            goal, lemma = item.get("goal"), item.get("lemma")
            if not isinstance(goal, str) or not goal.strip() or lemma not in required_lemmas:
                violations.append(_violation("security.goal_map.binding", f"goal_lemma_map[{index}]", "goal must be non-empty and lemma must be required", actual=item))
                continue
            goal_map.append({"goal": goal, "lemma": str(lemma)})
        if len({row["goal"] for row in goal_map}) != len(goal_map) or len({row["lemma"] for row in goal_map}) != len(goal_map):
            violations.append(_violation("security.goal_map.bijection", "goal_lemma_map", "goal-to-lemma mappings must be one-to-one"))

    threat_raw = raw.get("threat_model")
    if not isinstance(threat_raw, Mapping) or set(threat_raw) - {"attacker", "compromise_actions", "assumptions"}:
        violations.append(_violation("security.threat.object", "threat_model", "threat_model has an invalid shape"))
        threat_raw = {}
    attacker = threat_raw.get("attacker")
    if attacker != "dolev_yao":
        violations.append(_violation("security.threat.attacker", "threat_model.attacker", "only the explicit dolev_yao attacker is supported", actual=attacker))
    compromise_actions = threat_raw.get("compromise_actions", [])
    assumptions = threat_raw.get("assumptions", [])
    if not isinstance(compromise_actions, list) or any(item not in actions for item in compromise_actions):
        violations.append(_violation("security.threat.compromise", "threat_model.compromise_actions", "compromise actions must be declared action facts", actual=compromise_actions))
        compromise_actions = []
    if not isinstance(assumptions, list) or any(not isinstance(item, str) or not item.strip() for item in assumptions):
        violations.append(_violation("security.threat.assumptions", "threat_model.assumptions", "assumptions must be non-empty strings"))
        assumptions = []

    rules_raw = raw.get("rules")
    normalized_rules: list[dict[str, Any]] = []
    rule_names: set[str] = set()
    emitted_actions: set[str] = set()
    if not isinstance(rules_raw, list) or not rules_raw:
        violations.append(_violation("security.rules.list", "rules", "rules must be a non-empty list"))
        rules_raw = []
    for index, item in enumerate(rules_raw):
        target = f"rules[{index}]"
        if not isinstance(item, Mapping) or item.get("kind") != "rule":
            violations.append(_violation("security.rule.kind", target, "protocol semantics may contain rule AST only; lemmas are backend-owned"))
            continue
        try:
            identity = unit_ast_identity(item)
            render_tamarin_unit(item)
        except TamarinAstError as exc:
            violations.append(_violation("security.rule.ast", target, str(exc)))
            continue
        name = identity[1]
        if name in rule_names:
            violations.append(_violation("security.rule.duplicate", f"{target}.name", "rule names must be unique", actual=name))
        rule_names.add(name)
        for collection_name, table, builtin_names in (
            ("premises", states, {"Fr", "In"}),
            ("conclusions", states, {"Out"}),
        ):
            collection = item.get(collection_name, [])
            for fact_index, fact in enumerate(collection if isinstance(collection, list) else []):
                if not isinstance(fact, Mapping):
                    continue
                fact_name = fact.get("name")
                arguments = fact.get("arguments", [])
                persistent = fact.get("persistent", False)
                fact_target = f"{target}.{collection_name}[{fact_index}]"
                if fact_name in builtin_names:
                    if len(arguments) != 1 or persistent:
                        violations.append(_violation("security.rule.builtin", fact_target, "Fr/In/Out must have arity one and cannot be persistent"))
                elif fact_name in states:
                    arity, expected_persistent = states[str(fact_name)]
                    if len(arguments) != arity or persistent is not expected_persistent:
                        violations.append(_violation("security.rule.state", fact_target, "state fact arity/persistence mismatch", expected=[arity, expected_persistent], actual=[len(arguments), persistent]))
                else:
                    violations.append(_violation("security.rule.fact", fact_target, "rule fact must be a permitted builtin or declared state fact", actual=fact_name))
        for action_index, fact in enumerate(item.get("actions", [])):
            if not isinstance(fact, Mapping):
                continue
            action_name = fact.get("name")
            arguments = fact.get("arguments", [])
            if action_name not in actions or len(arguments) != actions.get(str(action_name), (-1, False))[0]:
                violations.append(_violation("security.rule.action", f"{target}.actions[{action_index}]", "action must be declared with matching arity", actual=action_name))
            else:
                emitted_actions.add(str(action_name))
        normalized_rules.append(json.loads(json.dumps(dict(item), ensure_ascii=False)))
    missing_actions = sorted(set(actions) - emitted_actions)
    if missing_actions:
        violations.append(_violation("security.action.unemitted", "rules[*].actions", "every declared action must be emitted by at least one rule", actual=missing_actions))

    normalized = {
        "schema_version": SECURITY_PROTOCOL_AST_VERSION,
        "theory_name": theory_name,
        "builtins": builtins,
        "functions": functions,
        "action_facts": action_rows,
        "state_facts": state_rows,
        "rules": normalized_rules,
        "required_lemmas": required_lemmas,
        "goal_lemma_map": goal_map,
        "threat_model": {
            "attacker": attacker,
            "compromise_actions": list(compromise_actions),
            "assumptions": list(assumptions),
        },
    }
    property_context = {
        "theory_name": theory_name,
        "action_facts": action_rows,
        "goal_lemma_map": goal_map,
    }
    return {
        "schema_version": "sylph-tr.security-protocol-validation/1.0",
        "passed": not violations,
        "violations": violations,
        "protocol_ast": normalized,
        "protocol_ast_sha256": _canonical_hash(normalized),
        "property_context": property_context,
    }


def render_security_theory(
    protocol_ast: Mapping[str, Any],
    lemma_units: Sequence[Mapping[str, Any]],
) -> str:
    """Render a theory whose lemmas are exclusively backend-compiled."""

    validation = validate_security_protocol_ast(protocol_ast)
    if not validation["passed"]:
        codes = ", ".join(row["code"] for row in validation["violations"][:8])
        raise TamarinAstError(f"security protocol validation failed: {codes}")
    protocol = validation["protocol_ast"]
    lines = [f"theory {protocol['theory_name']}", "begin"]
    if protocol["builtins"]:
        lines.extend(["", "builtins: " + ", ".join(protocol["builtins"])])
    if protocol["functions"]:
        functions = []
        for row in protocol["functions"]:
            suffix = " [private]" if row["private"] else ""
            functions.append(f"{row['name']}/{row['arity']}{suffix}")
        lines.extend(["", "functions: " + ", ".join(functions)])
    for rule in protocol["rules"]:
        lines.extend(["", render_tamarin_unit(rule)])
    for lemma in lemma_units:
        if lemma.get("kind") != "lemma":
            raise TamarinAstError("compiled security unit must be a lemma")
        lines.extend(["", render_tamarin_unit(lemma)])
    lines.extend(["", "end", ""])
    return "\n".join(lines)


@dataclass(frozen=True)
class SecurityPipelineConfig:
    tamarin: str
    artifact_dir: Path
    static_timeout_seconds: float = 120.0
    proof_timeout_seconds: float = 120.0
    extra_args: tuple[str, ...] = ()


def verify_security_chain(
    protocol_ast: Mapping[str, Any],
    property_ast: Mapping[str, Any],
    config: SecurityPipelineConfig,
    *,
    round_index: int = 0,
    generation_ledger: Sequence[Mapping[str, Any]] = (),
    generation_state: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate, compile, render, statically check, and prove every lemma."""

    started = _utc_now()
    protocol_report = validate_security_protocol_ast(protocol_ast)
    if not protocol_report["passed"]:
        return {
            "schema_version": "sylph-tr.security-chain-result/1.0",
            "status": "invalid_protocol_ast",
            "accepted": False,
            "security_goal_proved": False,
            "protocol_validation": protocol_report,
            "property_validation": None,
            "static_check": None,
            "proofs": [],
            "attack_traces": [],
            "causal_analyses": [],
            "started_at": started,
            "finished_at": _utc_now(),
        }
    protocol = protocol_report["protocol_ast"]
    property_report = compile_property_ast(
        property_ast,
        protocol_report["property_context"],
        expected_lemmas=protocol["required_lemmas"],
    )
    if not property_report["passed"]:
        return {
            "schema_version": "sylph-tr.security-chain-result/1.0",
            "status": "invalid_property_ast",
            "accepted": False,
            "security_goal_proved": False,
            "protocol_validation": protocol_report,
            "property_validation": property_report,
            "static_check": None,
            "proofs": [],
            "attack_traces": [],
            "causal_analyses": [],
            "started_at": started,
            "finished_at": _utc_now(),
        }
    source = render_security_theory(protocol, property_report["lemma_units"])
    config.artifact_dir.mkdir(parents=True, exist_ok=True)
    source_path = config.artifact_dir / f"candidate-r{round_index:02d}.spthy"
    source_path.write_text(source, encoding="utf-8", newline="\n")
    static = check_file(
        source_path,
        CheckConfig(
            tamarin=config.tamarin,
            timeout_seconds=config.static_timeout_seconds,
            extra_args=config.extra_args,
        ),
    )
    static_data = asdict(static)
    proofs: list[dict[str, Any]] = []
    if static.status == CheckStatus.PASSED.value:
        proof_config = ProofConfig(
            tamarin=config.tamarin,
            timeout_seconds=config.proof_timeout_seconds,
            extra_args=config.extra_args,
        )
        for unit in property_report["lemma_units"]:
            result = run_proof(
                source_path,
                str(unit["name"]),
                str(unit["trace_quantifier"]),
                proof_config,
            )
            proofs.append(asdict(result))
    property_rows = property_report["property_ast"]["properties"]
    kind_by_lemma = {str(row["lemma_name"]): str(row["kind"]) for row in property_rows}
    reachability_names = {
        name for name, kind in kind_by_lemma.items() if kind == "reachability"
    }
    security_names = set(kind_by_lemma) - reachability_names
    status_by_lemma = {str(row["lemma"]): str(row["status"]) for row in proofs}
    executability_proved = bool(reachability_names) and all(
        status_by_lemma.get(name) == ProofStatus.VERIFIED.value
        for name in reachability_names
    )
    security_goal_proved = bool(security_names) and all(
        status_by_lemma.get(name) == ProofStatus.VERIFIED.value
        for name in security_names
    )
    all_lemmas_verified = bool(proofs) and len(proofs) == len(kind_by_lemma) and all(
        row["status"] == ProofStatus.VERIFIED.value for row in proofs
    )
    accepted = (
        static.status == CheckStatus.PASSED.value
        and executability_proved
        and security_goal_proved
        and all_lemmas_verified
    )
    attack_traces = [row["attack_trace"] for row in proofs if row.get("attack_trace")]
    causal_analyses: list[dict[str, Any]] = []
    for attack_trace in attack_traces:
        try:
            causal_analyses.append(
                analyze_attack_causality(
                    protocol,
                    property_report["property_ast"],
                    attack_trace,
                    generation_ledger=generation_ledger,
                    generation_state=generation_state,
                )
            )
        except AttackCausalityError as exc:
            failure = {
                "schema_version": "sylph-tr.attack-causal-analysis-error/1.0",
                "status": "analysis_failed_closed",
                "attack_trace_sha256": _canonical_hash(attack_trace),
                "error": str(exc),
            }
            failure["analysis_sha256"] = _canonical_hash(failure)
            causal_analyses.append(failure)
    if accepted:
        status = "verified"
    elif static.status != CheckStatus.PASSED.value:
        status = "static_rejected"
    elif any(row["status"] == ProofStatus.FALSIFIED.value for row in proofs):
        status = "counterexample"
    elif any(row["status"] in {ProofStatus.TIMEOUT.value, ProofStatus.UNKNOWN.value, ProofStatus.TOOL_ERROR.value} for row in proofs):
        status = "inconclusive"
    elif not reachability_names:
        status = "missing_executability_property"
    else:
        status = "proof_failed"
    body = {
        "schema_version": "sylph-tr.security-chain-result/1.0",
        "status": status,
        "accepted": accepted,
        "security_goal_proved": security_goal_proved,
        "executability_proved": executability_proved,
        "all_lemmas_verified": all_lemmas_verified,
        "protocol_validation": protocol_report,
        "property_validation": property_report,
        "static_check": static_data,
        "proofs": proofs,
        "attack_traces": attack_traces,
        "causal_analyses": causal_analyses,
        "source_path": str(source_path),
        "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "protocol_ast_sha256": protocol_report["protocol_ast_sha256"],
        "property_ast_sha256": property_report["property_ast_sha256"],
        "round_index": round_index,
        "started_at": started,
        "finished_at": _utc_now(),
        "claim_boundary": (
            "accepted means every backend-compiled lemma is verified and at least "
            "one reachability lemma prevents vacuity"
        ),
    }
    body["result_sha256"] = _canonical_hash(body)
    return body


def security_repair_patch_schema(protocol_ast_sha256: str) -> dict[str, Any]:
    term_ref = {"$ref": "#/$defs/term"}
    fact_ref = {"$ref": "#/$defs/fact"}
    rule_ref = {"$ref": "#/$defs/rule"}
    common = {
        "schema_version": {"const": SECURITY_REPAIR_PATCH_VERSION},
        "base_protocol_ast_sha256": {"const": protocol_ast_sha256},
        "rationale": {"type": "string", "minLength": 1},
    }
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "oneOf": [
            {
                "type": "object",
                "additionalProperties": False,
                "required": [*common, "operation", "rule_name", "replacement_rule"],
                "properties": {
                    **common,
                    "operation": {"const": "replace_rule"},
                    "rule_name": {"type": "string"},
                    "replacement_rule": rule_ref,
                },
            },
            {
                "type": "object",
                "additionalProperties": False,
                "required": [*common, "operation", "new_rule"],
                "properties": {**common, "operation": {"const": "insert_rule"}, "new_rule": rule_ref},
            },
            {
                "type": "object",
                "additionalProperties": False,
                "required": [*common, "operation", "rule_name"],
                "properties": {**common, "operation": {"const": "delete_rule"}, "rule_name": {"type": "string"}},
            },
        ],
        "$defs": {
            "term": {
                "oneOf": [
                    {"type": "string", "minLength": 1, "maxLength": 2000},
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "name", "sort"],
                        "properties": {
                            "kind": {"enum": ["variable", "var"]},
                            "name": {"type": "string"},
                            "sort": {"enum": ["message", "time", "fresh", "public"]},
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "value"],
                        "properties": {
                            "kind": {"enum": ["constant", "literal"]},
                            "value": {"type": "string"},
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "items"],
                        "properties": {
                            "kind": {"enum": ["tuple", "pair"]},
                            "items": {"type": "array", "minItems": 2, "maxItems": 32, "items": term_ref},
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "name", "arguments"],
                        "properties": {
                            "kind": {"enum": ["function", "application", "crypto"]},
                            "name": {"type": "string"},
                            "arguments": {"type": "array", "maxItems": 32, "items": term_ref},
                        },
                    },
                ]
            },
            "fact": {
                "type": "object",
                "additionalProperties": False,
                "required": ["name", "arguments", "persistent"],
                "properties": {
                    "name": {"type": "string"},
                    "arguments": {"type": "array", "maxItems": 32, "items": term_ref},
                    "persistent": {"type": "boolean"},
                },
            },
            "let_binding": {
                "type": "object",
                "additionalProperties": False,
                "required": ["name", "term"],
                "properties": {"name": {"type": "string"}, "term": term_ref},
            },
            "rule": {
                "type": "object",
                "additionalProperties": False,
                "required": ["kind", "name", "premises", "actions", "conclusions", "let_bindings"],
                "properties": {
                    "kind": {"const": "rule"},
                    "name": {"type": "string"},
                    "premises": {"type": "array", "maxItems": 64, "items": fact_ref},
                    "actions": {"type": "array", "maxItems": 64, "items": fact_ref},
                    "conclusions": {"type": "array", "maxItems": 64, "items": fact_ref},
                    "let_bindings": {"type": "array", "maxItems": 32, "items": {"$ref": "#/$defs/let_binding"}},
                },
            },
        },
    }


def apply_security_repair_patch(
    protocol_ast: Mapping[str, Any], patch: Mapping[str, Any]
) -> dict[str, Any]:
    """Apply one hash-bound rule-only patch and revalidate the whole protocol."""

    base_report = validate_security_protocol_ast(protocol_ast)
    if not base_report["passed"]:
        return {"passed": False, "error": "base protocol AST is invalid", "validation": base_report}
    expected_hash = base_report["protocol_ast_sha256"]
    if patch.get("schema_version") != SECURITY_REPAIR_PATCH_VERSION or patch.get("base_protocol_ast_sha256") != expected_hash:
        return {"passed": False, "error": "repair patch schema or base hash mismatch"}
    operation = patch.get("operation")
    candidate = json.loads(json.dumps(base_report["protocol_ast"], ensure_ascii=False))
    rules = candidate["rules"]
    names = [row.get("name") for row in rules]
    if operation == "replace_rule":
        name = patch.get("rule_name")
        replacement = patch.get("replacement_rule")
        if name not in names or not isinstance(replacement, Mapping) or replacement.get("name") != name:
            return {"passed": False, "error": "replace_rule must preserve an existing rule identity"}
        rules[names.index(name)] = dict(replacement)
    elif operation == "insert_rule":
        new_rule = patch.get("new_rule")
        if not isinstance(new_rule, Mapping) or new_rule.get("name") in names:
            return {"passed": False, "error": "insert_rule needs a unique rule identity"}
        rules.append(dict(new_rule))
    elif operation == "delete_rule":
        name = patch.get("rule_name")
        if name not in names:
            return {"passed": False, "error": "delete_rule target does not exist"}
        del rules[names.index(name)]
    else:
        return {"passed": False, "error": "unsupported repair operation"}
    validation = validate_security_protocol_ast(candidate)
    return {
        "passed": validation["passed"],
        "error": "" if validation["passed"] else "patched protocol failed semantic validation",
        "protocol_ast": validation["protocol_ast"],
        "validation": validation,
        "property_immutability": "property AST is not an input to patch application",
    }


class SecurityRepairModel(Protocol):
    def __call__(
        self,
        messages: Sequence[Mapping[str, str]],
        response_schema: Mapping[str, Any],
    ) -> Mapping[str, Any]: ...


def _repair_messages(
    protocol_ast: Mapping[str, Any],
    property_ast: Mapping[str, Any],
    result: Mapping[str, Any],
    retrieval_context: Mapping[str, Any] | None = None,
) -> list[dict[str, str]]:
    failed = [
        {
            "lemma": row.get("lemma"),
            "status": row.get("status"),
            "diagnostic": row.get("diagnostic"),
            "attack_trace": row.get("attack_trace"),
            "constraints": row.get("constraints", []),
        }
        for row in result.get("proofs", [])
        if isinstance(row, Mapping) and row.get("status") != ProofStatus.VERIFIED.value
    ]
    context = {
        "current_protocol_ast": protocol_ast,
        "frozen_property_ast_sha256": _canonical_hash(property_ast),
        "pipeline_status": result.get("status"),
        "static_constraints": (result.get("static_check") or {}).get("constraints", []),
        "failed_lemmas": failed,
        "attack_traces": result.get("attack_traces", []),
        "causal_analyses": result.get("causal_analyses", []),
        "verifier_conditioned_retrieval": retrieval_context,
        "repair_policy": [
            "change protocol rule AST only",
            "never change properties, required lemmas, action signatures, or threat model",
            "make the smallest rule-level change justified by machine evidence",
            "do not remove honest reachability merely to make a universal lemma vacuous",
        ],
    }
    return [
        {
            "role": "system",
            "content": (
                "Repair one typed Tamarin protocol rule from machine proof evidence. "
                "Return exactly one hash-bound patch object. Security properties are frozen."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(context, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
        },
    ]


def run_security_repair_loop(
    protocol_ast: Mapping[str, Any],
    property_ast: Mapping[str, Any],
    config: SecurityPipelineConfig,
    *,
    model: SecurityRepairModel | None,
    max_repair_rounds: int = 3,
    generation_ledger: Sequence[Mapping[str, Any]] = (),
    generation_state: Mapping[str, Any] | None = None,
    retriever: VerifierConditionedRag | None = None,
    retrieval_scope: RetrievalScope | Mapping[str, Any] | None = None,
    on_retrieval: Callable[[Mapping[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Run fail-closed verification and attack-guided rule repair."""

    if not 0 <= max_repair_rounds <= 16:
        raise ValueError("max_repair_rounds must be 0..16")
    frozen_property_hash = _canonical_hash(property_ast)
    current = json.loads(json.dumps(dict(protocol_ast), ensure_ascii=False))
    rounds: list[dict[str, Any]] = []
    retrieval_records: list[dict[str, Any]] = []
    scope = RetrievalScope.from_value(retrieval_scope)
    result = verify_security_chain(
        current,
        property_ast,
        config,
        round_index=0,
        generation_ledger=generation_ledger,
        generation_state=generation_state,
    )
    rounds.append({"round": 0, "kind": "initial", "result": result})
    for round_index in range(1, max_repair_rounds + 1):
        if result.get("accepted") or model is None:
            break
        base = validate_security_protocol_ast(current)
        if not base["passed"]:
            break
        schema = security_repair_patch_schema(base["protocol_ast_sha256"])
        retrieval: Mapping[str, Any] | None = None
        if retriever is not None:
            try:
                retrieval = retriever.retrieve_security_repair(
                    protocol_ast=current,
                    property_ast=property_ast,
                    result=result,
                    scope=scope,
                )
            except Exception as exc:
                rounds.append(
                    {
                        "round": round_index,
                        "kind": "retrieval_error",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                break
            retrieval_records.append(dict(retrieval))
            if on_retrieval is not None:
                on_retrieval(retrieval)
        try:
            patch = dict(
                model(
                    _repair_messages(
                        current,
                        property_ast,
                        result,
                        (retrieval or {}).get("prompt_context"),
                    ),
                    schema,
                )
            )
        except Exception as exc:
            rounds.append({"round": round_index, "kind": "model_error", "error": f"{type(exc).__name__}: {exc}", "retrieval": retrieval})
            break
        application = apply_security_repair_patch(current, patch)
        if not application["passed"]:
            rounds.append({"round": round_index, "kind": "patch_rejected", "patch": patch, "application": application, "retrieval": retrieval})
            continue
        if _canonical_hash(property_ast) != frozen_property_hash:
            raise RuntimeError("frozen PropertyAST changed during repair")
        current = application["protocol_ast"]
        result = verify_security_chain(
            current,
            property_ast,
            config,
            round_index=round_index,
            generation_ledger=generation_ledger,
            generation_state=generation_state,
        )
        rounds.append({"round": round_index, "kind": "repair", "patch": patch, "application": application, "result": result, "retrieval": retrieval})
    status = "verified" if result.get("accepted") else (
        "unrepairable" if model is None else "repair_budget_exhausted"
    )
    body = {
        "schema_version": "sylph-tr.security-repair-loop/1.0",
        "status": status,
        "accepted": bool(result.get("accepted")),
        "security_goal_proved": bool(result.get("security_goal_proved")),
        "property_ast_sha256": frozen_property_hash,
        "final_protocol_ast": current,
        "final_protocol_ast_sha256": validate_security_protocol_ast(current).get("protocol_ast_sha256"),
        "rounds": rounds,
        "repair_rounds_used": sum(row.get("kind") == "repair" for row in rounds),
        "rag_evidence": {
            "enabled": retriever is not None,
            "retrieval_calls": len(retrieval_records),
            "selected_units": sum(
                int(row.get("selected_unit_count", 0)) for row in retrieval_records
            ),
            "retrieval_sha256": [
                row.get("retrieval_sha256") for row in retrieval_records
            ],
            "corpus_hashes": sorted(
                {
                    str(row.get("backend_evidence", {}).get("corpus_hash"))
                    for row in retrieval_records
                    if row.get("backend_evidence", {}).get("corpus_hash")
                }
            ),
            "authority": "advisory_only; Tamarin re-verification is authoritative",
        },
        "final_result": result,
        "finished_at": _utc_now(),
    }
    body["result_sha256"] = _canonical_hash(body)
    return body


class ScriptedSecurityRepairModel:
    """Deterministic repair model used for tests and reproducible demonstrations."""

    def __init__(self, patches: Sequence[Mapping[str, Any]]):
        self._patches = [dict(row) for row in patches]
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self,
        messages: Sequence[Mapping[str, str]],
        response_schema: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        self.calls.append({"messages": list(messages), "response_schema": dict(response_schema)})
        if not self._patches:
            raise RuntimeError("scripted repair model exhausted")
        return self._patches.pop(0)


__all__ = [
    "SECURITY_PROTOCOL_AST_VERSION",
    "SECURITY_REPAIR_PATCH_VERSION",
    "ScriptedSecurityRepairModel",
    "SecurityPipelineConfig",
    "SecurityRepairModel",
    "apply_security_repair_patch",
    "render_security_theory",
    "run_security_repair_loop",
    "security_protocol_ast_contract",
    "security_repair_patch_schema",
    "validate_security_protocol_ast",
    "verify_security_chain",
]
