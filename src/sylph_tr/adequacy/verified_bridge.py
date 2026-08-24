"""Fail-closed bridge from real Tamarin artifacts to the Lean proof core.

The bridge is deliberately a translation validator, not a claim that Lean has
formalized unrestricted Tamarin.  It binds exact ``.spthy`` bytes, a typed AST
whose deterministic rendering must occur in those bytes, four semantic-slot
paths, the built-in ``Fr`` premise, proof records, and the checked Lean proof
manifest.  Unsupported syntax or missing evidence yields ``unknown``.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from sylph_tr.generation.tamarin_ast import TamarinAstError, render_tamarin_unit


FORMAL_BRIDGE_SCHEMA_VERSION = "sylph-tr.tamarin-lean-bridge/1.0"
PROOF_EVIDENCE_SCHEMA_VERSION = "sylph-tr.tamarin-proof-evidence/1.0"
_SLOTS = ("identity", "session", "payload", "freshness")
_PATH_STEPS = frozenset(
    {
        "pair_left",
        "pair_right",
        "public_key_body",
        "signature_body",
        "signature_key",
        "mac_body",
        "mac_key",
        "symmetric_body",
        "symmetric_key",
        "asymmetric_body",
        "asymmetric_key",
        "hash_body",
    }
)
_FUNCTIONS = {
    "pk": ("public_key", 1),
    "sign": ("sign", 2),
    "mac": ("mac", 2),
    "senc": ("symmetric_encrypt", 2),
    "aenc": ("asymmetric_encrypt", 2),
    "h": ("hash", 1),
}
_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_VARIABLE = re.compile(r"[~$#]?[A-Za-z][A-Za-z0-9_]*\Z")
_PUBLIC_NAME = re.compile(r"'[A-Za-z0-9_:-]+'\Z")


class UnsupportedFormalBridge(ValueError):
    """Raised when an artifact is outside the proved reference fragment."""


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _canonical_hash(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _text_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _without_hash(value: Mapping[str, Any], field: str) -> dict[str, Any]:
    return {str(key): deepcopy(item) for key, item in value.items() if key != field}


def _diagnostic(
    code: str,
    path: str,
    actual: Any,
    expected: Any,
    semantic_impact: str,
    *,
    category: str,
) -> dict[str, Any]:
    return {
        "code": code,
        "path": path,
        "actual": deepcopy(actual),
        "expected": deepcopy(expected),
        "semantic_impact": semantic_impact,
        "category": category,
    }


def _lean_manifest() -> tuple[dict[str, Any] | None, str | None, str | None]:
    path = (
        Path(__file__).resolve().parents[3]
        / "formal"
        / "semantic_adequacy"
        / "proof-manifest.json"
    )
    try:
        raw = path.read_bytes()
        manifest = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, None, f"{type(exc).__name__}: {exc}"
    if not isinstance(manifest, Mapping):
        return None, None, "proof manifest is not an object"
    obligations = {
        str(row.get("id")): row
        for row in manifest.get("obligations", [])
        if isinstance(row, Mapping)
    }
    t7 = obligations.get("T7", {})
    t8 = obligations.get("T8", {})
    if not str(t7.get("status", "")).startswith("proved_lean"):
        return None, None, "proof manifest does not mark T7 as proved"
    if "proved_lean_bounded" not in str(t8.get("status", "")):
        return None, None, "proof manifest does not contain the bounded T8 theorem"
    return dict(manifest), hashlib.sha256(raw).hexdigest(), None


def lean_proof_manifest_sha256() -> str:
    """Return the hash of the locally checked theorem manifest or fail closed."""

    manifest, digest, error = _lean_manifest()
    if manifest is None or digest is None:
        raise UnsupportedFormalBridge(error or "Lean proof manifest is unavailable")
    return digest


def build_tamarin_proof_evidence(
    *,
    source: str,
    result: Mapping[str, Any],
    tamarin_version: str,
    prover_sha256: str,
) -> dict[str, Any]:
    """Bind one raw Tamarin result to source bytes and prover identity."""

    stdout = str(result.get("stdout", ""))
    stderr = str(result.get("stderr", ""))
    record = {
        "schema_version": PROOF_EVIDENCE_SCHEMA_VERSION,
        "source_sha256": _text_hash(source),
        "lemma": result.get("lemma"),
        "trace_quantifier": result.get("trace_quantifier"),
        "status": result.get("status"),
        "return_code": result.get("return_code"),
        "steps": result.get("steps"),
        "command": deepcopy(result.get("command", [])),
        "tamarin_version": tamarin_version,
        "prover_sha256": prover_sha256.lower(),
        "stdout": stdout,
        "stdout_sha256": _text_hash(stdout),
        "stderr": stderr,
        "stderr_sha256": _text_hash(stderr),
        "output_truncated": bool(result.get("output_truncated", False)),
    }
    record["evidence_sha256"] = _canonical_hash(record)
    return record


def _validate_proof_record(
    record: Any,
    *,
    source_sha256: str,
    expected_lemma: str,
    expected_quantifier: str,
    path: str,
) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    if not isinstance(record, Mapping):
        return [
            _diagnostic(
                "formal.proof_missing",
                path,
                type(record).__name__,
                "hash-bound Tamarin proof evidence",
                "The universal or positive obligation has no independently auditable prover result.",
                category="missing",
            )
        ]

    def check(condition: bool, code: str, field: str, actual: Any, expected: Any, impact: str, category: str) -> None:
        if not condition:
            diagnostics.append(_diagnostic(code, f"{path}.{field}", actual, expected, impact, category=category))

    check(
        record.get("schema_version") == PROOF_EVIDENCE_SCHEMA_VERSION,
        "formal.proof_schema",
        "schema_version",
        record.get("schema_version"),
        PROOF_EVIDENCE_SCHEMA_VERSION,
        "The proof record cannot be interpreted under the audited evidence schema.",
        "unknown",
    )
    check(
        record.get("source_sha256") == source_sha256,
        "formal.proof_source_binding",
        "source_sha256",
        record.get("source_sha256"),
        source_sha256,
        "The proof may have been produced for different candidate bytes.",
        "provenance_error",
    )
    check(
        record.get("lemma") == expected_lemma,
        "formal.proof_lemma_binding",
        "lemma",
        record.get("lemma"),
        expected_lemma,
        "A different lemma cannot discharge this contract obligation.",
        "provenance_error",
    )
    check(
        record.get("trace_quantifier") == expected_quantifier,
        "formal.proof_quantifier",
        "trace_quantifier",
        record.get("trace_quantifier"),
        expected_quantifier,
        "An existential witness and an all-traces proof are not interchangeable.",
        "fail",
    )
    check(
        record.get("status") == "verified" and record.get("return_code") == 0,
        "formal.proof_not_verified",
        "status",
        {"status": record.get("status"), "return_code": record.get("return_code")},
        {"status": "verified", "return_code": 0},
        "Unknown, falsified, timed-out, or failed Tamarin results must fail closed.",
        "fail",
    )
    check(
        record.get("output_truncated") is False,
        "formal.proof_output_truncated",
        "output_truncated",
        record.get("output_truncated"),
        False,
        "A truncated result is insufficient for a reproducible proof audit.",
        "unknown",
    )
    command = record.get("command")
    check(
        isinstance(command, list)
        and all(isinstance(item, str) for item in command)
        and f"--prove={expected_lemma}" in command,
        "formal.proof_command",
        "command",
        command,
        f"command containing --prove={expected_lemma}",
        "The recorded invocation does not bind the claimed lemma.",
        "provenance_error",
    )
    check(
        isinstance(record.get("tamarin_version"), str) and bool(str(record.get("tamarin_version", "")).strip()),
        "formal.proof_version",
        "tamarin_version",
        record.get("tamarin_version"),
        "non-empty pinned Tamarin version",
        "The proof environment is not reproducible.",
        "missing",
    )
    prover_hash = str(record.get("prover_sha256", "")).lower()
    check(
        bool(_HEX_64.fullmatch(prover_hash)),
        "formal.proof_prover_hash",
        "prover_sha256",
        record.get("prover_sha256"),
        "64 lowercase hex characters",
        "The Tamarin executable is not hash-bound.",
        "missing",
    )
    for stream in ("stdout", "stderr"):
        value = record.get(stream)
        expected_hash = _text_hash(value) if isinstance(value, str) else None
        check(
            isinstance(value, str) and record.get(f"{stream}_sha256") == expected_hash,
            "formal.proof_output_hash",
            f"{stream}_sha256",
            record.get(f"{stream}_sha256"),
            expected_hash,
            "The stored prover transcript was modified or omitted.",
            "provenance_error",
        )
    stdout = record.get("stdout")
    summary_pattern = re.compile(
        rf"(?m)^\s*{re.escape(expected_lemma)}\s+"
        rf"\({re.escape(expected_quantifier)}\):\s+verified\b"
    )
    check(
        isinstance(stdout, str) and summary_pattern.search(stdout) is not None,
        "formal.proof_transcript_verdict",
        "stdout",
        "explicit verified summary present" if isinstance(stdout, str) and summary_pattern.search(stdout) else "missing",
        f"{expected_lemma} ({expected_quantifier}): verified",
        "A self-reported status field is not proof evidence without the bound Tamarin summary.",
        "provenance_error",
    )
    expected_record_hash = _canonical_hash(_without_hash(record, "evidence_sha256"))
    check(
        record.get("evidence_sha256") == expected_record_hash,
        "formal.proof_record_hash",
        "evidence_sha256",
        record.get("evidence_sha256"),
        expected_record_hash,
        "The proof evidence record was modified after binding.",
        "provenance_error",
    )
    return diagnostics


class _TranslationContext:
    def __init__(self) -> None:
        self.variables: dict[str, int] = {}
        self.public_names: dict[str, int] = {}
        self.fact_tags: dict[str, int] = {}

    @staticmethod
    def _id(table: dict[str, int], key: str) -> int:
        if key not in table:
            table[key] = len(table)
        return table[key]

    def term(self, raw: Any, path: str) -> dict[str, Any]:
        if isinstance(raw, str):
            value = raw.strip()
            if _VARIABLE.fullmatch(value):
                return {"kind": "var", "id": self._id(self.variables, value)}
            if _PUBLIC_NAME.fullmatch(value):
                return {"kind": "public_name", "id": self._id(self.public_names, value)}
            raise UnsupportedFormalBridge(f"{path}: scalar term is outside the proved fragment: {value!r}")
        if not isinstance(raw, Mapping):
            raise UnsupportedFormalBridge(f"{path}: term must be a typed object or atomic scalar")
        kind = raw.get("kind")
        if kind in {"variable", "var"}:
            name = raw.get("name")
            sort = raw.get("sort", "message")
            if not isinstance(name, str) or not _VARIABLE.fullmatch(name):
                raise UnsupportedFormalBridge(f"{path}.name: invalid variable")
            return {"kind": "var", "id": self._id(self.variables, f"{sort}:{name}")}
        if kind in {"constant", "literal"}:
            value = raw.get("value")
            if not isinstance(value, str) or not _PUBLIC_NAME.fullmatch(value):
                raise UnsupportedFormalBridge(f"{path}.value: only quoted public constants are supported")
            return {"kind": "public_name", "id": self._id(self.public_names, value)}
        if kind in {"tuple", "pair"}:
            items = raw.get("items")
            if not isinstance(items, list) or len(items) < 2:
                raise UnsupportedFormalBridge(f"{path}.items: tuple requires at least two terms")
            translated = [self.term(item, f"{path}.items[{index}]") for index, item in enumerate(items)]
            result = translated[-1]
            for item in reversed(translated[:-1]):
                result = {"kind": "pair", "left": item, "right": result}
            return result
        if kind in {"function", "application", "crypto"}:
            name = raw.get("name", raw.get("function"))
            arguments = raw.get("arguments")
            if name not in _FUNCTIONS or not isinstance(arguments, list):
                raise UnsupportedFormalBridge(f"{path}: unsupported function {name!r}")
            target, arity = _FUNCTIONS[str(name)]
            if len(arguments) != arity:
                raise UnsupportedFormalBridge(f"{path}: {name} requires arity {arity}")
            translated = [self.term(item, f"{path}.arguments[{index}]") for index, item in enumerate(arguments)]
            if arity == 1:
                return {"kind": target, "body": translated[0]}
            return {"kind": target, "body": translated[0], "key": translated[1]}
        raise UnsupportedFormalBridge(f"{path}.kind: unsupported term kind {kind!r}")

    def fact(self, raw: Any, path: str) -> dict[str, Any]:
        if not isinstance(raw, Mapping):
            raise UnsupportedFormalBridge(f"{path}: fact must be an object")
        name = raw.get("name")
        arguments = raw.get("arguments", [])
        persistent = raw.get("persistent", False)
        if not isinstance(name, str) or not isinstance(arguments, list) or not isinstance(persistent, bool):
            raise UnsupportedFormalBridge(f"{path}: malformed fact")
        return {
            "name": name,
            "tag": self._id(self.fact_tags, name),
            "arguments": [self.term(item, f"{path}.arguments[{index}]") for index, item in enumerate(arguments)],
            "persistent": persistent,
        }

    def rule(self, raw: Mapping[str, Any], index: int) -> dict[str, Any]:
        name = raw.get("name")
        if not isinstance(name, str):
            raise UnsupportedFormalBridge(f"typed_units[{index}].name: rule name is required")
        return {
            "name": name,
            "premises": [self.fact(row, f"typed_units[{index}].premises[{i}]") for i, row in enumerate(raw.get("premises", []))],
            "actions": [self.fact(row, f"typed_units[{index}].actions[{i}]") for i, row in enumerate(raw.get("actions", []))],
            "conclusions": [self.fact(row, f"typed_units[{index}].conclusions[{i}]") for i, row in enumerate(raw.get("conclusions", []))],
        }


def _normalize_source(value: str) -> str:
    without_block_comments = re.sub(r"/\*.*?\*/", " ", value, flags=re.DOTALL)
    without_comments = re.sub(r"(?m)//[^\r\n]*$", " ", without_block_comments)
    return re.sub(r"\s+", " ", without_comments).strip()


def _translate_rules(
    source: str,
    typed_units: Any,
    *,
    expected_rule_names: set[str],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    diagnostics: list[dict[str, Any]] = []
    if not isinstance(typed_units, list):
        raise UnsupportedFormalBridge("typed_units: a complete typed unit list is required")
    rule_units = [row for row in typed_units if isinstance(row, Mapping) and row.get("kind") == "rule"]
    rule_names = [str(row.get("name")) for row in rule_units]
    if len(rule_names) != len(set(rule_names)):
        diagnostics.append(
            _diagnostic(
                "formal.typed_rule_duplicate",
                "typed_units",
                rule_names,
                "unique rule names",
                "A duplicated rule identity makes the source-to-reference mapping ambiguous.",
                category="provenance_error",
            )
        )
    if set(rule_names) != expected_rule_names:
        diagnostics.append(
            _diagnostic(
                "formal.typed_rule_coverage",
                "typed_units",
                sorted(rule_names),
                sorted(expected_rule_names),
                "Every raw Tamarin rule must have exactly one typed translation witness.",
                category="unknown",
            )
        )
    normalized_source = _normalize_source(source)
    for index, unit in enumerate(typed_units):
        if not isinstance(unit, Mapping):
            diagnostics.append(
                _diagnostic(
                    "formal.typed_unit_object",
                    f"typed_units[{index}]",
                    type(unit).__name__,
                    "typed unit object",
                    "The translation witness is malformed.",
                    category="unknown",
                )
            )
            continue
        try:
            rendered = render_tamarin_unit(unit)
        except TamarinAstError as exc:
            diagnostics.append(
                _diagnostic(
                    "formal.typed_unit_invalid",
                    f"typed_units[{index}]",
                    str(exc),
                    "deterministically renderable Tamarin unit",
                    "The typed translation witness cannot be checked against candidate bytes.",
                    category="unknown",
                )
            )
            continue
        if _normalize_source(rendered) not in normalized_source:
            diagnostics.append(
                _diagnostic(
                    "formal.typed_unit_source_mismatch",
                    f"typed_units[{index}]",
                    _text_hash(rendered),
                    "rendered unit present in candidate source",
                    "The reference-model input does not describe the bound .spthy artifact.",
                    category="provenance_error",
                )
            )
    context = _TranslationContext()
    translated = [context.rule(row, index) for index, row in enumerate(rule_units)]
    return {
        "schema_version": "sylph-tr.native-tamarin-reference/1.0",
        "rules": translated,
        "symbol_tables": {
            "variables": dict(sorted(context.variables.items(), key=lambda item: item[1])),
            "public_names": dict(sorted(context.public_names.items(), key=lambda item: item[1])),
            "fact_tags": dict(sorted(context.fact_tags.items(), key=lambda item: item[1])),
        },
    }, diagnostics


def _formula_action(formula: Any) -> tuple[str | None, list[Any], str | None]:
    if not isinstance(formula, Mapping) or formula.get("kind") != "action":
        return None, [], None
    fact = formula.get("fact")
    if not isinstance(fact, Mapping) or not isinstance(fact.get("arguments"), list):
        return None, [], None
    return str(fact.get("name")), list(fact["arguments"]), str(formula.get("timepoint"))


def _validate_formula_contract(
    typed_units: Any,
    obligation: Mapping[str, Any],
) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    lemmas = {
        str(row.get("name")): row
        for row in typed_units
        if isinstance(typed_units, list)
        and isinstance(row, Mapping)
        and row.get("kind") in {"lemma", "source_lemma"}
    } if isinstance(typed_units, list) else {}
    positive_name = str(obligation.get("positive_lemma", ""))
    positive = lemmas.get(positive_name)
    positive_formula = positive.get("formula") if isinstance(positive, Mapping) else None
    positive_body = positive_formula.get("body") if isinstance(positive_formula, Mapping) and positive_formula.get("kind") == "quantifier" and positive_formula.get("quantifier") == "exists" else None
    positive_action, _, _ = _formula_action(positive_body)
    expected_commit = str(obligation.get("commit_action", ""))
    if positive_action != expected_commit:
        diagnostics.append(
            _diagnostic(
                "formal.positive_formula_shape",
                f"typed_units.lemma.{positive_name}.formula",
                positive_action,
                f"exists {expected_commit}(...) @ #i",
                "The positive witness may establish reachability of a different event.",
                category="fail",
            )
        )

    freshness_name = str(obligation.get("freshness_lemma", ""))
    freshness = lemmas.get(freshness_name)
    formula = freshness.get("formula") if isinstance(freshness, Mapping) else None
    outer_body = formula.get("body") if isinstance(formula, Mapping) and formula.get("kind") == "quantifier" and formula.get("quantifier") == "all" else None
    left = outer_body.get("left") if isinstance(outer_body, Mapping) and outer_body.get("kind") == "implies" else None
    right = outer_body.get("right") if isinstance(outer_body, Mapping) and outer_body.get("kind") == "implies" else None
    commit_name, commit_arguments, commit_time = _formula_action(left)
    existential_body = right.get("body") if isinstance(right, Mapping) and right.get("kind") == "quantifier" and right.get("quantifier") == "exists" else None
    operands = existential_body.get("operands") if isinstance(existential_body, Mapping) and existential_body.get("kind") == "and" else None
    fresh_formula = next(
        (item for item in operands if isinstance(item, Mapping) and item.get("kind") == "action"),
        None,
    ) if isinstance(operands, list) else None
    order_formula = next(
        (item for item in operands if isinstance(item, Mapping) and item.get("kind") == "order"),
        None,
    ) if isinstance(operands, list) else None
    fresh_name, fresh_arguments, fresh_time = _formula_action(fresh_formula)
    commit_index = obligation.get("freshness_commit_argument")
    fresh_index = obligation.get("freshness_action_argument")
    commit_value = _lookup(commit_arguments, commit_index)
    fresh_value = _lookup(fresh_arguments, fresh_index)
    expected_fresh = str(obligation.get("freshness_action", ""))
    shape_ok = bool(
        commit_name == expected_commit
        and fresh_name == expected_fresh
        and commit_value is not None
        and fresh_value == commit_value
        and isinstance(order_formula, Mapping)
        and order_formula.get("operator", "<") == "<"
        and order_formula.get("left") == fresh_time
        and order_formula.get("right") == commit_time
    )
    if not shape_ok:
        diagnostics.append(
            _diagnostic(
                "formal.freshness_formula_shape",
                f"typed_units.lemma.{freshness_name}.formula",
                {
                    "commit_action": commit_name,
                    "fresh_action": fresh_name,
                    "shared_value": fresh_value == commit_value and commit_value is not None,
                    "order": deepcopy(order_formula),
                    "commit_time": commit_time,
                    "fresh_time": fresh_time,
                },
                {
                    "shape": "All ... Commit(...,n)@i ==> Ex j. FreshOrigin(n)@j & j<i",
                    "commit_argument": commit_index,
                    "fresh_argument": fresh_index,
                },
                "A verifier-successful property with both action names can still drift by dropping value equality or temporal order.",
                category="fail",
            )
        )
    return diagnostics


def _lookup(values: Any, index: Any) -> Any:
    if not isinstance(values, list) or isinstance(index, bool) or not isinstance(index, int):
        return None
    return values[index] if 0 <= index < len(values) else None


def _descend(term: Any, step: str) -> Any:
    if not isinstance(term, Mapping):
        return None
    kind = term.get("kind")
    if kind == "pair" and step == "pair_left":
        return term.get("left")
    if kind == "pair" and step == "pair_right":
        return term.get("right")
    unary = {
        ("public_key", "public_key_body"),
        ("hash", "hash_body"),
    }
    if (kind, step) in unary:
        return term.get("body")
    body_steps = {
        ("sign", "signature_body"),
        ("mac", "mac_body"),
        ("symmetric_encrypt", "symmetric_body"),
        ("asymmetric_encrypt", "asymmetric_body"),
    }
    key_steps = {
        ("sign", "signature_key"),
        ("mac", "mac_key"),
        ("symmetric_encrypt", "symmetric_key"),
        ("asymmetric_encrypt", "asymmetric_key"),
    }
    if (kind, step) in body_steps:
        return term.get("body")
    if (kind, step) in key_steps:
        return term.get("key")
    return None


def _resolve_path(term: Any, path: Any) -> Any:
    if not isinstance(path, list) or any(step not in _PATH_STEPS for step in path):
        return None
    current = term
    for step in path:
        current = _descend(current, str(step))
        if current is None:
            return None
    return current


def _validate_slot_bridges(
    model: Mapping[str, Any],
    bindings: Any,
    *,
    required_slots: Sequence[str],
    expected_commit_action: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    diagnostics: list[dict[str, Any]] = []
    if not isinstance(bindings, Mapping):
        return {}, [
            _diagnostic(
                "formal.bindings_missing",
                "bindings",
                type(bindings).__name__,
                list(required_slots),
                "The T7 semantic-slot checker has no structural evidence.",
                category="missing",
            )
        ]
    results: dict[str, Any] = {}
    rules = model.get("rules", [])
    for slot in required_slots:
        path = f"bindings.{slot}"
        bridge = bindings.get(slot)
        passed = False
        evidence: dict[str, Any] = {}
        if not isinstance(bridge, Mapping):
            diagnostics.append(
                _diagnostic(
                    "formal.binding_missing",
                    path,
                    type(bridge).__name__,
                    "slot bridge object",
                    f"The required {slot} relation is not certified.",
                    category="missing",
                )
            )
            results[slot] = {"passed": False, "evidence": evidence}
            continue
        rule = _lookup(rules, bridge.get("rule_index"))
        premise = _lookup(rule.get("premises") if isinstance(rule, Mapping) else None, bridge.get("receive_premise_index"))
        received = _lookup(premise.get("arguments") if isinstance(premise, Mapping) else None, bridge.get("receive_argument_index"))
        container = _resolve_path(received, bridge.get("signed_container_path"))
        signed_body = container.get("body") if isinstance(container, Mapping) and container.get("kind") == "sign" else None
        signed_value = _resolve_path(signed_body, bridge.get("signed_field_path"))
        action = _lookup(rule.get("actions") if isinstance(rule, Mapping) else None, bridge.get("commit_action_index"))
        committed = _lookup(action.get("arguments") if isinstance(action, Mapping) else None, bridge.get("commit_argument_index"))
        passed = bool(
            signed_value is not None
            and committed == signed_value
            and isinstance(action, Mapping)
            and action.get("name") == expected_commit_action
        )
        evidence = {
            "rule": None if not isinstance(rule, Mapping) else rule.get("name"),
            "receive_fact": None if not isinstance(premise, Mapping) else premise.get("name"),
            "commit_action": None if not isinstance(action, Mapping) else action.get("name"),
            "signed_value": deepcopy(signed_value),
            "committed_value": deepcopy(committed),
        }
        if not passed:
            diagnostics.append(
                _diagnostic(
                    "formal.binding_mismatch",
                    path,
                    evidence,
                    f"{expected_commit_action} argument equals signed {slot} field",
                    f"Correlated drift can remove or redirect the {slot} requirement while preserving generated interfaces.",
                    category="fail",
                )
            )
        results[slot] = {"passed": passed, "evidence": evidence}
    return results, diagnostics


def _validate_fresh_origin(
    model: Mapping[str, Any],
    bridge: Any,
    *,
    expected_fresh_action: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    diagnostics: list[dict[str, Any]] = []
    if not isinstance(bridge, Mapping):
        return {"passed": False}, [
            _diagnostic(
                "formal.fresh_origin_missing",
                "fresh_origin",
                type(bridge).__name__,
                "cross-rule Fr-to-Fresh bridge",
                "Freshness cannot be connected to an actual Tamarin fresh source.",
                category="missing",
            )
        ]
    rule = _lookup(model.get("rules"), bridge.get("rule_index"))
    premise = _lookup(
        rule.get("premises") if isinstance(rule, Mapping) else None,
        bridge.get("fresh_premise_index"),
    )
    premise_value = _lookup(
        premise.get("arguments") if isinstance(premise, Mapping) else None,
        bridge.get("fresh_argument_index"),
    )
    action = _lookup(
        rule.get("actions") if isinstance(rule, Mapping) else None,
        bridge.get("fresh_action_index"),
    )
    action_value = _lookup(
        action.get("arguments") if isinstance(action, Mapping) else None,
        bridge.get("fresh_action_argument_index"),
    )
    passed = bool(
        isinstance(premise, Mapping)
        and premise.get("name") == "Fr"
        and premise.get("persistent") is False
        and isinstance(action, Mapping)
        and action.get("name") == expected_fresh_action
        and premise_value is not None
        and action_value == premise_value
    )
    evidence = {
        "rule": None if not isinstance(rule, Mapping) else rule.get("name"),
        "fresh_fact": None if not isinstance(premise, Mapping) else premise.get("name"),
        "fresh_fact_persistent": None if not isinstance(premise, Mapping) else premise.get("persistent"),
        "fresh_action": None if not isinstance(action, Mapping) else action.get("name"),
        "premise_value": deepcopy(premise_value),
        "action_value": deepcopy(action_value),
    }
    if not passed:
        diagnostics.append(
            _diagnostic(
                "formal.fresh_origin_mismatch",
                "fresh_origin",
                evidence,
                f"linear Fr value equals emitted {expected_fresh_action} argument",
                "A freshness field without a checked generation origin can be a reused session value.",
                category="fail",
            )
        )
    return {"passed": passed, "evidence": evidence}, diagnostics


def assess_verified_tamarin_bridge(
    *,
    source: str,
    source_structure: Mapping[str, Any],
    contract_obligation: Mapping[str, Any],
    formal_evidence: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Validate a T7/T8 evidence bundle against exact candidate bytes."""

    diagnostics: list[dict[str, Any]] = []
    source_sha256 = _text_hash(source)
    evidence = formal_evidence if isinstance(formal_evidence, Mapping) else {}
    manifest, manifest_sha256, manifest_error = _lean_manifest()
    if manifest_error:
        diagnostics.append(
            _diagnostic(
                "formal.lean_manifest_unavailable",
                "lean_manifest",
                manifest_error,
                "checked proof-manifest.json with proved T7 and bounded T8",
                "The engineering result cannot be connected to the machine-checked theorem set.",
                category="unknown",
            )
        )
    supplied_source_hash = evidence.get("candidate_source_sha256")
    if supplied_source_hash != source_sha256:
        diagnostics.append(
            _diagnostic(
                "formal.candidate_hash_mismatch",
                "candidate_source_sha256",
                supplied_source_hash,
                source_sha256,
                "The bridge evidence may describe a different .spthy candidate.",
                category="provenance_error",
            )
        )
    supplied_manifest_hash = evidence.get("lean_manifest_sha256")
    if manifest_sha256 is not None and supplied_manifest_hash != manifest_sha256:
        diagnostics.append(
            _diagnostic(
                "formal.lean_manifest_hash_mismatch",
                "lean_manifest_sha256",
                supplied_manifest_hash,
                manifest_sha256,
                "The certificate is not bound to the locally audited Lean theorem manifest.",
                category="provenance_error",
            )
        )
    cryptography = source_structure.get("cryptography", {})
    unsupported_surface = {
        "custom_equations": bool(cryptography.get("has_custom_equations")),
        "includes": list(source_structure.get("dependencies", {}).get("include_files", [])),
        "process_count": int(source_structure.get("structure", {}).get("process_count", 0) or 0),
    }
    if unsupported_surface["custom_equations"] or unsupported_surface["includes"] or unsupported_surface["process_count"]:
        diagnostics.append(
            _diagnostic(
                "formal.unsupported_tamarin_surface",
                "candidate",
                unsupported_surface,
                {"custom_equations": False, "includes": [], "process_count": 0},
                "The raw artifact uses syntax or equations outside the proved native-Tamarin reference fragment.",
                category="unknown",
            )
        )
    expected_rule_names = {
        str(row.get("name"))
        for row in source_structure.get("structure", {}).get("rules", [])
        if isinstance(row, Mapping)
    }
    translated_model: dict[str, Any] | None = None
    try:
        translated_model, translation_diagnostics = _translate_rules(
            source,
            evidence.get("typed_units"),
            expected_rule_names=expected_rule_names,
        )
        diagnostics.extend(translation_diagnostics)
    except UnsupportedFormalBridge as exc:
        diagnostics.append(
            _diagnostic(
                "formal.translation_unsupported",
                "typed_units",
                str(exc),
                "terms in the checked native-Tamarin fragment",
                "No Lean theorem is claimed for an unsupported translation.",
                category="unknown",
            )
        )

    diagnostics.extend(
        _validate_formula_contract(evidence.get("typed_units"), contract_obligation)
    )

    required_slots_raw = contract_obligation.get("required_slots", list(_SLOTS))
    required_slots = [str(item) for item in required_slots_raw] if isinstance(required_slots_raw, list) else []
    if set(required_slots) != set(_SLOTS):
        diagnostics.append(
            _diagnostic(
                "formal.required_slots",
                "contract.required_slots",
                required_slots,
                list(_SLOTS),
                "T7 publication mode requires identity, session, payload, and freshness together.",
                category="fail",
            )
        )
    slot_results: dict[str, Any] = {}
    fresh_origin_result: dict[str, Any] = {}
    if translated_model is not None:
        expected_commit_action = str(contract_obligation.get("commit_action", ""))
        slot_results, binding_diagnostics = _validate_slot_bridges(
            translated_model,
            evidence.get("bindings"),
            required_slots=_SLOTS,
            expected_commit_action=expected_commit_action,
        )
        diagnostics.extend(binding_diagnostics)
        expected_fresh_action = str(contract_obligation.get("freshness_action", ""))
        fresh_origin_result, origin_diagnostics = _validate_fresh_origin(
            translated_model,
            evidence.get("fresh_origin"),
            expected_fresh_action=expected_fresh_action,
        )
        diagnostics.extend(origin_diagnostics)

    lemmas = {
        str(row.get("name")): str(row.get("trace_quantifier"))
        for row in source_structure.get("structure", {}).get("lemmas", [])
        if isinstance(row, Mapping)
    }
    proof_rows = evidence.get("proofs")
    proofs = {
        str(row.get("lemma")): row
        for row in proof_rows
        if isinstance(row, Mapping) and isinstance(row.get("lemma"), str)
    } if isinstance(proof_rows, list) else {}
    positive_lemma = contract_obligation.get("positive_lemma")
    if not isinstance(positive_lemma, str) or lemmas.get(positive_lemma) != "exists-trace":
        diagnostics.append(
            _diagnostic(
                "formal.positive_lemma",
                "contract.positive_lemma",
                positive_lemma,
                "an exists-trace lemma declared by the bound source",
                "T8 requires an executable positive witness and rejects vacuous universal-only success.",
                category="fail",
            )
        )
    else:
        diagnostics.extend(
            _validate_proof_record(
                proofs.get(positive_lemma),
                source_sha256=source_sha256,
                expected_lemma=positive_lemma,
                expected_quantifier="exists-trace",
                path=f"proofs.{positive_lemma}",
            )
        )
    universal_raw = contract_obligation.get("universal_lemmas")
    universal_lemmas = [str(item) for item in universal_raw] if isinstance(universal_raw, list) else []
    if not universal_lemmas:
        diagnostics.append(
            _diagnostic(
                "formal.universal_lemmas_missing",
                "contract.universal_lemmas",
                universal_raw,
                "at least one independently required all-traces lemma",
                "The unrestricted T8 branch has no forbidden-trace or agreement obligation.",
                category="missing",
            )
        )
    freshness_lemma = contract_obligation.get("freshness_lemma")
    if not isinstance(freshness_lemma, str) or freshness_lemma not in universal_lemmas:
        diagnostics.append(
            _diagnostic(
                "formal.freshness_lemma_binding",
                "contract.freshness_lemma",
                freshness_lemma,
                "a member of contract.universal_lemmas",
                "The cross-rule Fr/Fresh origin is not connected to the committed freshness field.",
                category="fail",
            )
        )
    else:
        lemma_row = next(
            (
                row
                for row in source_structure.get("structure", {}).get("lemmas", [])
                if isinstance(row, Mapping) and row.get("name") == freshness_lemma
            ),
            None,
        )
        references = set(lemma_row.get("action_fact_references", [])) if isinstance(lemma_row, Mapping) else set()
        expected_refs = {
            str(contract_obligation.get("commit_action", "")),
            str(contract_obligation.get("freshness_action", "")),
        }
        if not expected_refs.issubset(references):
            diagnostics.append(
                _diagnostic(
                    "formal.freshness_lemma_actions",
                    f"lemmas.{freshness_lemma}.action_fact_references",
                    sorted(references),
                    sorted(expected_refs),
                    "The verified lemma does not even reference both freshness generation and commitment actions.",
                    category="fail",
                )
            )
    for lemma in universal_lemmas:
        if lemmas.get(lemma) != "all-traces":
            diagnostics.append(
                _diagnostic(
                    "formal.universal_lemma",
                    f"contract.universal_lemmas.{lemma}",
                    lemmas.get(lemma),
                    "all-traces",
                    "Only an all-traces lemma can discharge the unrestricted universal branch.",
                    category="fail",
                )
            )
            continue
        diagnostics.extend(
            _validate_proof_record(
                proofs.get(lemma),
                source_sha256=source_sha256,
                expected_lemma=lemma,
                expected_quantifier="all-traces",
                path=f"proofs.{lemma}",
            )
        )

    categories = {str(row.get("category")) for row in diagnostics}
    passed = not diagnostics
    if passed:
        verdict = "pass"
    elif "provenance_error" in categories:
        verdict = "provenance_error"
    elif categories & {"missing", "unknown"}:
        verdict = "unknown"
    else:
        verdict = "fail"
    report = {
        "schema_version": FORMAL_BRIDGE_SCHEMA_VERSION,
        "verdict": verdict,
        "passed": passed,
        "candidate_source_sha256": source_sha256,
        "contract_obligation_sha256": _canonical_hash(contract_obligation),
        "lean_manifest_sha256": manifest_sha256,
        "lean_manifest_status": "bound" if manifest is not None else "unavailable",
        "reference_model": translated_model,
        "reference_model_sha256": _canonical_hash(translated_model) if translated_model is not None else None,
        "slot_results": slot_results,
        "fresh_origin_result": fresh_origin_result,
        "positive_lemma": positive_lemma,
        "universal_lemmas": universal_lemmas,
        "proof_evidence_sha256": _canonical_hash(proof_rows) if isinstance(proof_rows, list) else None,
        "formal_claim": {
            "t7": "four commit-slot bindings plus cross-rule Fr-to-Fresh generation binding in the checked reference fragment",
            "t8": "conditional unrestricted composition using source-bound Tamarin all-traces evidence",
            "bounded_t8_available": True,
            "unrestricted_tamarin_soundness_in_tcb": True,
            "raw_parser_translation_validation": True,
        },
        "diagnostics": diagnostics,
    }
    report["bridge_sha256"] = _canonical_hash(report)
    return report


__all__ = [
    "FORMAL_BRIDGE_SCHEMA_VERSION",
    "PROOF_EVIDENCE_SCHEMA_VERSION",
    "UnsupportedFormalBridge",
    "assess_verified_tamarin_bridge",
    "build_tamarin_proof_evidence",
    "lean_proof_manifest_sha256",
]
