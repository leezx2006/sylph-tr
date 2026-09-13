"""Verifier-guided obligation search primitives for Tamarin generation.

VOST-CoT deliberately stores only auditable search state.  A node is a bound
Protocol IR plus a concrete Tamarin candidate and checker observations; an
edge is a small typed patch.  Free-form model reasoning is neither required
nor treated as evidence.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Mapping, Sequence

from sylph_tr.constraints import make_verifier_constraint
from sylph_tr.compiler.tamarin_ast import TamarinAstError
from sylph_tr.compiler.tamarin_ast import render_tamarin_unit
from sylph_tr.compiler.tamarin_ast import typed_ast_patch_contract
from sylph_tr.compiler.tamarin_ast import unit_ast_identity


PATCH_OPERATIONS = frozenset(
    {
        "initialize_theory",
        "replace_rule",
        "replace_lemma",
        "insert_rule",
        "insert_lemma",
        "replace_source_lemma",
        "insert_source_lemma",
        "replace_restriction",
        "insert_restriction",
    }
)
_NAMED_UNIT = re.compile(
    r"(?im)^\s*(rule|lemma|restriction)\s+([A-Za-z][A-Za-z0-9_]*)\b"
)
_TOP_LEVEL = re.compile(
    r"(?im)^\s*(?:rule|lemma|restriction|difflemma|predicate|tactic|process|end)\b"
)
_THEORY = re.compile(r"(?im)^\s*theory\s+([A-Za-z][A-Za-z0-9_]*)\b")


def source_sha256(source: str) -> str:
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def canonical_hash(value: Any) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def typed_patch_contract(*, base_source: str | None, obligation_id: str) -> dict[str, Any]:
    """Return the JSON shape requested from a local synthesizer."""

    return {
        "schema_version": "1.0",
        "target_obligation": obligation_id,
        "base_source_sha256": source_sha256(base_source) if base_source else None,
        "changes": [
            {
                "operation": "replace_rule|replace_lemma|insert_rule|insert_lemma",
                "target_name": "ExactExistingOrNewName",
                "content": "one complete rule or lemma declaration",
            }
        ],
        "expected_effects": ["one bounded, machine-checkable effect"],
    }


def _violation(code: str, message: str, **facts: Any) -> dict[str, Any]:
    return make_verifier_constraint(
        code, message, source="typed_patch", target=facts.get("path"),
        expected=facts.get("expected"), actual=facts.get("actual", facts.get("observed")),
        allowed_values=facts.get("allowed_values"), facts=facts,
    )


def _unit_span(source: str, *, kind: str, name: str) -> tuple[int, int] | None:
    for match in _NAMED_UNIT.finditer(source):
        if match.group(1).lower() != kind or match.group(2) != name:
            continue
        next_match = _TOP_LEVEL.search(source, match.end())
        end = next_match.start() if next_match else len(source)
        return match.start(), end
    return None


def _content_identity(content: str) -> tuple[str, str] | None:
    match = _NAMED_UNIT.match(content)
    if not match:
        return None
    return match.group(1).lower(), match.group(2)


def validate_typed_patch(
    raw: Any,
    *,
    base_source: str | None,
    allowed_obligations: Sequence[str] = (),
) -> dict[str, Any]:
    """Validate hash binding and the bounded typed-delta schema."""

    patch = dict(raw) if isinstance(raw, Mapping) else {}
    violations: list[dict[str, Any]] = []
    if not isinstance(raw, Mapping):
        violations.append(_violation("vost.patch.object", "typed_patch must be an object"))
    schema_version = patch.get("schema_version")
    if schema_version not in {"1.0", "2.0"}:
        violations.append(
            _violation("vost.patch.schema", "schema_version must equal 1.0 or 2.0")
        )

    target_obligation = patch.get("target_obligation")
    allowed = set(allowed_obligations)
    if not isinstance(target_obligation, str) or not target_obligation:
        violations.append(_violation("vost.patch.obligation", "target_obligation is required"))
    elif allowed and target_obligation not in allowed:
        violations.append(
            _violation(
                "vost.patch.obligation_unknown",
                "target_obligation is outside the open obligation set",
                observed=target_obligation,
                allowed=sorted(allowed),
            )
        )

    expected_hash = source_sha256(base_source) if base_source is not None else None
    observed_hash = patch.get("base_source_sha256")
    if observed_hash != expected_hash:
        violations.append(
            _violation(
                "vost.patch.base_hash",
                "patch is not bound to the selected parent source",
                expected=expected_hash,
                observed=observed_hash,
            )
        )

    changes = patch.get("changes")
    if not isinstance(changes, list) or not 1 <= len(changes) <= 4:
        violations.append(
            _violation("vost.patch.change_count", "changes must contain 1..4 local edits")
        )
        changes = []
    for index, change in enumerate(changes):
        path = f"changes[{index}]"
        if not isinstance(change, Mapping):
            violations.append(_violation("vost.patch.change", f"{path} must be an object"))
            continue
        operation = change.get("operation")
        if operation not in PATCH_OPERATIONS:
            violations.append(
                _violation(
                    "vost.patch.operation",
                    f"{path}.operation is unsupported",
                    observed=operation,
                )
            )
            continue
        content = change.get("content")
        unit_ast = change.get("unit_ast")
        if schema_version == "2.0" and operation != "initialize_theory":
            if content is not None:
                violations.append(
                    _violation(
                        "vost.patch.ast_text_forbidden",
                        f"{path}.content is forbidden in a V3 AST patch",
                    )
                )
            try:
                content = render_tamarin_unit(unit_ast)
            except TamarinAstError as exc:
                violations.append(
                    _violation("vost.patch.unit_ast", str(exc), change_index=index)
                )
                continue
        elif not isinstance(content, str) or not content.strip() or len(content) > 120_000:
            violations.append(
                _violation("vost.patch.content", f"{path}.content must be bounded source text")
            )
            continue
        target_name = change.get("target_name")
        if operation == "initialize_theory":
            if base_source is not None:
                violations.append(
                    _violation(
                        "vost.patch.initialize_parent",
                        "initialize_theory is valid only for an empty parent",
                    )
                )
            if not _THEORY.search(content) or not re.search(r"(?im)^\s*end\s*$", content):
                violations.append(
                    _violation("vost.patch.theory", "initialize_theory needs a complete theory")
                )
            continue
        if base_source is None:
            violations.append(
                _violation(
                    "vost.patch.missing_parent",
                    "local edits require a parent source",
                    operation=operation,
                )
            )
        if not isinstance(target_name, str) or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9_]*", target_name
        ):
            violations.append(
                _violation("vost.patch.target_name", f"{path}.target_name is invalid")
            )
            continue
        if operation.endswith("rule"):
            expected_kind = "rule"
        elif operation.endswith("restriction"):
            expected_kind = "restriction"
        else:
            expected_kind = "lemma"
        if schema_version == "2.0":
            try:
                identity = unit_ast_identity(unit_ast)
            except TamarinAstError:
                identity = None
        else:
            identity = _content_identity(content.strip())
        if identity != (expected_kind, target_name):
            violations.append(
                _violation(
                    "vost.patch.content_identity",
                    "content declaration kind/name must match the typed target",
                    expected=[expected_kind, target_name],
                    observed=list(identity) if identity else None,
                )
            )
        exists = bool(
            base_source
            and _unit_span(base_source, kind=expected_kind, name=target_name)
        )
        if operation.startswith("replace_") and not exists:
            violations.append(
                _violation(
                    "vost.patch.target_missing",
                    "replace target does not exist in parent",
                    target_name=target_name,
                )
            )
        if operation.startswith("insert_") and exists:
            violations.append(
                _violation(
                    "vost.patch.target_exists",
                    "insert target already exists in parent",
                    target_name=target_name,
                )
            )

    effects = patch.get("expected_effects")
    if not isinstance(effects, list) or not effects or any(
        not isinstance(item, str) or not item.strip() or len(item) > 500 for item in effects
    ):
        violations.append(
            _violation("vost.patch.effects", "expected_effects must be a non-empty string list")
        )

    normalized = json.loads(json.dumps(patch, ensure_ascii=False))
    return {
        "schema_version": "1.0",
        "passed": not violations,
        "violations": violations,
        "typed_patch": normalized,
        "patch_sha256": canonical_hash(normalized),
        "base_source_sha256": expected_hash,
    }


def apply_typed_patch(base_source: str | None, patch: Mapping[str, Any]) -> str:
    """Apply a validated patch using deterministic top-level-unit edits."""

    report = validate_typed_patch(patch, base_source=base_source)
    if not report["passed"]:
        raise ValueError(
            "invalid typed patch: "
            + ", ".join(item["code"] for item in report["violations"][:6])
        )
    source = base_source
    for change in patch["changes"]:
        operation = change["operation"]
        content = (
            render_tamarin_unit(change["unit_ast"])
            if patch.get("schema_version") == "2.0" and operation != "initialize_theory"
            else change["content"].strip()
        )
        if operation == "initialize_theory":
            source = content + "\n"
            continue
        assert source is not None
        if operation.endswith("rule"):
            kind = "rule"
        elif operation.endswith("restriction"):
            kind = "restriction"
        else:
            kind = "lemma"
        target = change["target_name"]
        if operation.startswith("replace_"):
            span = _unit_span(source, kind=kind, name=target)
            if span is None:  # pragma: no cover - validation already guarantees this
                raise ValueError(f"missing {kind} target: {target}")
            source = source[: span[0]] + content + "\n\n" + source[span[1] :].lstrip()
        else:
            end_match = list(re.finditer(r"(?im)^\s*end\s*$", source))
            if not end_match:
                raise ValueError("parent source has no final end")
            position = end_match[-1].start()
            source = source[:position].rstrip() + "\n\n" + content + "\n\n" + source[position:]
    return (source or "").strip() + "\n"


def patch_signature(patch: Mapping[str, Any]) -> str:
    """Stable identity used to blacklist a failed state transition."""

    return canonical_hash(
        {
            "target_obligation": patch.get("target_obligation"),
            "base_source_sha256": patch.get("base_source_sha256"),
            "changes": patch.get("changes", []),
        }
    )


def _verification_counts(report: Mapping[str, Any]) -> tuple[int, int, int, int]:
    passed_stages = failed_stages = verified = adverse = 0
    results = report.get("results")
    if not isinstance(results, list):
        return passed_stages, failed_stages, verified, adverse
    for result in results:
        if not isinstance(result, Mapping):
            continue
        stages = result.get("stages")
        if not isinstance(stages, list):
            continue
        for stage in stages:
            if not isinstance(stage, Mapping):
                continue
            if stage.get("outcome") == "passed":
                passed_stages += 1
            elif stage.get("outcome") in {"failed", "unknown"}:
                failed_stages += 1
            details = stage.get("details")
            obligations = details.get("obligations") if isinstance(details, Mapping) else None
            if not isinstance(obligations, list):
                continue
            for obligation in obligations:
                if not isinstance(obligation, Mapping):
                    continue
                observed = str(obligation.get("observed", "")).lower()
                if observed in {"verified", "passed", "true"}:
                    verified += 1
                elif observed in {"falsified", "failed", "false", "unknown", "timeout"}:
                    adverse += 1
    return passed_stages, failed_stages, verified, adverse


def candidate_score(
    *,
    source: str,
    static_report: Mapping[str, Any],
    verification: Mapping[str, Any] | None = None,
) -> tuple[int, int, int, int, int, int, int]:
    """Lexicographic machine score; LLM self-evaluation is intentionally absent."""

    static_pass = int(bool(static_report.get("passed")))
    static_violations = len(static_report.get("violations", []))
    if verification is None:
        return (static_pass, 0, 0, 0, 0, -static_violations, -len(source))
    passed_stages, failed_stages, verified, adverse = _verification_counts(verification)
    checker_pass = int(verification.get("return_code") == 0)
    return (
        static_pass,
        checker_pass,
        verified,
        passed_stages,
        -adverse,
        -(static_violations + failed_stages),
        -len(source),
    )


def proof_state(
    *,
    node_id: str,
    parent_id: str | None,
    protocol_ir_sha256: str | None,
    source: str,
    static_report: Mapping[str, Any],
    verification: Mapping[str, Any] | None,
    feedback: Sequence[Mapping[str, Any]] = (),
    depth: int,
) -> dict[str, Any]:
    """Create the compact state that drives retrieval and subsequent patches."""

    passed_stages, failed_stages, verified, adverse = _verification_counts(
        verification or {}
    )
    open_obligations = list(
        dict.fromkeys(
            str(item.get("obligation_id"))
            for item in feedback
            if isinstance(item, Mapping) and item.get("obligation_id")
        )
    )
    failure_codes = list(
        dict.fromkeys(
            str(item.get("code") or item.get("facts", {}).get("constraint_code"))
            for item in [*static_report.get("violations", []), *feedback]
            if isinstance(item, Mapping)
            and (item.get("code") or isinstance(item.get("facts"), Mapping))
            and (item.get("code") or item.get("facts", {}).get("constraint_code"))
        )
    )
    if not static_report.get("passed"):
        phase = "skeleton"
    elif verification is None or verification.get("return_code") not in {0, None}:
        phase = "verification"
    elif open_obligations:
        phase = "properties"
    else:
        phase = "closed"
    return {
        "schema_version": "1.0",
        "node_id": node_id,
        "parent_id": parent_id,
        "depth": depth,
        "phase": phase,
        "protocol_ir_sha256": protocol_ir_sha256,
        "source_sha256": source_sha256(source),
        "open_obligations": open_obligations,
        "failure_codes": failure_codes,
        "checker_progress": {
            "passed_stages": passed_stages,
            "failed_stages": failed_stages,
            "verified_obligations": verified,
            "adverse_obligations": adverse,
        },
        "score": list(
            candidate_score(
                source=source,
                static_report=static_report,
                verification=verification,
            )
        ),
    }


__all__ = [
    "PATCH_OPERATIONS",
    "apply_typed_patch",
    "candidate_score",
    "canonical_hash",
    "patch_signature",
    "proof_state",
    "source_sha256",
    "typed_ast_patch_contract",
    "typed_patch_contract",
    "validate_typed_patch",
]
