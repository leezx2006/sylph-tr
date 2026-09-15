"""Fail-closed Tamarin checkpoints for deterministically elaborated rules."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.checker import (
    CheckConfig,
    CheckStatus,
    check_file,
    get_tamarin_version,
    resolve_tamarin_binary,
)

from sylph_tr.compiler.tamarin_ast import render_tamarin_unit


RULE_SEAL_REPORT_VERSION = "sylph-tr.rule-seal-report/1.0"


def _checkpoint_filename(index: int, rule_name: str) -> str:
    """Return a deterministic, portable filename without losing rule identity."""

    slug = "".join(
        character if character.isalnum() or character in {"_", "-"} else "_"
        for character in rule_name
    ).strip("_-")
    slug = (slug or "rule")[:24]
    identity = canonical_sha256({"rule_name": rule_name})[:12]
    return f"{index:03d}-{slug}-{identity}.spthy"


@dataclass(frozen=True, slots=True)
class RuleSealConfig:
    tamarin: str
    artifact_dir: Path
    timeout_seconds: float = 60.0
    extra_args: tuple[str, ...] = ()
    max_output_chars: int = 1_000_000
    cancelled: Callable[[], bool] | None = None


def _prefix_source(
    compiled: Mapping[str, Any],
    rules: Sequence[Mapping[str, Any]],
) -> str:
    plan = compiled["tamarin_plan"]
    imported_preamble = plan.get("imported_preamble")
    if isinstance(imported_preamble, str) and imported_preamble.strip():
        chunks = [imported_preamble.rstrip()]
        for rule in rules:
            source = rule.get("source")
            if not isinstance(source, str) or not source.strip():
                raise ValueError("imported rule is missing its certified source")
            chunks.append(source.strip())
        chunks.extend(["end", ""])
        return "\n\n".join(chunks)
    lines = [f"theory {plan['theory_name']}", "begin"]
    builtins = plan.get("builtins", [])
    if builtins:
        lines.extend(["", "builtins: " + ", ".join(str(row) for row in builtins)])
    functions = plan.get("functions", [])
    if functions:
        rendered_functions = []
        for row in functions:
            suffix = " [private]" if row.get("private") is True else ""
            rendered_functions.append(f"{row['name']}/{row['arity']}{suffix}")
        lines.extend(["", "functions: " + ", ".join(rendered_functions)])
    for rule in rules:
        lines.extend(["", render_tamarin_unit(rule)])
    lines.extend(["", "end", ""])
    return "\n".join(lines)


def seal_compiled_protocol_rules(
    compiled: Mapping[str, Any],
    config: RuleSealConfig,
) -> dict[str, Any]:
    """Check every rule prefix with the real Tamarin derivation checker.

    A rule is committed only if the theory prefix ending at that rule is both
    syntactically valid and well formed.  Later rules are never checked after a
    failed seal, which preserves an auditable first rejection point.
    """

    scoped_ir = compiled.get("scoped_ir")
    local_derivability = (
        scoped_ir.get("derivability", {})
        if isinstance(scoped_ir, Mapping)
        else {}
    )
    if local_derivability.get("passed") is not True:
        body = {
            "schema_version": RULE_SEAL_REPORT_VERSION,
            "passed": False,
            "status": "local_derivability_rejected",
            "tamarin_invoked": False,
            "checkpoints": [],
            "first_rejection": {
                "phase": "local_derivability",
                "violations": list(local_derivability.get("violations", [])),
            },
            "scoped_ir_sha256": (
                scoped_ir.get("scoped_ir_sha256")
                if isinstance(scoped_ir, Mapping)
                else None
            ),
        }
        return {**body, "report_sha256": canonical_sha256(body)}

    rule_ast = compiled.get("rule_ast", {})
    rules = [
        row
        for row in rule_ast.get("units", [])
        if isinstance(row, Mapping) and row.get("kind") in {"rule", "imported_rule"}
    ] if isinstance(rule_ast, Mapping) else []
    if not rules:
        body = {
            "schema_version": RULE_SEAL_REPORT_VERSION,
            "passed": False,
            "status": "no_rules",
            "tamarin_invoked": False,
            "checkpoints": [],
            "first_rejection": {"phase": "elaboration", "message": "no rules to seal"},
            "scoped_ir_sha256": scoped_ir.get("scoped_ir_sha256"),
        }
        return {**body, "report_sha256": canonical_sha256(body)}

    binary = resolve_tamarin_binary(config.tamarin)
    tamarin_version = get_tamarin_version(binary)
    config.artifact_dir.mkdir(parents=True, exist_ok=True)
    imported_preamble = compiled.get("tamarin_plan", {}).get("imported_preamble")
    if isinstance(imported_preamble, str) and imported_preamble.strip():
        # Imported rules were already segmented by the signed canonical typed-IR
        # exporter. Check them in their complete theory context once, then bind
        # that exact result and each specialized rule hash into one checkpoint.
        # This mirrors the v3 library certifier and avoids exponential source
        # saturation on successively longer artificial prefixes.
        full_source = compiled.get("model_spthy")
        if not isinstance(full_source, str) or not full_source.strip():
            raise ValueError("imported sketch is missing its complete model source")
        path = config.artifact_dir / "full-rule-context.spthy"
        path.write_text(full_source, encoding="utf-8", newline="\n")
        result = check_file(
            path,
            CheckConfig(
                tamarin=binary,
                timeout_seconds=config.timeout_seconds,
                extra_args=config.extra_args,
                max_output_chars=config.max_output_chars,
                cancelled=config.cancelled,
            ),
        )
        result_data = asdict(result)
        accepted = (
            result_data.get("status") == CheckStatus.PASSED.value
            and result_data.get("syntax_ok") is True
            and result_data.get("wellformed_ok") is True
        )
        full_sha256 = text_sha256(full_source)
        checkpoints = []
        for index, rule in enumerate(rules, 1):
            body = {
                "index": index,
                "rule_name": str(rule.get("name", f"rule_{index}")),
                "rule_ast_sha256": canonical_sha256(rule),
                "full_context_sha256": full_sha256,
                "source_path": str(path),
                "tamarin_version": tamarin_version,
                "cache_hit": index > 1,
                "accepted": accepted,
                "check": result_data,
            }
            checkpoints.append({**body, "checkpoint_sha256": canonical_sha256(body)})
        report_body = {
            "schema_version": RULE_SEAL_REPORT_VERSION,
            "passed": accepted,
            "status": "sealed" if accepted else "rule_rejected",
            "seal_mode": "signed_import_full_theory_context",
            "tamarin_invoked": True,
            "tamarin_version": tamarin_version,
            "expected_rule_count": len(rules),
            "sealed_rule_count": len(rules) if accepted else 0,
            "checkpoints": checkpoints,
            "first_rejection": None if accepted else {
                "phase": "tamarin_rule_seal",
                "status": result_data.get("status"),
                "diagnostic": result_data.get("diagnostic"),
                "full_context_sha256": full_sha256,
            },
            "scoped_ir_sha256": scoped_ir.get("scoped_ir_sha256"),
            "model_sha256": compiled.get("model_sha256"),
            "semantic_boundary": (
                "Every imported rule is hash-bound to one successful Tamarin syntax "
                "and wellformedness check of the exact complete generated theory; "
                "security properties still require fresh proofs."
            ),
        }
        return {**report_body, "report_sha256": canonical_sha256(report_body)}
    checkpoints: list[dict[str, Any]] = []
    first_rejection: dict[str, Any] | None = None
    cache: dict[str, dict[str, Any]] = {}
    for index, rule in enumerate(rules, 1):
        prefix = _prefix_source(compiled, rules[:index])
        prefix_sha256 = text_sha256(prefix)
        safe_name = str(rule.get("name", f"rule_{index}"))
        path = config.artifact_dir / _checkpoint_filename(index, safe_name)
        path.write_text(prefix, encoding="utf-8", newline="\n")
        cached = cache.get(prefix_sha256)
        if cached is None:
            result = check_file(
                path,
                CheckConfig(
                    tamarin=binary,
                    timeout_seconds=config.timeout_seconds,
                    extra_args=config.extra_args,
                    max_output_chars=config.max_output_chars,
                    cancelled=config.cancelled,
                ),
            )
            result_data = asdict(result)
            cache[prefix_sha256] = result_data
            cache_hit = False
        else:
            result_data = dict(cached)
            cache_hit = True
        accepted = (
            result_data.get("status") == CheckStatus.PASSED.value
            and result_data.get("syntax_ok") is True
            and result_data.get("wellformed_ok") is True
        )
        checkpoint_body = {
            "index": index,
            "rule_name": safe_name,
            "rule_ast_sha256": canonical_sha256(rule),
            "prefix_sha256": prefix_sha256,
            "source_path": str(path),
            "tamarin_version": tamarin_version,
            "cache_hit": cache_hit,
            "accepted": accepted,
            "check": result_data,
        }
        checkpoint = {
            **checkpoint_body,
            "checkpoint_sha256": canonical_sha256(checkpoint_body),
        }
        checkpoints.append(checkpoint)
        if not accepted:
            first_rejection = {
                "phase": "tamarin_rule_seal",
                "rule_name": safe_name,
                "index": index,
                "status": result_data.get("status"),
                "diagnostic": result_data.get("diagnostic"),
                "prefix_sha256": prefix_sha256,
            }
            break

    passed = len(checkpoints) == len(rules) and all(
        row["accepted"] for row in checkpoints
    )
    body = {
        "schema_version": RULE_SEAL_REPORT_VERSION,
        "passed": passed,
        "status": "sealed" if passed else "rule_rejected",
        "tamarin_invoked": True,
        "tamarin_version": tamarin_version,
        "expected_rule_count": len(rules),
        "sealed_rule_count": sum(1 for row in checkpoints if row["accepted"]),
        "checkpoints": checkpoints,
        "first_rejection": first_rejection,
        "scoped_ir_sha256": scoped_ir.get("scoped_ir_sha256"),
        "model_sha256": compiled.get("model_sha256"),
        "semantic_boundary": (
            "Each accepted checkpoint establishes Tamarin syntax and wellformedness "
            "for the exact theory prefix; security properties are proved only after "
            "all rules are sealed."
        ),
    }
    return {**body, "report_sha256": canonical_sha256(body)}


__all__ = [
    "RULE_SEAL_REPORT_VERSION",
    "RuleSealConfig",
    "seal_compiled_protocol_rules",
]
