"""Typed, JSON-serialisable intermediate representation for native Tamarin.

The IR is intentionally smaller than the Tamarin AST.  Every accepted node is
losslessly tied to source text and every omitted construct is reported by the
front-end as ``UNKNOWN``.  This is an assurance boundary, not a replacement
parser for Tamarin.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping


NATIVE_IR_SCHEMA_VERSION = "sylph-tr.native-tamarin-ir/1.0"


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def source_span(source: str, start: int, end: int, *, source_path: str | None = None) -> dict[str, Any]:
    return {
        "source_path": source_path,
        "start_offset": start,
        "end_offset": end,
        "start_line": source.count("\n", 0, start) + 1,
        "end_line": source.count("\n", 0, end) + 1,
    }


def witness(source: str, start: int, end: int, *, source_path: str | None = None) -> dict[str, Any]:
    row = {
        "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "span": source_span(source, start, end, source_path=source_path),
        "source_text": source[start:end],
    }
    row["witness_sha256"] = canonical_hash(row)
    return row


def term(
    kind: str,
    *,
    raw: str,
    name: str | None = None,
    arguments: list[dict[str, Any]] | None = None,
    sort: str | None = None,
    operator: str | None = None,
) -> dict[str, Any]:
    return {
        "kind": kind,
        "name": name,
        "sort": sort,
        "operator": operator,
        "arguments": arguments or [],
        "raw": raw,
    }


def term_fingerprint(value: Mapping[str, Any], *, alpha: dict[str, str] | None = None) -> Any:
    """Structural fingerprint, optionally alpha-normalising variables."""

    alpha = {} if alpha is None else alpha
    kind = str(value.get("kind"))
    name = value.get("name")
    if kind in {"variable", "fresh_variable", "public_variable", "temporal_variable"}:
        key = f"{kind}:{name}"
        if key not in alpha:
            alpha[key] = f"v{len(alpha)}"
        name = alpha[key]
    return (
        kind,
        name,
        value.get("sort"),
        value.get("operator"),
        tuple(term_fingerprint(child, alpha=alpha) for child in value.get("arguments", [])),
    )


def term_identity_fingerprint(value: Mapping[str, Any]) -> Any:
    """Structural fingerprint preserving variable identity inside one rule."""

    return (
        str(value.get("kind")),
        value.get("name"),
        value.get("sort"),
        value.get("operator"),
        tuple(term_identity_fingerprint(child) for child in value.get("arguments", [])),
    )


def fact_fingerprint(value: Mapping[str, Any], *, alpha: dict[str, str] | None = None) -> Any:
    alpha = {} if alpha is None else alpha
    return (
        bool(value.get("persistent")),
        value.get("name"),
        tuple(term_fingerprint(arg, alpha=alpha) for arg in value.get("arguments", [])),
    )


def diagnostic(
    code: str,
    path: str,
    actual: Any,
    expected: Any,
    semantic_impact: str,
    *,
    category: str = "unknown",
) -> dict[str, Any]:
    row = {
        "code": code,
        "path": path,
        "actual": actual,
        "expected": expected,
        "semantic_impact": semantic_impact,
        "category": category,
    }
    row["evidence_hash"] = canonical_hash(row)
    return row


__all__ = [
    "NATIVE_IR_SCHEMA_VERSION",
    "canonical_hash",
    "diagnostic",
    "fact_fingerprint",
    "source_span",
    "term",
    "term_fingerprint",
    "term_identity_fingerprint",
    "witness",
]
