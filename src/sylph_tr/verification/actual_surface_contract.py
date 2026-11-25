"""Complete-consumption evidence for the closed canonical target surface.

This is an independently inventoried engineering check, not an official Tamarin
parser or a proof of its semantics.  The ordinary parser still checks each body.
The lexical inventory prevents a supplied/changed parser result from silently
dropping declarations; every original byte belongs to a recorded source span.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from sylph_tr.verification.canonical_formula_surface import actual_units
from sylph_tr.verification.surface_trivia import mask_comments

SURFACE_CONTRACT_VERSION = "actual-surface-consumption-v1"
REMAINING_OFFICIAL_OBLIGATIONS = (
    "actual_surface_decode_sound",
    "admitted_equational_semantics_adequate",
    "official_core_run_coverage",
    "equality_restriction_guard_equivalence",
    "official_formula_satisfaction_preserved",
)


class ActualSurfaceContractError(ValueError):
    """A complete actual-target inventory could not be established."""


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _json_digest(value: Any) -> str:
    return _digest(json.dumps(value, sort_keys=True, ensure_ascii=False,
                              separators=(",", ":"), allow_nan=False).encode("utf-8"))


def _tokens(masked: str) -> list[tuple[str, int, int]]:
    """Scan identifiers and quoted regions without discovering headers in them."""
    result, i = [], 0
    while i < len(masked):
        if masked[i].isspace():
            i += 1
            continue
        start = i
        if masked[i] in "'\"":
            quote = masked[i]
            i += 1
            while i < len(masked):
                if masked[i] == "\\":
                    i += 2
                elif masked[i] == quote:
                    i += 1
                    break
                else:
                    i += 1
            # mask_comments already rejects unterminated quoted regions.
        elif masked[i].isascii() and (masked[i].isalnum() or masked[i] == "_"):
            i += 1
            while i < len(masked) and masked[i].isascii() and (
                    masked[i].isalnum() or masked[i] == "_"):
                i += 1
        else:
            i += 1
        result.append((masked[start:i], start, i))
    return result


def _inventory(model: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    masked = mask_comments(model)
    tokens = _tokens(masked)
    headers = []
    for index, (token, start, _) in enumerate(tokens):
        if token not in {"rule", "restriction", "lemma", "end"}:
            continue
        line_start = masked.rfind("\n", 0, start) + 1
        if masked[line_start:start].strip():
            continue
        if token == "end":
            headers.append((token, None, start, index))
        else:
            if index + 2 >= len(tokens):
                raise ActualSurfaceContractError("surface.inventory: incomplete declaration")
            name, colon = tokens[index + 1][0], tokens[index + 2][0]
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name) or colon != ":":
                raise ActualSurfaceContractError("surface.inventory: unsupported declaration header")
            headers.append((token, name, start, index))
    if not headers or headers[-1][0] != "end" or any(h[0] == "end" for h in headers[:-1]):
        raise ActualSurfaceContractError("surface.inventory: one terminal end required")
    if headers[-1][3] != len(tokens) - 1:
        raise ActualSurfaceContractError("surface.inventory: text after terminal end")

    prefix = [token for token, _, _ in tokens[:headers[0][3]]]
    if len(prefix) < 6 or prefix[0] != "theory" or prefix[2] != "begin" or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9_]*", prefix[1]):
        raise ActualSurfaceContractError("surface.inventory: unsupported theory prefix")
    remainder = prefix[3:]
    builtins, functions = [], []
    if remainder[:3] == ["builtins", ":", "signing"]:
        builtins = ["signing"]
        remainder = remainder[3:]
    if remainder[:5] == ["functions", ":", "mac", "/", "2"]:
        functions = [{"name": "mac", "arity": 2}]
        remainder = remainder[5:]
    if remainder or not (builtins or functions):
        raise ActualSurfaceContractError("surface.inventory: unsupported crypto declarations")
    declarations = [{"kind": kind, "name": name, "start": start}
                    for kind, name, start, _ in headers]
    return declarations, {"theory": prefix[1], "builtins": builtins, "functions": functions}


def prepare_surface(model: str, parsed_units: list[dict[str, Any]] | None = None,
                    *, surface_mapping: dict[str, Any] | None = None) -> dict[str, Any]:
    """Bind every source byte and declaration to the actual finite-parser result.

    ``parsed_units`` (if provided) is the caller's full, ordered result, including
    normalization when ``surface_mapping`` is supplied. It must match a fresh
    parse. No certificate returned here discharges a mathematical obligation.
    """
    declarations, prefix = _inventory(model)
    raw_units, surface = actual_units({"model_spthy": model}, prefix["theory"])
    expected = [(d["kind"], d["name"]) for d in declarations[:-1]]
    actual = [(u.get("kind"), u.get("name")) for u in raw_units]
    if actual != expected:
        raise ActualSurfaceContractError("surface.inventory: parser declaration coverage mismatch")
    if [("rule", r["name"]) for r in surface["rules"]] != [
            row for row in expected if row[0] == "rule"]:
        raise ActualSurfaceContractError("surface.inventory: rule parser coverage mismatch")
    if surface.get("crypto_declarations") != {
            "builtins": prefix["builtins"], "functions": prefix["functions"]}:
        raise ActualSurfaceContractError("surface.inventory: crypto declaration mismatch")
    effective_units = raw_units
    if surface_mapping is not None:
        effective_units, _ = actual_units(
            {"model_spthy": model, "surface_mapping": surface_mapping}, prefix["theory"])
    if parsed_units is not None and (not isinstance(parsed_units, list) or
                                    _json_digest(parsed_units) != _json_digest(effective_units)):
        raise ActualSurfaceContractError("surface.inventory: supplied parse differs from actual model")

    # Contiguous original-text spans include trivia; quote/comment masking never
    # becomes the identity of the input. UTF-8 offsets are explicit for Unicode.
    positions = [0, *(d["start"] for d in declarations), len(model)]
    spans, byte_offset = [], 0
    for index, (start, end) in enumerate(zip(positions, positions[1:])):
        content = model[start:end].encode("utf-8")
        row = {"kind": "theory_and_crypto" if index == 0 else declarations[index - 1]["kind"],
               "name": prefix["theory"] if index == 0 else declarations[index - 1]["name"],
               "character_start": start, "character_end": end,
               "byte_start": byte_offset, "byte_end": byte_offset + len(content),
               "sha256": _digest(content)}
        spans.append(row)
        byte_offset += len(content)
    directory = Path(__file__).resolve().parent
    checker_sources = {
        name: _digest((directory / name).read_bytes()) for name in (
            "actual_surface_contract.py", "canonical_formula_surface.py",
            "tamarin_surface_parser.py", "surface_trivia.py", "surface_normalization.py")
    }
    return {
        "schema": SURFACE_CONTRACT_VERSION,
        "status": "complete_finite_surface_consumption",
        "model_sha256": _digest(model.encode("utf-8")),
        "character_count": len(model), "byte_count": byte_offset,
        "coverage": spans, "declarations": [
            {"kind": d["kind"], "name": d["name"]} for d in declarations[:-1]],
        "crypto_declarations": prefix,
        "raw_units_sha256": _json_digest(raw_units),
        "effective_units_sha256": _json_digest(effective_units),
        "mapping_sha256": _json_digest(surface_mapping) if surface_mapping is not None else None,
        "checker_sources": checker_sources,
        "proof_authority": "none",
        "official_parser_equivalence_proved": False,
        "protocol_security_proved": False,
        "discharged_blockers": [],
        "remaining_official_obligations": list(REMAINING_OFFICIAL_OBLIGATIONS),
    }
