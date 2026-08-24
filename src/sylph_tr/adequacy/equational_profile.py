"""Declared equational profiles for the bounded native Tamarin observer."""

from __future__ import annotations

from typing import Any, Mapping

from .native_ir import canonical_hash


EQUATIONAL_PROFILE_SCHEMA_VERSION = "sylph-tr.equational-profile/1.0"

# These names identify Tamarin's built-in theories.  The observer does not
# reimplement their rewrite systems: it records constructor/destructor paths
# and treats Tamarin itself as the semantic TCB for those paths.
BUILTIN_PROFILES: dict[str, dict[str, Any]] = {
    "hashing": {"constructors": {"h": 1}, "destructors": {}},
    "symmetric-encryption": {"constructors": {"senc": 2}, "destructors": {"sdec": 2}},
    "asymmetric-encryption": {"constructors": {"aenc": 2, "pk": 1}, "destructors": {"adec": 2}},
    "signing": {"constructors": {"sign": 2, "pk": 1}, "destructors": {"verify": 3, "revealSign": 1}},
    "revealing-signing": {"constructors": {"sign": 2, "pk": 1}, "destructors": {"verify": 3, "get-message": 1}},
    "diffie-hellman": {"constructors": {"g": 0}, "operators": {"^": 2, "*": 2, "inv": 1}},
    "bilinear-pairing": {"constructors": {}, "operators": {"em": 2, "pmult": 2}},
    "xor": {"constructors": {"zero": 0}, "operators": {"XOR": 2}},
    "exclusive-or": {"constructors": {"zero": 0}, "operators": {"XOR": 2}},
    "multiset": {"constructors": {"1": 0}, "operators": {"++": 2}},
    "natural-numbers": {"constructors": {"%1": 0}, "operators": {"%+": 2}},
}


def build_profile(builtins: list[str], functions: list[Mapping[str, Any]], equations: list[str]) -> dict[str, Any]:
    unknown_builtins = sorted(set(builtins) - set(BUILTIN_PROFILES))
    duplicate_symbols: list[str] = []
    signatures: dict[str, int] = {}
    for row in functions:
        name = str(row.get("name", ""))
        arity = int(row.get("arity", -1))
        if name in signatures and signatures[name] != arity:
            duplicate_symbols.append(name)
        signatures[name] = arity
    for builtin in builtins:
        profile = BUILTIN_PROFILES.get(builtin, {})
        for section in ("constructors", "destructors", "operators"):
            for name, arity in profile.get(section, {}).items():
                signatures.setdefault(str(name), int(arity))
    status = "supported"
    reasons: list[str] = []
    if unknown_builtins:
        status = "unknown"
        reasons.append("equations.unknown_builtin")
    if equations:
        # Registered custom rewrite profiles will be added only with a separate
        # normalizer-soundness argument.  Merely looking subterm-convergent is
        # not sufficient evidence for accepting a candidate.
        status = "unknown"
        reasons.append("equations.custom_unregistered")
    if duplicate_symbols:
        status = "unknown"
        reasons.append("equations.conflicting_arity")
    row = {
        "schema_version": EQUATIONAL_PROFILE_SCHEMA_VERSION,
        "profile_id": "tamarin-builtins-1.12-conservative",
        "status": status,
        "builtins": builtins,
        "free_functions": list(functions),
        "custom_equations": equations,
        "unknown_builtins": unknown_builtins,
        "conflicting_symbols": sorted(set(duplicate_symbols)),
        "signatures": dict(sorted(signatures.items())),
        "reasons": sorted(set(reasons)),
        "tcb": "Tamarin parser/prover and the selected built-in equational theories",
        "normalizer_claim": "structural identity only; no custom-equation reduction",
    }
    row["profile_sha256"] = canonical_hash(row)
    return row


def structurally_equal(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    """Sound only for literal AST equality; never rewrites custom equations."""

    def strip_raw(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {k: strip_raw(v) for k, v in value.items() if k not in {"raw", "witness"}}
        if isinstance(value, list):
            return [strip_raw(v) for v in value]
        return value

    return strip_raw(left) == strip_raw(right)


__all__ = ["BUILTIN_PROFILES", "EQUATIONAL_PROFILE_SCHEMA_VERSION", "build_profile", "structurally_equal"]
