"""Structural traversal of DSL terms, NOT a deduction or inversion procedure."""
from typing import Any, Mapping

# Every constructor has one explicit child contract. Validation may visit an
# unknown node to diagnose it; validated compilation must reject unknown kinds.
TERM_CHILDREN = {
    **{k: () for k in ("variable", "agent", "public_constant", "public_key", "long_term_private_key", "shared_key")},
    **{k: ("term",) for k in ("hash", "dh_exponent", "dh_share", "attacker_knowledge", "projection", "checked_pair_projection")},
    **{k: ("message", "key") for k in ("symmetric_encrypt", "symmetric_decrypt", "asymmetric_encrypt", "asymmetric_decrypt", "signature", "revealing_signature", "mac")},
    "signature_verify": ("message", "signature", "key"),
    "dh_shared": ("share", "exponent"),
    "tuple": ("items",),
}


def walk_terms(value: Any, path="term", *, strict=False):
    if value is None:
        return
    if not isinstance(value, Mapping):
        if strict:
            raise ValueError(f"dsl.term.shape at {path}: expected typed term")
        return
    kind = value.get("kind")
    if kind not in TERM_CHILDREN:
        if strict:
            raise ValueError(f"dsl.term.kind at {path}: unsupported typed term {kind!r}")
        yield path, value
        return
    yield path, value
    for field in TERM_CHILDREN[kind]:
        child = value.get(field)
        if field == "items":
            if not isinstance(child, list):
                if strict:
                    raise ValueError(f"dsl.term.shape at {path}.items: expected array")
                continue
            for i, item in enumerate(child):
                yield from walk_terms(item, f"{path}.items[{i}]", strict=strict)
        else:
            if child is None and strict:
                raise ValueError(f"dsl.term.shape at {path}.{field}: missing child")
            yield from walk_terms(child, f"{path}.{field}", strict=strict)


def protocol_term_roots(dsl):
    """All typed-term positions in the supported DSL, excluding prose/metadata.

    Auxiliary restrictions are host-generated from these same operation terms.
    The DSL has no user supplied function/restriction/formula text extension.
    Authentication-evidence terms are currently variables/agents only.
    """
    def rows(value):
        # This enumerator also runs while host validation collects diagnostics.
        # Malformed containers are diagnosed there, not interpreted as terms.
        return value if isinstance(value, list) else []

    for i, step in enumerate(rows(dsl.get("transitions"))):
        if not isinstance(step, Mapping):
            continue
        base = f"transitions[{i}]"
        for name in ("receive", "send"):
            yield f"{base}.{name}", step.get(name)
        for j, binding in enumerate(rows(step.get("let_bindings"))):
            if isinstance(binding, Mapping):
                yield f"{base}.let_bindings[{j}].term", binding.get("term")
        for name in ("pre_state", "post_state"):
            state = step.get(name)
            if isinstance(state, Mapping):
                for j, arg in enumerate(rows(state.get("arguments"))):
                    yield f"{base}.{name}.arguments[{j}]", arg
        for j, action in enumerate(rows(step.get("emitted_actions"))):
            if isinstance(action, Mapping):
                for k, arg in enumerate(rows(action.get("arguments"))):
                    yield f"{base}.emitted_actions[{j}].arguments[{k}]", arg
    for i, prop in enumerate(rows(dsl.get("security_properties"))):
        if not isinstance(prop, Mapping):
            continue
        base = f"security_properties[{i}]"
        yield f"{base}.secret", prop.get("secret")
        for j, event in enumerate(rows(prop.get("events"))):
            if isinstance(event, Mapping):
                for k, arg in enumerate(rows(event.get("arguments"))):
                    yield f"{base}.events[{j}].arguments[{k}]", arg


BUILTIN_BY_KIND = {
    "hash": "hashing",
    "symmetric_encrypt": "symmetric-encryption", "symmetric_decrypt": "symmetric-encryption",
    "asymmetric_encrypt": "asymmetric-encryption", "asymmetric_decrypt": "asymmetric-encryption",
    "signature": "signing", "revealing_signature": "revealing-signing",
    "dh_exponent": "diffie-hellman", "dh_share": "diffie-hellman", "dh_shared": "diffie-hellman",
}


def crypto_dependencies(dsl):
    kinds = {term["kind"] for path, root in protocol_term_roots(dsl)
        for _, term in walk_terms(root, path, strict=True)}
    if {"signature", "revealing_signature"} <= kinds:
        raise ValueError("dsl.signature.mode_conflict: cannot mix ordinary and revealing signatures")
    builtins = {BUILTIN_BY_KIND[k] for k in kinds if k in BUILTIN_BY_KIND}
    if "signature_verify" in kinds:
        builtins.add("revealing-signing" if "revealing_signature" in kinds else "signing")
    functions = {("mac", 2)} if "mac" in kinds else set()
    # SetupLtk itself emits pk(sk), even if no protocol operation uses it.
    # Declare that free constructor alone; do NOT enable additional equations.
    if dsl.get("long_term_keys") and not builtins & {"signing", "revealing-signing", "asymmetric-encryption"}:
        functions.add(("pk", 1))
    return builtins, functions
