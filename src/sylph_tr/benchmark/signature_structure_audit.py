"""Coarse ordered-topology grouping and closed atomic-payload auditing.

These checks are evaluation evidence, not security or natural-language fidelity
proofs. Callers must separately bind the supplied payload to actual model calls.
"""

from typing import Any, Mapping, Sequence

from sylph_tr.generation.semantic_action_rag import build_semantic_action_retrieval
from sylph_tr.hashing import canonical_sha256


def ordered_message_topology(messages: Any) -> dict[str, Any]:
    """Canonicalize a nonempty, two-role ordered message sequence.

    Number roles by first occurrence, yielding invariance under bijective role
    renaming (including swapping roles). Ignore message ids, fields and crypto:
    equal fingerprints are deliberately coarse, not protocol equivalence.
    This does not canonicalize unordered or partially ordered concurrent graphs.
    """
    if not isinstance(messages, list) or not messages:
        raise ValueError("topology requires a nonempty ordered message list")
    roles: dict[str, int] = {}
    edges: list[list[int]] = []
    for message in messages:
        if not isinstance(message, Mapping):
            raise ValueError("topology message must be an object")
        sender, receiver = message.get("sender"), message.get("receiver")
        if (not isinstance(sender, str) or not sender.strip()
                or not isinstance(receiver, str) or not receiver.strip() or sender == receiver):
            raise ValueError("topology requires two distinct named endpoints")
        for role in (sender, receiver):
            if role not in roles:
                roles[role] = len(roles)
        if len(roles) > 2:
            raise ValueError("topology is outside the two-role signature scope")
        edges.append([roles[sender], roles[receiver]])
    body = {"schema_version": "sylph-tr.ordered-two-role-topology/1",
            "role_count": 2, "message_count": len(edges), "edges": edges}
    return {**body, "topology_sha256": canonical_sha256(body)}


def audit_atomic_structure_isolation(
    *, messages: Any, retrieval: Mapping[str, Any], natural_language: str,
    requirement_environment: Mapping[str, Any] | None = None,
    excluded_family_ids: Sequence[str] = (),
) -> dict[str, Any]:
    """Check the entire actual payload against host-only atomic retrieval.

    Equality with a rebuilt closed host payload rejects added examples, unknown
    top-level fields and modified operator contracts even if an attacker updates
    their self-reported hash. The current host catalog and builder are trusted.
    Empty full-topology input is an all-structures-excluded control, not evidence
    of training-set novelty or of the absence of other unreported contexts.
    """
    topology = ordered_message_topology(messages)
    expected = build_semantic_action_retrieval(
        natural_language=natural_language, requirement_environment=requirement_environment,
        excluded_family_ids=excluded_family_ids, atomic_only=True,
    )
    # Compare the canonical JSON, not Python's structural equality: False == 0
    # in Python, but they are distinct payloads with different JSON digests.
    if (not isinstance(retrieval, Mapping)
            or canonical_sha256(dict(retrieval)) != canonical_sha256(expected)):
        raise ValueError("retrieval differs from the closed host atomic-only payload")
    body = {
        "schema_version": "sylph-tr.signature-structure-isolation/1",
        "passed": True,
        "scope": "closed_atomic_retrieval_payload_only",
        "target_topology": topology,
        "complete_topology_units": 0,
        "retrieval_sha256": expected["retrieval_sha256"],
        "atomic_operator_catalog_sha256": expected["atomic_operator_catalog_sha256"],
        "proof_authority": "none",
        "claim_boundary": "all_complete_structures_excluded_not_unseen_protocol_generalization",
    }
    return {**body, "report_sha256": canonical_sha256(body)}
