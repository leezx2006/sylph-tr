"""Optional typed advisory metadata on the existing public provenance snapshot.

No catalog loader, proof verifier, DSL or trust root. Unknown assumptions stay
conditional; only contradictions to explicit public facts exclude advice.
"""
from typing import Mapping

KNOWLEDGE_SCHEMA = "sylph-tr.public-knowledge/1.0"
FIELDS = {"schema_version", "kind", "evidence_level", "proof_scope", "allowed_uses",
          "operator_ids", "assumptions", "provenance", "inputs", "outputs", "preconditions",
          "state_effects", "negative_conditions", "abstractions", "reference_fragment",
          "ir_operations", "usage_notes"}


def knowledge_eligibility(row, environment, *, phase, operator_ids):
    metadata = row.get("knowledge")
    if metadata is None:
        return {"status": "legacy_reviewed_public", "pending": ["compatibility_not_encoded"]}
    if (not isinstance(metadata, Mapping) or metadata.get("schema_version") != KNOWLEDGE_SCHEMA
            or set(metadata) - FIELDS):
        raise ValueError("unknown public knowledge metadata or private fields")
    if metadata.get("kind") not in {"sketch_mechanism", "modeling_fragment", "repair_case"}:
        raise ValueError("unknown public knowledge kind")
    # Machine-verified promotion is deliberately not an accepted author claim.
    if metadata.get("evidence_level") not in {"reference_only", "upstream_analyzed", "needs_revalidation"}:
        raise ValueError("public advisory snapshot cannot self-certify proof evidence")
    if not isinstance(metadata.get("proof_scope"), str) or row.get("proof_authority") != "none":
        raise ValueError("public knowledge must state advisory proof scope")
    uses = metadata.get("allowed_uses")
    ops = metadata.get("operator_ids")
    if (not isinstance(uses, list) or not uses or set(uses) - {"generation", "repair", "explanation"}
            or not isinstance(ops, list) or not ops or set(ops) - set(operator_ids)):
        raise ValueError("unknown public knowledge uses or executable operator references")
    fragment = metadata.get("reference_fragment", "")
    if not isinstance(fragment, str) or len(fragment) > 2400:
        raise ValueError("reference must be a bounded, reviewed fragment")
    required_use = "repair" if phase == "repair" else "generation"
    if required_use not in uses:
        return {"status": "excluded", "reason": "use_not_permitted"}
    assumptions = metadata.get("assumptions")
    if not isinstance(assumptions, Mapping):
        raise ValueError("explicit public assumptions required")
    if set(assumptions) - {"signature_theory", "key_kind", "role_id", "trust_source", "state_id", "persistent",
                           "compromise", "equational_theories"}:
        raise ValueError("unsupported knowledge assumptions; cannot silently ignore them")
    env = environment or {}
    keys, states = env.get("keys", []), env.get("states", [])
    pending = []
    # These signing operators implement ordinary, non-message-recovering signing.
    if assumptions.get("signature_theory") == "revealing-signing" and any(k.get("kind") == "signing_private" for k in keys):
        return {"status": "excluded", "reason": "signature_theory_conflict"}
    if assumptions.get("signature_theory") not in {None, "unknown", "signing", "revealing-signing"}:
        raise ValueError("unknown signature theory")
    if any(k in assumptions for k in ("key_kind", "role_id", "trust_source")):
        if keys:
            matches = [k for k in keys if all(assumptions.get(a) in (None, "unknown", k.get(b))
                       for a, b in (("key_kind", "kind"), ("role_id", "owner"), ("trust_source", "trust_source")))]
            if not matches:
                return {"status": "excluded", "reason": "key_ownership_or_trust_conflict"}
        else:
            pending.append("key_ownership_and_trust")
    if "state_id" in assumptions:
        state = next((s for s in states if s.get("id") == assumptions["state_id"]), None)
        if state is not None and "persistent" in assumptions and state.get("persistent") != assumptions["persistent"]:
            return {"status": "excluded", "reason": "state_lifecycle_conflict"}
        if state is None:
            pending.append("state_existence_and_lifecycle")
    for assumption in ("compromise", "equational_theories"):
        if assumption in assumptions:
            # Hidden Property AST is not queried to make this determination.
            pending.append(assumption)
    if "persistent" in assumptions and "state_id" not in assumptions:
        pending.append("state_lifecycle")
    if assumptions.get("signature_theory") and not keys:
        pending.append("signature_theory")
    return {"status": "conditional" if pending else "compatible_public_facts_only", "pending": pending,
            "scope": "not_full_protocol_compatibility_or_execution_authority"}


def select_relevant(rows, ranking, *, identity, limit, max_per_source=2):
    """Positive semantic score, stable deduplication and bounded source diversity."""
    positive = {r["id"] for r in ranking["ranked_candidates"] if r["score"] > 0}
    selected, seen, sources = [], set(), {}
    for item in rows:
        row = item[2]
        key = row[identity]
        source = tuple(sorted(row.get("source_ids", [])))
        if key not in positive or key in seen or (source and sources.get(source, 0) >= max_per_source):
            continue
        seen.add(key)
        selected.append(item)
        if source:
            sources[source] = sources.get(source, 0) + 1
        if len(selected) >= limit:
            break
    return selected
