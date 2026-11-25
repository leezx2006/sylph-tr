"""Optional typed advisory metadata on the existing public provenance snapshot.

No catalog loader, proof verifier, DSL or trust root. Unknown assumptions stay
conditional; only contradictions to explicit public facts exclude advice.
"""
from typing import Mapping

KNOWLEDGE_SCHEMA = "sylph-tr.public-knowledge/1.0"
TYPED_KNOWLEDGE_SCHEMA = "sylph-tr.public-knowledge/2.0"
FIELDS = {"schema_version", "kind", "evidence_level", "proof_scope", "allowed_uses",
          "operator_ids", "assumptions", "provenance", "inputs", "outputs", "preconditions",
          "state_effects", "negative_conditions", "abstractions", "reference_fragment",
          "ir_operations", "usage_notes", "advice_class", "reference_role", "source_context"}


def knowledge_eligibility(row, environment, *, phase, operator_ids, candidate_plan=None, candidate_id=None,
                          dependency_context=None, allow_dependency_completion=False):
    metadata = row.get("knowledge")
    from sylph_tr.rag.source_card_eligibility import TASK_BOUND_KNOWLEDGE_SCHEMAS
    if isinstance(metadata, Mapping) and metadata.get('schema_version') in TASK_BOUND_KNOWLEDGE_SCHEMAS:
        from sylph_tr.rag.source_card_eligibility import knowledge_eligibility as source_card_eligibility
        return source_card_eligibility(row, environment, phase=phase, operator_ids=operator_ids,
            dependency_context=dependency_context, allow_dependency_completion=allow_dependency_completion)
    if metadata is None:
        return {"status": "legacy_reviewed_public", "pending": ["compatibility_not_encoded"]}
    if (not isinstance(metadata, Mapping) or metadata.get("schema_version") not in {KNOWLEDGE_SCHEMA, TYPED_KNOWLEDGE_SCHEMA}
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
    advice_class = metadata.get("advice_class", "mechanism")
    if advice_class not in {"mechanism", "explanation_only"}:
        raise ValueError("unknown public knowledge advice class")
    if (not isinstance(uses, list) or not uses or set(uses) - {"generation", "repair", "explanation"}
            or not isinstance(ops, list) or (not ops and advice_class != "explanation_only") or set(ops) - set(operator_ids)):
        raise ValueError("unknown public knowledge uses or executable operator references")
    fragment = metadata.get("reference_fragment", "")
    if not isinstance(fragment, str) or len(fragment) > 2400:
        raise ValueError("reference must be a bounded public fragment")
    required_use = "repair" if phase == "repair" else "generation"
    if required_use not in uses:
        return {"status": "excluded", "reason": "use_not_permitted"}
    provenance = metadata.get("provenance", {})
    if (isinstance(provenance, Mapping) and "governance_document_id" in provenance
            and "unit_span" in provenance and "source_context" not in metadata):
        return {"status": "excluded", "reason": "reference_context_requires_revalidation", "pending": []}
    assumptions = metadata.get("assumptions")
    if not isinstance(assumptions, Mapping):
        raise ValueError("explicit public assumptions required")
    if set(assumptions) - {"signature_theory", "key_kind", "role_id", "trust_source", "state_id", "persistent",
                           "compromise", "equational_theories"}:
        raise ValueError("unsupported knowledge assumptions; cannot silently ignore them")
    env = environment or {}
    keys, states = env.get("keys", []), env.get("states", [])
    # Explanation permission does not certify unexecuted conditions either.
    pending = ["unverified_metadata:" + key for key in
               ("preconditions", "negative_conditions", "state_effects", "inputs", "outputs", "abstractions")
               if metadata.get(key)]
    reference_role = metadata.get("reference_role", "unreviewed")
    if "source_context" in metadata:
        context = metadata["source_context"]
        if (not isinstance(context, Mapping) or context.get("schema_version") not in {
                "sylph-tr.reference-context/1.0", "sylph-tr.reference-context/2.0"}
                or context.get("reference_role") != reference_role):
            raise ValueError("source context role/version is invalid")
    if reference_role not in {"unreviewed", "counterexample"}:
        raise ValueError("unknown reference role; metadata cannot self-authorize a positive mechanism")
    if reference_role == "counterexample":
        return {"status": "excluded", "reason": "counterexample_not_generation_advice", "pending": []}
    binding = None
    if "source_context" in metadata:
        obligations = metadata["source_context"].get("binding_obligations", [])
        if not isinstance(obligations, list) or any(not isinstance(value, str) for value in obligations):
            raise ValueError("source binding obligations must be explicit text observations")
        pending.extend("source_binding:" + value for value in obligations)
    if metadata["schema_version"] == TYPED_KNOWLEDGE_SCHEMA and advice_class == "mechanism":
        if not environment:
            pending.append("target_public_environment")
        if not assumptions:
            pending.append("applicability_not_encoded")
        # Missing conditions are not a positive compatibility result. Derive
        # required categories from the existing host operator contracts;
        # this is unknown tracking, never a second operation/type validator.
        from .advisory_binding import check_advisory_binding
        binding = check_advisory_binding(metadata, env, candidate_plan=candidate_plan, candidate_id=candidate_id)
        if binding.get("reason"):
            return {"status": "excluded", **binding}
        pending.extend(binding["pending"])
        contracts = binding["contracts"]
        selected = [contracts[name] for name in ops]
        if any(any(port["domain"] == "keys" for port in contract["ports"].values()) for contract in selected):
            pending.extend(name for name in ("key_kind", "role_id", "trust_source", "signature_theory", "compromise", "equational_theories")
                           if name not in assumptions)
        if any(contract["state_effect"] != "none" for contract in selected):
            pending.extend(name for name in ("state_id", "persistent") if name not in assumptions)
    for name in ("signature_theory", "key_kind", "role_id", "trust_source"):
        if name in assumptions and assumptions[name] in (None, "unknown"):
            pending.append(name)
    if "persistent" in assumptions and type(assumptions["persistent"]) is not bool:
        raise ValueError("knowledge persistence must be an explicit boolean")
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
    if "compromise" in assumptions:
        expected = assumptions["compromise"]
        threat = env.get("threat_model")
        supported = {"none", "no_key_reveal", "any_time", "after_commit"}
        if not isinstance(expected, str) or expected not in supported:
            pending.append("compromise")
        elif not isinstance(threat, Mapping) or not isinstance(threat.get("compromises"), list):
            pending.append("compromise")
        else:
            relevant = {k["id"] for k in keys if isinstance(k, Mapping) and "id" in k
                        and all(assumptions.get(a) in (None, "unknown", k.get(b))
                                for a, b in (("key_kind", "kind"), ("role_id", "owner"), ("trust_source", "trust_source")))}
            if binding and binding.get("bound_key_ids"):
                relevant = set(binding["bound_key_ids"])
            # Reveal capabilities name secret-key declarations. A verifier's
            # public key must resolve through the existing host pair contract,
            # rather than making the corresponding private reveal disappear.
            key_map = {k["id"]: k for k in keys if "id" in k}
            secret_ids = set()
            for identifier in relevant:
                key = key_map[identifier]
                if key.get("kind") == "verification_public":
                    from sylph_tr.domain.semantic_types import _verification_private_pair, SemanticActionError
                    try:
                        secret_ids.add(_verification_private_pair(key_map, identifier))
                    except SemanticActionError:
                        pending.append("verification_private_key_binding")
                elif key.get("kind") == "encryption_public":
                    if key.get("paired_with") in key_map:
                        secret_ids.add(key["paired_with"])
                    else:
                        pending.append("encryption_private_key_binding")
                else:
                    secret_ids.add(identifier)
            if relevant:
                relevant = secret_ids
            reveals = [r for r in threat["compromises"] if not relevant or r.get("key_id") in relevant]
            if expected in {"none", "no_key_reveal"} and reveals:
                return {"status": "excluded", "reason": "compromise_conflict", "pending": []}
            if expected not in {"none", "no_key_reveal"}:
                if not reveals or any(r.get("timing") != expected for r in reveals):
                    return {"status": "excluded", "reason": "compromise_timing_conflict", "pending": []}
                if expected == "after_commit":
                    # Event-to-session/key correspondence is not inferred from a timing name.
                    pending.append("compromise_completion_binding")
    if "equational_theories" in assumptions:
        from sylph_tr.compiler.protocol_ir import ALLOWED_BUILTINS
        expected = assumptions["equational_theories"]
        if not isinstance(expected, list) or any(not isinstance(t, str) or t not in ALLOWED_BUILTINS for t in expected):
            raise ValueError("knowledge equational theories must name compiler-supported builtins")
        # Only ordinary signing is entailed here by the existing host key contract.
        # Other theories require candidate operations; key names alone do not entail them.
        selected_keys = [k for k in keys if all(assumptions.get(a) in (None, "unknown", k.get(b))
            for a, b in (("key_kind", "kind"), ("role_id", "owner"), ("trust_source", "trust_source")))]
        established = {"signing"} if any(k.get("kind") in {"signing_private", "verification_public"} for k in selected_keys) else set()
        if "revealing-signing" in expected and "signing" in established:
            return {"status": "excluded", "reason": "equational_theory_conflict", "pending": []}
        if set(expected) - established:
            pending.append("equational_theories")
    if "persistent" in assumptions and "state_id" not in assumptions:
        pending.append("state_lifecycle")
    if (assumptions.get("signature_theory") not in (None, "unknown")
            and not any(k.get("kind") == "signing_private" for k in keys)
            and "signature_theory" not in pending):
        pending.append("signature_theory")
    pending = list(dict.fromkeys(pending))
    if metadata["schema_version"] == KNOWLEDGE_SCHEMA and advice_class == "mechanism":
        pending.append("legacy_reference_without_current_binding")
    return {"status": "conditional" if pending else "compatible_public_facts_only", "pending": pending,
            "permitted_advice": "explanation_only" if pending or advice_class == "explanation_only" else "public_mechanism_advice",
            "binding_check": {key: value for key, value in (binding or {}).items() if key != "contracts"},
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
