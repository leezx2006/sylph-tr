"""Optional typed advisory metadata on the existing public provenance snapshot.

No catalog loader, proof verifier, DSL or trust root. Unknown assumptions stay
conditional; only contradictions to explicit public facts exclude advice.
"""
from typing import Mapping

KNOWLEDGE_SCHEMA = "sylph-tr.public-knowledge/1.0"
PARAMETERIZED_KNOWLEDGE_SCHEMA = "sylph-tr.public-knowledge/1.1"
HOST_CHECKED_KNOWLEDGE_SCHEMA = "sylph-tr.public-knowledge/1.2"
SOURCE_CHECKED_KNOWLEDGE_SCHEMA = "sylph-tr.public-knowledge/1.3"
DECLARATION_CHECKED_KNOWLEDGE_SCHEMA = "sylph-tr.public-knowledge/1.4"
SOURCE_CHECKED_KNOWLEDGE_SCHEMAS = {SOURCE_CHECKED_KNOWLEDGE_SCHEMA, DECLARATION_CHECKED_KNOWLEDGE_SCHEMA}
TASK_BOUND_KNOWLEDGE_SCHEMAS = {PARAMETERIZED_KNOWLEDGE_SCHEMA,HOST_CHECKED_KNOWLEDGE_SCHEMA,
                               *SOURCE_CHECKED_KNOWLEDGE_SCHEMAS}
FIELDS = {"schema_version", "kind", "evidence_level", "proof_scope", "allowed_uses",
          "operator_ids", "assumptions", "provenance", "inputs", "outputs", "preconditions",
          "state_effects", "negative_conditions", "abstractions", "reference_fragment",
          "ir_operations", "usage_notes", "requirements", "retrieval_anchors", "unresolved_conditions",
          "source_condition_checks"}


def knowledge_eligibility(row, environment, *, phase, operator_ids, dependency_context=None,
                          allow_dependency_completion=False):
    from sylph_tr.rag.applicability import assess_applicability,validate_requirements
    parameterized=False
    host_operations=False
    unresolved=[]
    source_assessment=None
    def result(body, requirements=None):
        if requirements is None and isinstance(metadata, Mapping):
            requirements = metadata.get('requirements')
        check = assess_applicability(requirements, environment=environment, dependency_context=dependency_context,
                                    allow_dependency_completion=allow_dependency_completion,parameterized=parameterized,
                                    host_operations=host_operations)
        if source_assessment is not None and any(item['state'] == 'conflict'
                for item in source_assessment['conditions']):
            body = {**body, 'status': 'excluded', 'reason': 'source_condition_conflict'}
        if body['status'] == 'excluded':
            check['state'] = 'conflict'
            check['reason'] = body['reason']
        elif check['state'] == 'conflict':
            body = {**body, 'status': 'excluded', 'reason': 'encoded_premise_conflict'}
        elif body.get('pending'):
            check['state'] = 'unknown'
            if unresolved:
                check['reason']='unresolved_source_conditions'
        if unresolved:
            check['unresolved_conditions']=list(unresolved)
        if source_assessment is not None:
            check['source_conditions']=source_assessment
        return {**body, 'applicability': check}
    metadata = row.get("knowledge")
    if metadata is None:
        return result({"status": "legacy_reviewed_public", "pending": ["compatibility_not_encoded"]})
    if (not isinstance(metadata, Mapping) or metadata.get("schema_version") not in {KNOWLEDGE_SCHEMA,*TASK_BOUND_KNOWLEDGE_SCHEMAS}
            or set(metadata) - FIELDS):
        raise ValueError("unknown public knowledge metadata or private fields")
    parameterized=metadata["schema_version"] in TASK_BOUND_KNOWLEDGE_SCHEMAS
    host_operations=metadata["schema_version"] in {HOST_CHECKED_KNOWLEDGE_SCHEMA,*SOURCE_CHECKED_KNOWLEDGE_SCHEMAS}
    if 'source_condition_checks' in metadata and metadata['schema_version'] not in SOURCE_CHECKED_KNOWLEDGE_SCHEMAS:
        raise ValueError('source.condition: source checks require public knowledge version1.3 or1.4')
    if not parameterized and 'unresolved_conditions' in metadata:
        raise ValueError('unresolved conditions require public knowledge version1.1')
    if parameterized:
        if metadata.get('requirements') is None:
            raise ValueError('applicability.premise: version1.1 requires explicit typed requirements')
        validate_requirements(metadata['requirements'],parameterized=True,host_operations=host_operations)
        unresolved=metadata.get('unresolved_conditions',[])
        if (not isinstance(unresolved,list) or len(unresolved)>64
                or any(not isinstance(item,str) or not item.strip() or len(item)>1200 for item in unresolved)
                or len(set(unresolved))!=len(unresolved)):
            raise ValueError('unresolved conditions must be bounded distinct public source statements')
    if metadata['schema_version'] in SOURCE_CHECKED_KNOWLEDGE_SCHEMAS:
        from sylph_tr.rag.source_condition_checks import assess_source_conditions
        source_assessment=assess_source_conditions(metadata,environment=environment,dependencies=dependency_context)
        unresolved=list(dict.fromkeys(item['text'] for item in source_assessment['conditions']
                                      if item['state']!='ready'))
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
            or not isinstance(ops, list)
            or (not ops and set(uses) != {"explanation"})
            or set(ops) - set(operator_ids)):
        raise ValueError("unknown public knowledge uses or executable operator references")
    fragment = metadata.get("reference_fragment", "")
    if not isinstance(fragment, str) or len(fragment) > 2400:
        raise ValueError("reference must be a bounded, reviewed fragment")
    anchors = metadata.get("retrieval_anchors")
    if anchors is not None and (not isinstance(anchors, list) or not 1 <= len(anchors) <= 16
            or any(not isinstance(anchor, str) or not anchor.strip() or len(anchor) > 80 for anchor in anchors)):
        raise ValueError("retrieval anchors must be bounded nonempty public phrases")
    required_use = "repair" if phase == "repair" else "generation"
    if required_use not in uses:
        return result({"status": "excluded", "reason": "use_not_permitted"})
    assumptions = metadata.get("assumptions")
    if not isinstance(assumptions, Mapping):
        raise ValueError("explicit public assumptions required")
    if set(assumptions) - {"signature_theory", "key_kind", "role_id", "trust_source", "state_id", "persistent",
                           "compromise", "equational_theories"}:
        raise ValueError("unsupported knowledge assumptions; cannot silently ignore them")
    env = environment or {}
    keys, states = env.get("keys", []), env.get("states", [])
    pending = ['unresolved_source_conditions'] if unresolved else []
    # These signing operators implement ordinary, non-message-recovering signing.
    if assumptions.get("signature_theory") == "revealing-signing" and any(k.get("kind") == "signing_private" for k in keys):
        return result({"status": "excluded", "reason": "signature_theory_conflict"})
    if assumptions.get("signature_theory") not in {None, "unknown", "signing", "revealing-signing"}:
        raise ValueError("unknown signature theory")
    if any(k in assumptions for k in ("key_kind", "role_id", "trust_source")):
        if keys:
            matches = [k for k in keys if all(assumptions.get(a) in (None, "unknown", k.get(b)) or k.get(b) in (None, "unknown", "")
                       for a, b in (("key_kind", "kind"), ("role_id", "owner"), ("trust_source", "trust_source")))]
            if not matches:
                return result({"status": "excluded", "reason": "key_ownership_or_trust_conflict"})
            if not any(all(assumptions.get(a) in (None, 'unknown', k.get(b)) for a,b in
                       (('key_kind','kind'), ('role_id','owner'), ('trust_source','trust_source'))) for k in matches):
                pending.append('key_ownership_and_trust')
        else:
            pending.append("key_ownership_and_trust")
    if "state_id" in assumptions:
        state = next((s for s in states if s.get("id") == assumptions["state_id"]), None)
        if state is not None and "persistent" in assumptions and state.get("persistent") != assumptions["persistent"]:
            if type(state.get('persistent')) is bool:
                return result({"status": "excluded", "reason": "state_lifecycle_conflict"})
            pending.append('state_lifecycle')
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
    return result({"status": "conditional" if pending else "compatible_public_facts_only", "pending": pending,
            "scope": "not_full_protocol_compatibility_or_execution_authority"}, metadata.get('requirements'))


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
