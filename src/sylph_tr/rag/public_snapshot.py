"""Project already source-authorized corpus units into explicit public references.

This is a provenance review, not human approval, semantic compatibility review,
or a certificate. Candidate details and exclusions are always written out.
"""
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from sylph_tr.hashing import canonical_sha256, text_sha256
from .governance import KnowledgeGovernanceIndex
from .benchmark_rag_isolation import POLICY_SCHEMA, resolve_public_rag_policy, filter_public_documents
from .source_units import structural_units
from .reference_context import reference_context
from .recovered_sources import RecoveredSources


def isolation_registry(governance, parent_ids):
    """Existing cluster membership blocks transfer; it never grants provenance."""
    clusters = json.loads((governance.root / "duplicate_clusters.json").read_text(encoding="utf-8"))
    peers = {}
    for name in ("exact", "normalized", "semantic"):
        for cluster in clusters.get(name, []):
            ids = sorted(i for i in cluster["document_ids"] if i in governance.by_id
                         and governance.by_id[i].get("document_type") == "tamarin_model")
            if not ids:
                continue
            for identifier in ids[1:]:
                peers.setdefault(ids[0], set()).add(identifier)
                peers.setdefault(identifier, set()).add(ids[0])
    needed = set(parent_ids)
    frontier = list(needed)
    while frontier:
        for peer in peers.get(frontier.pop(), ()):
            if peer not in needed:
                needed.add(peer)
                frontier.append(peer)
    return [{"document_id": identifier, "kind": "protocol_unit",
        "family_ids": [governance.by_id[identifier]["protocol_family"]],
        "source_ids": [governance.by_id[identifier]["source_repository"]],
        "content_sha256": governance.by_id[identifier]["content_sha256"], "derived_from": [],
        "isolation_peers": sorted(peers.get(identifier, set()) & needed)} for identifier in sorted(needed)]


def validate_public_snapshot(repository: Path, directory: Path) -> dict:
    """Re-bind projected reference bytes to the host's existing source records."""
    governance = KnowledgeGovernanceIndex(repository / "knowledge_base/governance")
    catalog = json.loads((directory / "catalog.json").read_text(encoding="utf-8"))
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    policy = resolve_public_rag_policy(host_manifest=manifest)
    safe, blocked = filter_public_documents(catalog, policy)
    if blocked or safe != catalog:
        raise ValueError("public snapshot provenance policy mismatch")
    registry = {record["document_id"]: record for record in policy.manifest["documents"]}
    if manifest.get("policy_version") == "source-authorized-public-references/5.0":
        parents = {row["knowledge"]["provenance"]["governance_document_id"] for row in catalog}
        expected_registry = isolation_registry(governance, parents)
        if (set(registry) != {row["document_id"] for row in expected_registry} | {row["document_id"] for row in catalog}
                or any(registry.get(row["document_id"]) != row for row in expected_registry)):
            raise ValueError("public isolation peer registry differs from host clusters")
    with closing(sqlite3.connect(repository / "knowledge_base/active/tamarin_rag.sqlite3")) as connection:
        for row in catalog:
            knowledge = row["knowledge"]
            provenance = knowledge["provenance"]
            source = governance.by_id.get(provenance["governance_document_id"], {})
            if (knowledge.get("advice_class") != "explanation_only" or row.get("proof_authority") != "none"
                    or provenance.get("human_review_claimed") is not False
                    or provenance.get("semantic_compatibility_reviewed") is not False
                    or "generation" not in source.get("allowed_capabilities", []) or not source.get("license_verified")
                    or row["source_ids"] != [source.get("source_repository")]
                    or row["family_id"] != source.get("protocol_family")
                    or provenance["source_path"] != source.get("source_path")
                    or provenance["source_sha256"] != source.get("content_sha256")
                    or provenance["governance_corpus_hash"] != governance.corpus_hash):
                raise ValueError("public reference does not match host source authorization")
            parent = registry.get(provenance["governance_document_id"], {})
            if (registry[row["document_id"]].get("derived_from") != [source["document_id"]]
                    or parent.get("content_sha256") != source["content_sha256"]
                    or parent.get("family_ids") != [source["protocol_family"]]
                    or parent.get("source_ids") != [source["source_repository"]]):
                raise ValueError("public reference parent provenance is incomplete")
            stored = connection.execute("SELECT metadata_json FROM chunks WHERE chunk_id=? AND source_path=? AND source_sha256=?",
                (provenance["chunk_id"], provenance["source_path"], provenance["source_sha256"])).fetchone()
            if stored is None:
                raise ValueError("public reference source unit is absent")
            parent, span = json.loads(stored[0])["text"], provenance["unit_span"]
            start, end = span["start_char"], span["end_char"]
            if not (type(start) is int and type(end) is int and 0 <= start < end <= len(parent)):
                raise ValueError("public reference source span is invalid")
            fragment = parent[start:end]
            parts = structural_units(fragment)
            if (fragment != knowledge["reference_fragment"] or text_sha256(fragment) != span["text_sha256"]
                    or span["position_base"] != "distributed_parent_chunk_text" or len(parts) != 1
                    or parts[0]["surface_check"] != provenance["surface_check"]
                    or parts[0]["surface_check"]["status"] != "bounded_surface_pass"):
                raise ValueError("public reference source span or surface observation differs")
            if "source_context" in knowledge:
                source_rows = [json.loads(raw) for raw, in connection.execute(
                    "SELECT metadata_json FROM chunks WHERE source_path=? AND source_sha256=? ORDER BY chunk_id",
                    (provenance["source_path"], provenance["source_sha256"]))]
                context = knowledge["source_context"]
                if "source_store" in context:
                    store = (repository / context["source_store"]).resolve()
                    if not store.is_relative_to(repository.resolve()):
                        raise ValueError("public context store escapes repository")
                    with closing(sqlite3.connect(store.as_uri() + "?mode=ro", uri=True)) as source_db:
                        recovered = source_db.execute("SELECT text FROM sources WHERE source_path=? AND source_sha256=?",
                            (provenance["source_path"], provenance["source_sha256"])).fetchone()
                    if recovered is None or text_sha256(recovered[0]) != provenance["source_sha256"]:
                        raise ValueError("public context recovered identity differs")
                    source_rows.append({"chunk_id": "recovered-source:" + provenance["source_sha256"], "kind": "complete_model",
                        "source_sha256": provenance["source_sha256"], "text": recovered[0], "source_store": context["source_store"]})
                elif "source_file" in context:
                    file = (repository / context["source_file"]).resolve()
                    if not file.is_relative_to(repository.resolve()) or text_sha256(file.read_text(encoding="utf-8")) != provenance["source_sha256"]:
                        raise ValueError("public context source identity differs")
                    source_rows.append({"chunk_id": "recovered-source:" + provenance["source_sha256"], "kind": "complete_model",
                        "source_sha256": provenance["source_sha256"], "text": file.read_text(encoding="utf-8"), "source_file": context["source_file"]})
                expected_context = reference_context(source_rows, fragment, version=context["schema_version"])
                if (knowledge["source_context"] != expected_context
                        or knowledge.get("reference_role") != expected_context["reference_role"]
                        or expected_context["reference_role"] == "counterexample" and knowledge["allowed_uses"] != ["explanation"]):
                    raise ValueError("public reference context or negative-example permissions differ from source")
    return {"source_bound": True, "reference_count": len(catalog), "policy_sha256": policy.policy_sha256,
            "mechanism_adoption_approved": False, "complete_protocol_compiled": False, "proof_authority": "none"}


def build_public_snapshot(repository: Path, output: Path, *, max_per_source: int = 8, recovered_manifest=None) -> dict:
    if (output / "catalog.json").exists():
        raise ValueError("public snapshots are immutable; choose a new output directory")
    governance = KnowledgeGovernanceIndex(repository / "knowledge_base/governance")
    recovered_sources = RecoveredSources(repository, recovered_manifest) if recovered_manifest else None
    catalog, candidates, source_counts = [], [], Counter()
    with closing(sqlite3.connect(repository / "knowledge_base/active/tamarin_rag.sqlite3")) as connection:
        for identifier, doc in sorted(governance.by_id.items()):
            reason = None
            if doc.get("document_type") != "tamarin_model":
                reason = "model_reference_only_projection"
            elif "generation" not in doc.get("allowed_capabilities", []):
                reason = "host_governance_does_not_authorize_generation"
            elif not doc.get("license_verified"):
                reason = "license_not_verified_by_existing_governance"
            source = doc.get("source_repository", "unknown")
            if reason is None and source_counts[source] >= max_per_source:
                reason = "bounded_source_diversity"
            units, fragment = [], None
            if reason is None:
                rows = connection.execute(
                    "SELECT metadata_json FROM chunks WHERE source_path=? AND source_sha256=? "
                    "AND kind IN ('rule','signature','equational_theory') "
                    "ORDER BY CASE kind WHEN 'rule' THEN 0 ELSE 1 END,chunk_id",
                    (doc["source_path"], doc["content_sha256"]))
                for stored, in rows:
                    unit = json.loads(stored)
                    fragment = next((part for part in structural_units(unit["text"])
                        if part["kind"] in {"rule", "signature", "equational_theory"}
                        and 40 < len(part["text"]) <= 2000
                        and part["surface_check"]["status"] == "bounded_surface_pass"), None)
                    if fragment is not None:
                        units = [unit]
                        break
                if not units:
                    reason = "no_surface_checked_bounded_public_unit"
            if units:
                unit = units[0]
                source_rows = [json.loads(raw) for raw, in connection.execute(
                    "SELECT metadata_json FROM chunks WHERE source_path=? AND source_sha256=? ORDER BY chunk_id",
                    (doc["source_path"], doc["content_sha256"]))]
                if recovered_sources and (recovered := recovered_sources.read(doc["source_path"], doc["content_sha256"])):
                    source_rows.append(recovered)
                context = reference_context(source_rows, fragment["text"])
                # The source hash on governance records may describe a source
                # projection; matching is mandatory rather than guessed.
                public_id = f"public-reference:{unit['chunk_id']}:{fragment['start_char']}:{fragment['end_char']}"
                row = {"document_id": public_id,
                       "pilot_id": public_id, "family_id": doc["protocol_family"],
                       "source_ids": [source], "forbidden_oracle_material_present": False,
                       "semantic_intent": f"Public Tamarin modeling reference: {unit['title']}",
                       "proof_authority": "none",
                       "knowledge": {"schema_version": "sylph-tr.public-knowledge/2.0", "kind": "modeling_fragment",
                           "advice_class": "explanation_only",
                           "reference_role": context["reference_role"], "source_context": context,
                           "evidence_level": "needs_revalidation", "proof_scope": "reference only; no current protocol proof",
                           "allowed_uses": ["explanation"] if context["reference_role"] == "counterexample" else ["generation", "repair", "explanation"], "operator_ids": [],
                           "assumptions": {"compromise": "unknown"}, "inputs": [], "outputs": [],
                           "reference_fragment": fragment["text"],
                           "preconditions": ["Source-specific identities, keys, state and theories have not been bound to the target."],
                           "usage_notes": ["Explanation-only reference. No claim that this unit implements the target mechanism."],
                           "provenance": {"governance_document_id": identifier, "governance_corpus_hash": governance.corpus_hash,
                               "source_path": unit["source_path"], "source_sha256": unit["source_sha256"],
                               "chunk_id": unit["chunk_id"], "source_revision": doc["source_revision"],
                               "unit_span": {key: fragment[key] for key in ("start_char", "end_char", "position_base", "text_sha256")},
                               "surface_check": fragment["surface_check"],
                               "license": doc["license"], "review_basis": "existing_host_source_authorization",
                               "human_review_claimed": False, "semantic_compatibility_reviewed": False}}}
                catalog.append(row)
                source_counts[source] += 1
            candidates.append({"governance_document_id": identifier, "source_repository": source,
                               "status": "reference_projected" if units else "excluded", "reason": reason,
                               "source_path": doc.get("source_path"), "source_sha256": doc.get("content_sha256")})
    parent_ids = {row["knowledge"]["provenance"]["governance_document_id"] for row in catalog}
    parent_records = isolation_registry(governance, parent_ids)
    manifest = {"schema_version": POLICY_SCHEMA, "policy_version": "source-authorized-public-references/5.0",
                "isolation_peer_basis": "existing host exact/normalized/semantic clusters; conservative exclusion only, no derivation or semantic approval claim",
                "family_aliases": {}, "tasks": {"ordinary": {"usage": "ordinary", "target_family_ids": [],
                    "host_target_skeleton_status": "unverified"}},
                "documents": [{"document_id": row["document_id"], "kind": "protocol_unit",
                    "family_ids": [row["family_id"]], "source_ids": row["source_ids"],
                    "content_sha256": canonical_sha256(row),
                    "derived_from": [row["knowledge"]["provenance"]["governance_document_id"]]} for row in catalog] + parent_records,
                "governance_corpus_hash": governance.corpus_hash,
                "review_scope": "existing source authorization; explanation only; no human or semantic approval claimed"}
    policy = resolve_public_rag_policy(host_manifest=manifest)
    safe, blocked = filter_public_documents(catalog, policy)
    if blocked or safe != catalog:
        raise ValueError("public snapshot failed its own provenance projection")
    report = {"schema_version": "sylph-tr.public-snapshot-build/1.0", "candidate_count": len(candidates),
              "reference_count": len(catalog), "source_counts": dict(source_counts),
              "provenance_parent_count": len(parent_records),
              "direct_parent_count": len(parent_ids),
              "catalog_sha256": canonical_sha256(catalog), "policy_sha256": policy.policy_sha256,
              "mechanism_adoption_approved": False,
              "reference_roles": dict(Counter(row["knowledge"]["reference_role"] for row in catalog)),
              "blockers": ["target_semantic_compatibility_requires_explicit_binding"],
              "exclusion_counts": dict(Counter(row["reason"] for row in candidates if row["reason"]))}
    output.mkdir(parents=True, exist_ok=True)
    for filename, value in (("catalog.json", catalog), ("manifest.json", manifest),
                            ("candidates.json", candidates), ("build-report.json", report)):
        (output / filename).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report
