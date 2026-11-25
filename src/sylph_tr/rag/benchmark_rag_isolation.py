"""Task-bound public retrieval provenance, independent of candidate assertions.

The manifest is a host-administered trust input, not a payload accepted from an
HTTP client. Hashes bind its public document snapshots; they do not authenticate
the manifest's curator or establish completeness of the family taxonomy. No
oracle, filesystem catalog or hidden answer is opened by this module.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.search.signature_operator_search import signature_atomic_operator_catalog
from sylph_tr.generation.search.signature_operator_search import SIGNATURE_TYPED_CONTRACT_VERSION

POLICY_SCHEMA = "sylph-tr.benchmark-rag-policy/1.0"
RETRIEVAL_SCHEMA = "sylph-tr.semantic-action-rag/2.0"
AUDIT_SCHEMA = "sylph-tr.benchmark-rag-audit/1.0"
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_PHASES = {"initial", "cache", "repair", "retry", "context"}
_RETRIEVAL_FIELDS = {
    "schema_version", "retrieval_scope", "query_sha256", "catalog_sha256", "excluded_family_ids",
    "retrieved_family_ids", "retrieved_pilot_ids", "scores", "retrieved_units", "operator_catalog_sha256",
    "retrieved_operator_ids", "operator_scores", "retrieved_executable_operators", "atomic_operator_catalog_sha256",
    "retrieved_atomic_operator_ids", "atomic_operator_scores", "retrieved_atomic_operators", "retrieved_target_family",
    "isolation_status", "host_target_skeleton_status", "forbidden_oracle_material_present", "authority", "proof_authority",
    "task_id", "policy_sha256", "isolation_audit", "retrieval_sha256",
}


def _strings(value: Any, label: str, *, nonempty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or any(not isinstance(x, str) or not x.strip() for x in value):
        raise ValueError(f"{label} must be an explicit list of non-empty strings")
    if len(value) != len(set(value)) or (nonempty and not value):
        raise ValueError(f"{label} must be non-duplicate and non-empty when required")
    return tuple(value)


def _family(value: str, aliases: Mapping[str, str]) -> str:
    seen: set[str] = set()
    while value in aliases:
        if value in seen:
            raise ValueError("family alias cycle")
        seen.add(value)
        value = aliases[value]
    return value


@dataclass(frozen=True)
class TrustedRagPolicy:
    """Immutable snapshot resolved only from the application's host registry.

    This class is not a cryptographic capability against malicious in-process
    Python. HTTP handlers must not deserialize client data into this type.
    """
    task_id: str
    _manifest_json: str
    additional_excluded_family_ids: tuple[str, ...] = ()

    @property
    def manifest(self) -> dict[str, Any]:
        return json.loads(self._manifest_json)

    @property
    def policy_sha256(self) -> str:
        return canonical_sha256({"task_id": self.task_id, "manifest": self.manifest,
                                 "additional_excluded_family_ids": list(self.additional_excluded_family_ids)})

    @property
    def excluded_family_ids(self) -> tuple[str, ...]:
        manifest = self.manifest
        aliases = manifest["family_aliases"]
        task = manifest["tasks"][self.task_id]
        roots = {_family(x, aliases) for x in (*task["target_family_ids"], *self.additional_excluded_family_ids)}
        return tuple(sorted(roots | {x for x in aliases if _family(x, aliases) in roots}))

    @property
    def host_target_skeleton_status(self) -> str:
        return self.manifest["tasks"][self.task_id].get("host_target_skeleton_status", "unverified")

    def adding_exclusions(self, families: Sequence[str]) -> "TrustedRagPolicy":
        extra = _strings(list(families), "client additional family exclusions")
        return _resolve_policy(self.task_id, host_manifest=self.manifest,
            ordinary=self.manifest["tasks"][self.task_id].get("usage") == "ordinary",
            additional_excluded_family_ids=sorted(set(self.additional_excluded_family_ids) | set(extra)))


def resolve_benchmark_rag_policy(task_id: str, *, host_manifest: Mapping[str, Any],
                                 additional_excluded_family_ids: Sequence[str] = ()) -> TrustedRagPolicy:
    return _resolve_policy(task_id, host_manifest=host_manifest,
                           additional_excluded_family_ids=additional_excluded_family_ids, ordinary=False)


def resolve_public_rag_policy(*, host_manifest: Mapping[str, Any],
                             additional_excluded_family_ids: Sequence[str] = ()) -> TrustedRagPolicy:
    """Explicit host ordinary policy; never a substitute for frozen benchmark policy."""
    return _resolve_policy("ordinary", host_manifest=host_manifest,
                           additional_excluded_family_ids=additional_excluded_family_ids, ordinary=True)


def _resolve_policy(task_id: str, *, host_manifest: Mapping[str, Any],
                    additional_excluded_family_ids: Sequence[str], ordinary: bool) -> TrustedRagPolicy:
    """Resolve task exclusions from an out-of-band host manifest, never a result."""
    if not isinstance(host_manifest, Mapping) or host_manifest.get("schema_version") != POLICY_SCHEMA:
        raise ValueError("unknown or missing benchmark RAG policy schema")
    manifest = json.loads(json.dumps(dict(host_manifest), ensure_ascii=False, allow_nan=False))
    if not isinstance(manifest.get("policy_version"), str) or not manifest["policy_version"].strip():
        raise ValueError("benchmark RAG policy_version is required")
    tasks = manifest.get("tasks")
    if not isinstance(tasks, dict) or not isinstance(tasks.get(task_id), dict):
        raise ValueError("task is absent from the frozen host benchmark manifest")
    task = tasks[task_id]
    if (task.get("usage") == "ordinary") != ordinary:
        raise ValueError("ordinary public policy cannot replace a benchmark policy")
    _strings(task.get("target_family_ids"), "task target families", nonempty=not ordinary)
    aliases = manifest.get("family_aliases", {})
    if not isinstance(aliases, dict) or any(not isinstance(k, str) or not k or not isinstance(v, str) or not v for k, v in aliases.items()):
        raise ValueError("invalid family aliases")
    manifest["family_aliases"] = aliases
    for alias in aliases:
        _family(alias, aliases)
    for key in ("excluded_document_ids", "excluded_source_ids", "excluded_content_sha256"):
        task[key] = list(_strings(task.get(key, []), f"task {key}"))
    if any(not _HASH.fullmatch(x) for x in task["excluded_content_sha256"]):
        raise ValueError("invalid excluded content hash")
    if task.get("host_target_skeleton_status", "unverified") not in {"absent", "present", "unverified"}:
        raise ValueError("unknown host target skeleton status")
    docs = manifest.get("documents")
    if not isinstance(docs, list):
        raise ValueError("host document provenance registry is required")
    ids: set[str] = set()
    for doc in docs:
        if not isinstance(doc, dict) or not isinstance(doc.get("document_id"), str) or not doc["document_id"]:
            raise ValueError("invalid document provenance")
        if doc["document_id"] in ids:
            raise ValueError("duplicate document provenance identifier")
        ids.add(doc["document_id"])
        if doc.get("kind") not in {"protocol_unit", "composite_operator", "repair_case"}:
            raise ValueError("unknown document provenance kind")
        _strings(doc.get("family_ids"), "document family provenance", nonempty=True)
        _strings(doc.get("source_ids"), "document source provenance", nonempty=True)
        _strings(doc.get("derived_from", []), "derived document provenance")
        _strings(doc.get("isolation_peers", []), "conservative isolation peers")
        if not isinstance(doc.get("content_sha256"), str) or not _HASH.fullmatch(doc["content_sha256"]):
            raise ValueError("invalid document content provenance hash")
    allowed_parents = ids | set(task["excluded_document_ids"])
    for doc in docs:
        if set(doc.get("derived_from", [])) - allowed_parents:
            raise ValueError("unregistered derived document provenance")
        if set(doc.get("isolation_peers", [])) - ids:
            raise ValueError("unregistered isolation peer")
    by_id = {doc["document_id"]: doc for doc in docs}
    resolved: set[str] = set()
    active: set[str] = set()
    def visit(identifier: str) -> None:
        if identifier in resolved or identifier not in by_id:
            return
        if identifier in active:
            raise ValueError("document provenance derivation cycle")
        active.add(identifier)
        for parent in by_id[identifier].get("derived_from", []):
            visit(parent)
        active.remove(identifier)
        resolved.add(identifier)
    for identifier in by_id:
        visit(identifier)
    extra = _strings(list(additional_excluded_family_ids), "additional excluded families")
    return TrustedRagPolicy(task_id, json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")), tuple(sorted(extra)))


def _registry(policy: TrustedRagPolicy) -> tuple[dict[str, dict[str, Any]], set[str]]:
    if not isinstance(policy, TrustedRagPolicy):
        raise ValueError("host-resolved benchmark policy is required")
    manifest = policy.manifest
    task = manifest["tasks"][policy.task_id]
    docs = {doc["document_id"]: doc for doc in manifest["documents"]}
    blocked = set(task["excluded_document_ids"])
    aliases = manifest["family_aliases"]
    excluded = set(policy.excluded_family_ids)
    for identifier, doc in docs.items():
        if (any(_family(family, aliases) in excluded for family in doc["family_ids"])
                or set(doc["source_ids"]) & set(task["excluded_source_ids"])
                or doc["content_sha256"] in task["excluded_content_sha256"]):
            blocked.add(identifier)
    while True:
        additions = {identifier for identifier, doc in docs.items() if set(doc.get("derived_from", [])) & blocked}
        for identifier, doc in docs.items():
            peers = set(doc.get("isolation_peers", []))
            if identifier in blocked:
                additions |= peers
            if peers & blocked:
                additions.add(identifier)
        if additions <= blocked:
            return docs, blocked
        blocked |= additions


def _document_record(row: Mapping[str, Any], registry: Mapping[str, Any]) -> dict[str, Any]:
    identifier = row.get("document_id")
    record = registry.get(identifier) if isinstance(identifier, str) else None
    if not isinstance(record, dict):
        raise ValueError("retrieval document has unregistered provenance")
    if canonical_sha256(dict(row)) != record["content_sha256"]:
        raise ValueError("retrieval document content does not match host provenance")
    if row.get("family_id") not in record["family_ids"]:
        raise ValueError("retrieval document family contradicts host provenance")
    if set(_strings(row.get("source_ids"), "retrieval source provenance", nonempty=True)) != set(record["source_ids"]):
        raise ValueError("retrieval document source contradicts host provenance")
    if row.get("forbidden_oracle_material_present") is not False:
        raise ValueError("retrieval document oracle-material absence is unverified")
    return record


def filter_public_documents(rows: Sequence[Mapping[str, Any]], policy: TrustedRagPolicy) -> tuple[list[dict[str, Any]], list[str]]:
    """Filter the host's explicit public snapshot before ranking or prompt use."""
    registry, blocked = _registry(policy)
    safe: list[dict[str, Any]] = []
    removed: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError("invalid public document provenance")
        if row.get("document_id") in blocked:
            removed.append(str(row["document_id"]))
            continue
        _document_record(row, registry)
        safe.append(json.loads(json.dumps(dict(row))))
    return safe, sorted(set(removed))


def _validate_atomic(rows: Any) -> list[dict[str, Any]]:
    if not isinstance(rows, list):
        raise ValueError("missing atomic retrieval content")
    catalog = signature_atomic_operator_catalog(version=SIGNATURE_TYPED_CONTRACT_VERSION)
    known = {row["operator_id"]: {
        "schema_version": row["schema_version"], "operator_id": row["operator_id"],
        "contract": row["contract"], "source_hash": row["source_hash"],
        "authority": "atomic_semantics_only_no_topology_or_action_plan", "proof_authority": "none",
    } for row in catalog["operators"]}
    records = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict) or row.get("operator_id") not in known or row != known[row["operator_id"]]:
            raise ValueError("atomic retrieval content is not the current host primitive definition")
        if row["operator_id"] in seen:
            raise ValueError("duplicate atomic retrieval content")
        seen.add(row["operator_id"])
        records.append({"document_id": f"host-atomic:{row['operator_id']}", "content_sha256": canonical_sha256(row),
                        "source_ids": ["host:signature-typed-atomic-contract"], "family_ids": [], "kind": "atomic_semantics"})
    return records


def audit_retrieval_content(evidence: Mapping[str, Any], policy: TrustedRagPolicy) -> dict[str, Any]:
    """Recompute provenance from actual retrieved content, not cached booleans."""
    registry, blocked = _registry(policy)
    documents = []
    seen: set[str] = set()
    for field in ("retrieved_units", "retrieved_executable_operators"):
        rows = evidence.get(field)
        if not isinstance(rows, list):
            raise ValueError("missing retrieval content collection")
        for row in rows:
            if not isinstance(row, Mapping):
                raise ValueError("invalid retrieval document")
            if row.get("document_id") in blocked:
                raise ValueError("forbidden target document entered retrieval context")
            record = _document_record(row, registry)
            permitted_kinds = {"protocol_unit", "repair_case"} if field == "retrieved_units" else {"composite_operator"}
            if record["kind"] not in permitted_kinds:
                raise ValueError("retrieval collection kind contradicts host provenance")
            if field == "retrieved_executable_operators" and (
                    not isinstance(row.get("operator_id"), str) or not row["operator_id"]):
                raise ValueError("composite operator provenance lacks operator identity")
            if record["document_id"] in seen:
                raise ValueError("duplicate retrieval document")
            seen.add(record["document_id"])
            documents.append(dict(record))
    atomic = _validate_atomic(evidence.get("retrieved_atomic_operators"))
    return {
        "schema_version": AUDIT_SCHEMA, "task_id": policy.task_id, "policy_sha256": policy.policy_sha256,
        "policy_version": policy.manifest["policy_version"], "isolation_status": "verified",
        "retrieved_target_family": bool(set(seen) & blocked),
        "document_ids": [row["document_id"] for row in documents],
        "documents": documents, "atomic_documents": atomic,
        "host_target_skeleton_status": policy.host_target_skeleton_status,
        "claim_scope": "registered_public_provenance_only_not_semantic_equivalence_or_generalization",
    }


def validate_retrieval_for_task(evidence: Mapping[str, Any], policy: TrustedRagPolicy, *, phase: str = "initial") -> dict[str, Any]:
    if phase not in _PHASES:
        raise ValueError("unknown retrieval validation phase")
    if not isinstance(evidence, Mapping) or evidence.get("schema_version") != RETRIEVAL_SCHEMA:
        raise ValueError("unknown or missing retrieval schema; context requires revalidation")
    if set(evidence) not in (_RETRIEVAL_FIELDS, _RETRIEVAL_FIELDS | {"availability", "channels"}):
        raise ValueError("unknown or missing retrieval context fields")
    if evidence.get("task_id") != policy.task_id or evidence.get("policy_sha256") != policy.policy_sha256:
        raise ValueError("retrieval task or policy binding changed")
    if canonical_sha256({key: value for key, value in evidence.items() if key != "retrieval_sha256"}) != evidence.get("retrieval_sha256"):
        raise ValueError("retrieval content checksum mismatch")
    audit = audit_retrieval_content(evidence, policy)
    if evidence.get("excluded_family_ids") != list(policy.excluded_family_ids):
        raise ValueError("retrieval family exclusions contradict host policy")
    if (evidence.get("proof_authority") != "none"
            or evidence.get("authority") != "advisory_only_cannot_bypass_requirement_or_action_validators"
            or evidence.get("forbidden_oracle_material_present") is not False):
        raise ValueError("retrieval authority or oracle-material claim is invalid")
    if evidence.get("retrieval_scope") not in {"atomic_only", "cross_family_and_composite"}:
        raise ValueError("unknown retrieval scope")
    if evidence["retrieval_scope"] == "atomic_only" and (evidence["retrieved_units"] or evidence["retrieved_executable_operators"]):
        raise ValueError("non-atomic content contradicts retrieval scope")
    identities = {
        "retrieved_family_ids": [row["family_id"] for row in evidence["retrieved_units"]],
        "retrieved_pilot_ids": [str(row.get("pilot_id", "")) for row in evidence["retrieved_units"]],
        "retrieved_operator_ids": [row["operator_id"] for row in evidence["retrieved_executable_operators"]],
        "retrieved_atomic_operator_ids": [row["operator_id"] for row in evidence["retrieved_atomic_operators"]],
    }
    if any(evidence[key] != expected for key, expected in identities.items()):
        raise ValueError("retrieval metadata contradicts actual content provenance")
    for field, rows in (("scores", "retrieved_units"), ("operator_scores", "retrieved_executable_operators"),
                        ("atomic_operator_scores", "retrieved_atomic_operators")):
        scores = evidence.get(field)
        if not isinstance(scores, list) or len(scores) != len(evidence[rows]) or any(type(score) is not int or score < 0 for score in scores):
            raise ValueError("retrieval score metadata is invalid")
    for field in ("query_sha256", "catalog_sha256", "operator_catalog_sha256", "atomic_operator_catalog_sha256"):
        if not isinstance(evidence.get(field), str) or not _HASH.fullmatch(evidence[field]):
            raise ValueError("retrieval hash metadata is invalid")
    if evidence.get("isolation_status") != "verified" or evidence.get("retrieved_target_family") is not audit["retrieved_target_family"]:
        raise ValueError("retrieval isolation state contradicts actual provenance")
    if evidence.get("host_target_skeleton_status") != audit["host_target_skeleton_status"]:
        raise ValueError("host skeleton claim contradicts frozen policy")
    stored_audit = evidence.get("isolation_audit")
    if not isinstance(stored_audit, Mapping) or set(stored_audit) != set(audit) | {"blocked_document_ids"}:
        raise ValueError("retrieval audit fields are missing or unknown")
    if any(stored_audit.get(key) != value for key, value in audit.items()):
        raise ValueError("stored retrieval audit contradicts actual provenance")
    _, blocked = _registry(policy)
    removed = _strings(stored_audit["blocked_document_ids"], "blocked document audit")
    if not set(removed) <= blocked:
        raise ValueError("stored retrieval audit contains unknown blocked documents")
    return {**audit, "validation_phase": phase, "retrieval_sha256": evidence["retrieval_sha256"]}


def validate_retrieval_context(packets: Sequence[Mapping[str, Any]], policy: TrustedRagPolicy) -> dict[str, Any]:
    """Only provenance-bearing retrieval packets may be reused as RAG context.

    This is not an arbitrary chat-text classifier. The caller must exclusively
    build RAG context from validated packets, not merge untracked old messages.
    """
    if not isinstance(packets, (list, tuple)):
        raise ValueError("retrieval context must be an explicit packet sequence")
    audits = [validate_retrieval_for_task(packet, policy, phase="context") for packet in packets]
    return {"isolation_status": "verified", "task_id": policy.task_id, "policy_sha256": policy.policy_sha256,
            "packet_audits": audits}


__all__ = ["TrustedRagPolicy", "resolve_benchmark_rag_policy", "resolve_public_rag_policy", "filter_public_documents",
           "audit_retrieval_content", "validate_retrieval_for_task", "validate_retrieval_context"]
