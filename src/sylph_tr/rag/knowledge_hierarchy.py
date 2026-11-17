"""Host-pinned content classification, separate from knowledge/release authority.

Metadata review binds the complete classification and navigation relations.
It does not prove a reviewer's identity or replace source/claim review, task
policy, applicability, executable dependencies or runtime acceptance.
"""
from __future__ import annotations

from collections import Counter, deque
from copy import deepcopy
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence, TYPE_CHECKING

from sylph_tr.hashing import canonical_sha256
if TYPE_CHECKING:
    from sylph_tr.rag.card_index_admission import CardSnapshot
from sylph_tr.rag.knowledge_release import RELEASE_SCHEMA_V2
from sylph_tr.rag.source_ledger import validate_card_source_bindings, verify_source_ledger
from sylph_tr.requirements.layer1_schema import (
    MODULE_BUCKETS_11, MODULE_BUCKETS_14, STRUCTURE_VERSION_11, STRUCTURE_VERSION_14,
    structure_fields,
)

SCHEMA_VERSION = "sylph-tr.knowledge-hierarchy/1.0"
SCHEMA_VERSION_11 = "sylph-tr.knowledge-hierarchy/1.1"
DRAFT_SCHEMA_VERSION = "sylph-tr.knowledge-hierarchy-development-draft/0.1"
CARD_LAYERS = ("K1", "K2", "K3", "K4")
RELATION_KINDS = {"uses_concept", "mechanism_component", "modeling_guidance",
                  "negative_condition", "case_application"}
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_FIELDS = {"schema_version", "taxonomy_revision", "namespace", "classification_status",
           "catalog_sha256", "release_sha256", "source_ledger_sha256", "author_id",
           "origin", "source_nodes", "entries"}
_ENTRY_FIELDS = {"document_id", "content_sha256", "primary_layer", "module_ids", "module_field_refs",
                 "family_id", "source_passage_ids", "operator_ids", "allowed_uses",
                 "classification_reason", "relations", "classification_authority", "classification_review"}
_REVIEW_FIELDS = {"status", "reviewer_id", "reviewed_entry_sha256", "notes"}
_RELATION_FIELDS = {"kind", "target_document_id", "review_status", "executable_dependency"}
_DRAFT_FIELDS = {"schema_version", "taxonomy_revision", "namespace", "classification_authority",
    "machine_author", "created_at_utc", "status", "runtime_admission_granted", "runtime_routing_integrated",
    "index_binding_applied", "catalog_sha256", "source_ledger_sha256", "coverage_matrix_byte_sha256",
    "source_nodes", "entries", "relation_scope", "card_layer_counts", "gaps", "limit"}


def _object(value: Any, fields: set[str], label: str) -> None:
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError(f"hierarchy.{label}: exact schema fields required")


def _text(value: Any, label: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"hierarchy.{label}: nonempty string required")


def _digest(value: Any, label: str) -> None:
    if not isinstance(value, str) or not _HASH.fullmatch(value):
        raise ValueError(f"hierarchy.{label}: SHA-256 required")


def _strings(value: Any, label: str, *, empty: bool = False) -> list[str]:
    if (not isinstance(value, list) or not empty and not value
            or any(not isinstance(v, str) or not v.strip() for v in value)
            or len(set(value)) != len(value)):
        raise ValueError(f"hierarchy.{label}: distinct strings required")
    return value


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("hierarchy.json: duplicate key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"hierarchy.json: nonfinite constant {value}")


def read_hierarchy_json(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"),
                      object_pairs_hook=_strict_pairs, parse_constant=_reject_constant)


def hierarchy_module_field_paths(schema_version: str, structure_version: str | None = None) -> dict[str, set[str]]:
    """Select a closed field universe; legacy metadata never gains new fields."""
    if schema_version == SCHEMA_VERSION and structure_version is None:
        buckets, version = MODULE_BUCKETS_11, STRUCTURE_VERSION_11
    elif schema_version == SCHEMA_VERSION_11 and structure_version == STRUCTURE_VERSION_14:
        buckets, version = MODULE_BUCKETS_14, STRUCTURE_VERSION_14
    else:
        raise ValueError("hierarchy.field_contract: unsupported or missing source structure version")
    fields = structure_fields(version)
    return {module: {f"{kind}.{field}" for kinds in contents.values()
        for kind in kinds for field in fields[kind]} for module, contents in buckets.items()}


def classification_review_digest(entry: Mapping[str, Any], *, hierarchy: Mapping[str, Any]) -> str:
    """A new field universe requires a new review, even for unchanged paths."""
    hierarchy_module_field_paths(hierarchy["schema_version"], hierarchy.get("layer1_structure_version"))
    subject = {k: v for k, v in entry.items() if k != "classification_review"}
    if hierarchy["schema_version"] == SCHEMA_VERSION_11:
        subject = {"schema_version": SCHEMA_VERSION_11,
            "layer1_structure_version": hierarchy["layer1_structure_version"], "entry": subject}
    return canonical_sha256(subject)


@dataclass(frozen=True)
class KnowledgeHierarchySnapshot:
    """Detached classification value; this type is not an HTTP capability."""
    hierarchy_sha256: str
    _snapshot_json: str

    @property
    def namespace(self) -> str:
        return json.loads(self._snapshot_json)["namespace"]

    @property
    def formal_admission(self) -> bool:
        """Whether classification was admitted for an already-reviewed release.

        This grants no runtime, knowledge, executable-dependency or proof rights.
        """
        return self.namespace == "formal"

    @property
    def entries(self) -> list[dict[str, Any]]:
        return json.loads(self._snapshot_json)["entries"]

    @property
    def source_nodes(self) -> list[dict[str, Any]]:
        return json.loads(self._snapshot_json)["source_nodes"]

    @property
    def layer_counts(self) -> dict[str, int]:
        counts = Counter(e["primary_layer"] for e in self.entries)
        return {layer: counts[layer] for layer in CARD_LAYERS}

    def entry(self, document_id: str) -> dict[str, Any]:
        for entry in self.entries:
            if entry["document_id"] == document_id:
                return entry
        raise ValueError("hierarchy.entry: document is not in this classification snapshot")


def validate_knowledge_hierarchy(value: Mapping[str, Any], *, snapshot: CardSnapshot,
        namespace: str, source_ledger: Path, repository_root: Path,
        expected_hierarchy_sha256: str, forbidden_source_ids: Sequence[str] = (),
        revoked_hierarchy_sha256: Sequence[str] = ()) -> KnowledgeHierarchySnapshot:
    """Admit metadata only against a host-validated snapshot and independent pin."""
    from sylph_tr.rag.card_index_admission import CardSnapshot
    fields = _FIELDS | {"layer1_structure_version"} if isinstance(value, dict) and value.get("schema_version") == SCHEMA_VERSION_11 else _FIELDS
    _object(value, fields, "schema")
    if value["schema_version"] not in (SCHEMA_VERSION, SCHEMA_VERSION_11):
        raise ValueError("hierarchy.schema: unsupported version; draft migration must be explicit")
    module_fields = hierarchy_module_field_paths(value["schema_version"], value.get("layer1_structure_version"))
    if namespace not in {"development", "formal"} or value["namespace"] != namespace:
        raise ValueError("hierarchy.namespace: classification and host namespace differ")
    _digest(expected_hierarchy_sha256, "host_pin")
    digest = canonical_sha256(value)
    if digest != expected_hierarchy_sha256:
        raise ValueError("hierarchy.host_pin: classification differs from host pin")
    if (not isinstance(revoked_hierarchy_sha256, (list, tuple, set))
            or any(not isinstance(v, str) or not _HASH.fullmatch(v) for v in revoked_hierarchy_sha256)):
        raise ValueError("hierarchy.revocations: invalid host list")
    if digest in revoked_hierarchy_sha256:
        raise ValueError("hierarchy.revocations: revoked classification")
    if (not isinstance(forbidden_source_ids, (list, tuple, set))
            or any(not isinstance(v, str) or not v.strip() for v in forbidden_source_ids)):
        raise ValueError("hierarchy.forbidden_sources: invalid host list")
    _text(value["taxonomy_revision"], "taxonomy_revision")
    _text(value["author_id"], "author_id")
    _object(value["origin"], {"schema_version", "hierarchy_sha256"}, "origin")
    if value["origin"]["schema_version"] not in {DRAFT_SCHEMA_VERSION, SCHEMA_VERSION, SCHEMA_VERSION_11}:
        raise ValueError("hierarchy.origin: unsupported predecessor")
    _digest(value["origin"]["hierarchy_sha256"], "origin")
    if (not isinstance(snapshot, CardSnapshot)
            or value["catalog_sha256"] != canonical_sha256(snapshot.catalog)):
        raise ValueError("hierarchy.catalog_binding: current source-bound card snapshot required")
    if namespace == "formal":
        release = snapshot.release
        if (release is None or release.schema_version != RELEASE_SCHEMA_V2
                or value["release_sha256"] != release.release_sha256
                or snapshot.catalog != {"documents": release.documents,
                    "source_ledger_sha256": snapshot.source_ledger_sha256,
                    "reviewed_release_sha256": release.release_sha256}):
            raise ValueError("hierarchy.formal_release: current independently reviewed release v2 required")
    elif (snapshot.release is not None or value["release_sha256"] is not None
            or snapshot.catalog.get("runtime_admission_granted") is not False
            or snapshot.catalog.get("status") != "analyst_development_pending_independent_review"):
        raise ValueError("hierarchy.development: only a pending development snapshot is allowed")

    source_check = verify_source_ledger(source_ledger, root=repository_root)
    if not source_check["ok"]:
        raise ValueError("hierarchy.source: source path, bytes or passage differs")
    ledger = json.loads(Path(source_ledger).read_text(encoding="utf-8"))
    ledger_sha = canonical_sha256(ledger)
    if (ledger_sha != value["source_ledger_sha256"] or ledger_sha != snapshot.source_ledger_sha256
            or not validate_card_source_bindings(snapshot.documents, ledger)["ok"]):
        raise ValueError("hierarchy.source_binding: source ledger or card passage differs")
    source_nodes = [{"source_id": s["source_id"], "primary_layer": "K0", "url": s["url"],
        "revision": s["revision"], "raw_sha256": s["raw_sha256"], "extracted_sha256": s["extracted_sha256"],
        "passage_ids": [p["passage_id"] for p in s["passages"]],
        "rights_review_status": "not_certified_by_this_classification"} for s in ledger["sources"]]
    if value["source_nodes"] != source_nodes:
        raise ValueError("hierarchy.source_nodes: exact fixed source metadata required")
    if any(s["source_id"] in forbidden_source_ids for s in source_nodes):
        raise ValueError("hierarchy.forbidden_source: host-forbidden source present")

    documents = {c["document_id"]: c for c in snapshot.documents}
    if len(documents) != len(snapshot.documents):
        raise ValueError("hierarchy.catalog: duplicate card identity")
    entries = value["entries"]
    if not isinstance(entries, list) or not entries:
        raise ValueError("hierarchy.entries: nonempty full classification required")
    seen = set()
    graph = {}
    all_reviewed = True
    for entry in entries:
        _object(entry, _ENTRY_FIELDS, "entry")
        identifier = entry["document_id"]
        _text(identifier, "document_id")
        if identifier in seen or identifier not in documents:
            raise ValueError("hierarchy.document_id: duplicate or unknown card")
        seen.add(identifier)
        card = documents[identifier]
        if entry["content_sha256"] != canonical_sha256(card):
            raise ValueError("hierarchy.content: stale card binding")
        if not isinstance(entry["primary_layer"], str) or entry["primary_layer"] not in CARD_LAYERS:
            raise ValueError("hierarchy.primary_layer: unknown card layer")
        modules = _strings(entry["module_ids"], "module_ids")
        if not set(modules) <= set(module_fields):
            raise ValueError("hierarchy.module_ids: unknown six-module mapping")
        if ("development_module_mapping" in card
                and entry["module_ids"] != card["development_module_mapping"]):
            raise ValueError("hierarchy.module_ids: current card module mapping differs")
        refs = entry["module_field_refs"]
        if not isinstance(refs, dict) or set(refs) != set(modules):
            raise ValueError("hierarchy.module_fields: exact mapped modules required")
        for module, paths in refs.items():
            if not set(_strings(paths, "module_fields")) <= module_fields[module]:
                raise ValueError("hierarchy.module_fields: field does not belong to host module")
        for field, actual in (("family_id", card.get("family_id")),
                ("source_passage_ids", card["knowledge"]["provenance"]["source_passage_ids"]),
                ("operator_ids", card["knowledge"]["operator_ids"]),
                ("allowed_uses", card["knowledge"]["allowed_uses"])):
            if entry[field] != actual:
                raise ValueError(f"hierarchy.{field}: card binding or permission differs")
        _text(entry["classification_reason"], "classification_reason")
        review = entry["classification_review"]
        _object(review, _REVIEW_FIELDS, "classification_review")
        reviewed = review["status"] == "independently_reviewed"
        if reviewed:
            if (entry["classification_authority"] != "independently_reviewed"
                    or any(not isinstance(review[k], str) or not review[k].strip()
                           for k in ("reviewer_id", "notes"))
                    or review["reviewer_id"] == value["author_id"]
                    or review["reviewed_entry_sha256"] != classification_review_digest(entry, hierarchy=value)):
                raise ValueError("hierarchy.classification_review: stale or non-independent review")
        elif (review["status"] != "pending_independent_review"
                or entry["classification_authority"] != "machine_proposed"
                or any(review[k] is not None for k in ("reviewer_id", "reviewed_entry_sha256", "notes"))):
            raise ValueError("hierarchy.classification_review: pending proposal cannot claim a review")
        if namespace == "formal" and not reviewed:
            raise ValueError("hierarchy.classification_review: formal classification requires independent review")
        all_reviewed = all_reviewed and reviewed
        relations = entry["relations"]
        if not isinstance(relations, list):
            raise ValueError("hierarchy.relations: list required")
        relation_ids = set()
        graph[identifier] = []
        for relation in relations:
            _object(relation, _RELATION_FIELDS, "relation")
            kind, target = relation["kind"], relation["target_document_id"]
            if (not isinstance(kind, str) or kind not in RELATION_KINDS
                    or not isinstance(target, str) or target not in documents or target == identifier
                    or (kind,target) in relation_ids or relation["executable_dependency"] is not False
                    or relation["review_status"] != ("independently_reviewed" if reviewed else "pending_independent_review")):
                raise ValueError("hierarchy.relations: invalid, duplicated, unreviewed or executable navigation")
            relation_ids.add((kind,target))
            graph[identifier].append(target)
    if seen != set(documents):
        raise ValueError("hierarchy.entries: every current card must be classified")
    if value["classification_status"] != ("independently_reviewed" if all_reviewed else "pending_independent_review"):
        raise ValueError("hierarchy.classification_status: aggregate review status differs")
    indegree = dict.fromkeys(graph, 0)
    for targets in graph.values():
        for target in targets:
            indegree[target] += 1
    queue = deque(node for node,count in indegree.items() if count == 0)
    visited = 0
    while queue:
        node = queue.popleft()
        visited += 1
        for target in graph[node]:
            indegree[target] -= 1
            if indegree[target] == 0:
                queue.append(target)
    if visited != len(graph):
        raise ValueError("hierarchy.relations: navigation cycle")
    frozen = json.dumps(dict(value), ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return KnowledgeHierarchySnapshot(digest, frozen)


def load_knowledge_hierarchy(path: str | Path, **kwargs: Any) -> KnowledgeHierarchySnapshot:
    return validate_knowledge_hierarchy(read_hierarchy_json(path), **kwargs)


def migrate_development_hierarchy_fields(value: Mapping[str, Any], *, snapshot: CardSnapshot,
        source_ledger: Path, repository_root: Path, expected_hierarchy_sha256: str,
        target_structure_version: str, forbidden_source_ids: Sequence[str] = (),
        revoked_hierarchy_sha256: Sequence[str] = ()) -> dict[str, Any]:
    """Copy a validated v1.0 development classification into the explicit v1.1 contract.

    Existing field assignments are retained as proposals. New assignments require
    source-based classification work; migration does not guess them or carry reviews.
    """
    validate_knowledge_hierarchy(value, snapshot=snapshot, namespace="development",
        source_ledger=source_ledger, repository_root=repository_root,
        expected_hierarchy_sha256=expected_hierarchy_sha256,
        forbidden_source_ids=forbidden_source_ids, revoked_hierarchy_sha256=revoked_hierarchy_sha256)
    if value["schema_version"] != SCHEMA_VERSION:
        raise ValueError("hierarchy.migration: only an explicit v1.0 predecessor is supported")
    hierarchy_module_field_paths(SCHEMA_VERSION_11, target_structure_version)
    result = deepcopy(dict(value))
    result.update(schema_version=SCHEMA_VERSION_11, layer1_structure_version=target_structure_version,
        classification_status="pending_independent_review",
        origin={"schema_version": value["schema_version"], "hierarchy_sha256": expected_hierarchy_sha256})
    for entry in result["entries"]:
        entry["classification_authority"] = "machine_proposed"
        entry["classification_review"] = {"status": "pending_independent_review",
            "reviewer_id": None, "reviewed_entry_sha256": None, "notes": None}
        for relation in entry["relations"]:
            relation["review_status"] = "pending_independent_review"
    validate_knowledge_hierarchy(result, snapshot=snapshot, namespace="development",
        source_ledger=source_ledger, repository_root=repository_root,
        expected_hierarchy_sha256=canonical_sha256(result),
        forbidden_source_ids=forbidden_source_ids, revoked_hierarchy_sha256=revoked_hierarchy_sha256)
    return result


def migrate_development_hierarchy_draft(draft: Mapping[str, Any], *, snapshot: CardSnapshot,
        source_ledger: Path, repository_root: Path) -> dict[str, Any]:
    """Copy H0 pending metadata into v1; never relabel it as reviewed or formal."""
    _object(draft, _DRAFT_FIELDS, "draft_schema")
    if (draft["schema_version"] != DRAFT_SCHEMA_VERSION or draft["namespace"] != "development"
            or draft["classification_authority"] != "machine_proposed"
            or draft["status"] != "pending_independent_classification_review"
            or any(draft[k] is not False for k in ("runtime_admission_granted", "runtime_routing_integrated", "index_binding_applied"))):
        raise ValueError("hierarchy.draft: only the pending machine H0 development format is migratable")
    _text(draft["machine_author"], "draft_author")
    entries = json.loads(json.dumps(draft["entries"], allow_nan=False))
    for entry in entries:
        _object(entry, _ENTRY_FIELDS, "draft_entry")
        review = entry["classification_review"]
        _object(review, {"status", "reviewer_id", "reviewed_content_sha256", "notes"}, "draft_review")
        if (review["status"] != "pending_independent_review"
                or any(review[k] is not None for k in ("reviewer_id", "reviewed_content_sha256", "notes"))):
            raise ValueError("hierarchy.draft_review: migration cannot invent or reuse a metadata review")
        entry["classification_review"] = {"status": "pending_independent_review",
            "reviewer_id": None, "reviewed_entry_sha256": None, "notes": None}
    result = {"schema_version": SCHEMA_VERSION, "taxonomy_revision": draft["taxonomy_revision"],
        "namespace": "development", "classification_status": "pending_independent_review",
        "catalog_sha256": draft["catalog_sha256"], "release_sha256": None,
        "source_ledger_sha256": draft["source_ledger_sha256"], "author_id": draft["machine_author"],
        "origin": {"schema_version": DRAFT_SCHEMA_VERSION, "hierarchy_sha256": canonical_sha256(draft)},
        "source_nodes": json.loads(json.dumps(draft["source_nodes"], allow_nan=False)), "entries": entries}
    checked = validate_knowledge_hierarchy(result, snapshot=snapshot, namespace="development",
        source_ledger=source_ledger, repository_root=repository_root,
        expected_hierarchy_sha256=canonical_sha256(result))
    if draft["card_layer_counts"] != checked.layer_counts:
        raise ValueError("hierarchy.draft_counts: stale H0 count summary")
    return result
