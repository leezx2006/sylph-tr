"""Immutable index classification metadata, outside embedding and permissions."""
from __future__ import annotations

from copy import deepcopy
import json
import re

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.knowledge_hierarchy import (
    CARD_LAYERS, KnowledgeHierarchySnapshot, SCHEMA_VERSION as HIERARCHY_SCHEMA,
    SCHEMA_VERSION_11 as HIERARCHY_SCHEMA_11, hierarchy_module_field_paths,
)
from sylph_tr.rag.knowledge_hierarchy_routing import validate_hierarchy_routing_config

SCHEMA = "sylph-tr.card-index-hierarchy-binding/1.0"
SCHEMA_11 = "sylph-tr.card-index-hierarchy-binding/1.1"
_FIELDS = {"schema_version", "hierarchy_sha256", "routing_sha256", "routing",
           "document_metadata", "document_metadata_sha256"}
_ENTRY_FIELDS = {"document_id", "content_sha256", "primary_layer", "module_ids",
                 "module_field_refs", "source_passage_ids", "allowed_uses"}
_SHA = re.compile(r"[0-9a-f]{64}\Z")


def _snapshot(hierarchy):
    if not isinstance(hierarchy, KnowledgeHierarchySnapshot):
        raise ValueError("hierarchy.index: host-validated classification required")
    value = json.loads(hierarchy._snapshot_json)
    if canonical_sha256(value) != hierarchy.hierarchy_sha256:
        raise ValueError("hierarchy.index: classification snapshot digest differs")
    return value


def _strings(value, allowed=None):
    return (isinstance(value, list) and bool(value)
        and all(isinstance(v, str) and bool(v.strip()) and (allowed is None or v in allowed) for v in value)
        and len(value) == len(set(value)))


def _projection(hierarchy, routing):
    settings = validate_hierarchy_routing_config(routing)
    entries = [{key: deepcopy(entry[key]) for key in _ENTRY_FIELDS}
        for entry in sorted(hierarchy.entries, key=lambda entry: entry["document_id"])]
    value = _snapshot(hierarchy)
    result = {"schema_version": SCHEMA, "hierarchy_sha256": hierarchy.hierarchy_sha256,
        "routing_sha256": canonical_sha256(settings), "routing": settings,
        "document_metadata": entries, "document_metadata_sha256": canonical_sha256(entries)}
    if value["schema_version"] == HIERARCHY_SCHEMA_11:
        result.update(schema_version=SCHEMA_11, layer1_structure_version=value["layer1_structure_version"])
    return result


def validate_index_hierarchy_binding(value, *, rows=None):
    """Validate stored metadata without treating it as review or host authority."""
    fields = _FIELDS | {"layer1_structure_version"} if isinstance(value, dict) and value.get("schema_version") == SCHEMA_11 else _FIELDS
    if (not isinstance(value, dict) or set(value) != fields or value["schema_version"] not in (SCHEMA, SCHEMA_11)
            or any(not isinstance(value[k], str) or not _SHA.fullmatch(value[k])
                for k in ("hierarchy_sha256", "routing_sha256", "document_metadata_sha256"))):
        raise ValueError("hierarchy.index: closed binding schema required")
    try:
        module_fields = hierarchy_module_field_paths(
            HIERARCHY_SCHEMA_11 if value["schema_version"] == SCHEMA_11 else HIERARCHY_SCHEMA,
            value.get("layer1_structure_version"))
    except ValueError as exc:
        raise ValueError("hierarchy.index: unsupported source field contract") from exc
    validate_hierarchy_routing_config(value["routing"])
    if canonical_sha256(value["routing"]) != value["routing_sha256"]:
        raise ValueError("hierarchy.index: routing digest differs")
    entries = value["document_metadata"]
    if (not isinstance(entries, list) or not entries
            or canonical_sha256(entries) != value["document_metadata_sha256"]):
        raise ValueError("hierarchy.index: nonempty metadata digest required")
    identities = set()
    for entry in entries:
        if (not isinstance(entry, dict) or set(entry) != _ENTRY_FIELDS
                or not isinstance(entry["document_id"], str) or not entry["document_id"].strip()
                or entry["document_id"] in identities or entry["primary_layer"] not in CARD_LAYERS
                or not isinstance(entry["content_sha256"], str) or not _SHA.fullmatch(entry["content_sha256"])
                or not _strings(entry["module_ids"], module_fields)
                or not _strings(entry["source_passage_ids"])
                or not _strings(entry["allowed_uses"], {"generation", "repair", "explanation"})):
            raise ValueError("hierarchy.index: duplicate, incomplete or invalid document metadata")
        refs = entry["module_field_refs"]
        if not isinstance(refs, dict) or set(refs) != set(entry["module_ids"]):
            raise ValueError("hierarchy.index: complete six-module field mapping required")
        for module, fields in refs.items():
            if not _strings(fields, module_fields[module]):
                raise ValueError("hierarchy.index: field does not belong to host module")
        identities.add(entry["document_id"])
    if [e["document_id"] for e in entries] != sorted(identities):
        raise ValueError("hierarchy.index: canonical document order required")
    if rows is not None:
        content = {e["document_id"]: e["content_sha256"] for e in entries}
        if (set(content) != {r["document_id"] for r in rows}
                or any(content.get(r["document_id"]) != r["card_sha256"] for r in rows)):
            raise ValueError("hierarchy.index: classification and encoded card mapping differ")
    return deepcopy(value)


def make_index_hierarchy_binding(*, knowledge_hierarchy, hierarchy_routing, catalog,
        namespace, release_sha256, source_ledger_sha256):
    if knowledge_hierarchy is None and hierarchy_routing is None:
        return None
    if knowledge_hierarchy is None or hierarchy_routing is None:
        raise ValueError("hierarchy.index: classification and routing must be supplied together")
    value = _snapshot(knowledge_hierarchy)
    documents = catalog.get("documents")
    if (namespace not in {"development", "formal"} or value["namespace"] != namespace
            or value["catalog_sha256"] != canonical_sha256(catalog)
            or value["release_sha256"] != release_sha256
            or value["source_ledger_sha256"] != source_ledger_sha256
            or not isinstance(documents, list) or len(documents) != len(knowledge_hierarchy.entries)
            or {c["document_id"]: canonical_sha256(c) for c in documents}
                != {e["document_id"]: e["content_sha256"] for e in knowledge_hierarchy.entries}):
        raise ValueError("hierarchy.index: current complete catalog, namespace, release and source pins must match")
    return validate_index_hierarchy_binding(_projection(knowledge_hierarchy, hierarchy_routing))


def index_hierarchy_reader_pins(binding):
    """Internal immutable-artifact checks; caller still owns current admission."""
    if "knowledge_hierarchy" not in binding:
        return {}
    value = validate_index_hierarchy_binding(binding["knowledge_hierarchy"])
    return {"expected_knowledge_hierarchy_sha256": value["hierarchy_sha256"],
            "expected_hierarchy_routing_sha256": value["routing_sha256"]}


def require_hierarchy_index(index, *, knowledge_hierarchy, hierarchy_routing):
    from sylph_tr.rag.card_vector_index import CardVectorIndex, HIERARCHICAL_INDEX_SCHEMA
    value = _snapshot(knowledge_hierarchy)
    if not isinstance(index, CardVectorIndex) or index.manifest.get("schema_version") != HIERARCHICAL_INDEX_SCHEMA:
        raise ValueError("hierarchy.index: hierarchical host requires a validated bound vector index")
    binding = index.manifest["binding"]
    if (any(binding.get(k) != value[k] for k in
            ("namespace", "catalog_sha256", "release_sha256", "source_ledger_sha256"))
            or binding.get("knowledge_hierarchy") != _projection(knowledge_hierarchy, hierarchy_routing)):
        raise ValueError("hierarchy.index: current host classification or routing differs from the index")
    validate_index_hierarchy_binding(binding["knowledge_hierarchy"], rows=index.rows)
