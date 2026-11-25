"""Source-bound validation for a deployed, locally rebuilt neural store.

Artifact hashes detect accidental byte drift. They are not an independent
attestation of a manifest written by the same builder. Reconstructing metadata
from the pinned distributed inputs binds retrieved text and policy columns to
those inputs without loading an encoder or claiming vector attestation.
"""
from __future__ import annotations

from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from typing import Any

from .neural_vector import _canonical_json, _document_rows


def validate_metadata_sources(repository: Path, metadata_path: Path) -> dict[str, Any]:
    repository = repository.resolve()
    columns = ("vector_id", "doc_id", "document_type", "source_path", "source_sha256",
               "title", "kind", "trusted", "capabilities_json", "property_families_json", "metadata_json")
    expected_rows = _document_rows(
        repository / "knowledge_base/active/chunks.jsonl",
        repository / "knowledge_base/active/models.jsonl",
        repository / "knowledge_base/security_property_templates/templates.jsonl",
    )
    counts: Counter[str] = Counter()
    try:
        with closing(sqlite3.connect(metadata_path.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            cursor = connection.execute("SELECT " + ",".join(columns) + " FROM documents ORDER BY vector_id")
            for ordinal, document in enumerate(expected_rows):
                actual = cursor.fetchone()
                expected = (ordinal, document["doc_id"], document["document_type"], document["source_path"],
                            document["source_sha256"], document["title"], document["kind"], int(document["trusted"]),
                            _canonical_json(document["capabilities"]), _canonical_json(document["property_families"]),
                            _canonical_json(document["metadata"]))
                if actual is None:
                    raise ValueError(f"neural metadata is missing source document {document['doc_id']}")
                # Compare JSON as values: whitespace is not authority and cannot
                # hide modifications to source text, tags, trust or identity.
                actual = (*actual[:8], *( _canonical_json(json.loads(value)) for value in actual[8:]))
                if actual != expected:
                    fields = [name for name, left, right in zip(columns, actual, expected) if left != right]
                    raise ValueError(f"neural metadata/source mismatch at {document['doc_id']}: {','.join(fields)}")
                counts[document["document_type"]] += 1
            if cursor.fetchone() is not None:
                raise ValueError("neural metadata contains documents absent from fixed sources")
    except (sqlite3.Error, json.JSONDecodeError, TypeError, KeyError) as exc:
        raise ValueError(f"neural metadata/source validation failed: {exc}") from exc
    return {"document_count": sum(counts.values()), "document_types": dict(counts),
            "metadata_source_bound": True, "vector_embedding_attested": False}
