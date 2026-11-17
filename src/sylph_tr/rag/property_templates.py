"""Validated security-property template retrieval for Tamarin generation."""

from __future__ import annotations

import json
import hashlib
import re
import sqlite3
from pathlib import Path
from typing import Any, Iterable, Sequence

from .template_proof_evidence import bound_pair_evidence, is_sha256


SCHEMA_VERSION = "1.0"


def load_property_templates(path: Path) -> list[dict[str, Any]]:
    templates: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        item = json.loads(line)
        if item.get("schema_version") != SCHEMA_VERSION:
            raise ValueError(f"unsupported property-template schema at line {line_number}")
        templates.append(item)
    return templates


def build_property_template_index(templates: Iterable[dict[str, Any]], output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        output.unlink()
    connection = sqlite3.connect(output)
    try:
        connection.executescript(
            """
            CREATE TABLE templates (
                template_id TEXT PRIMARY KEY,
                family TEXT NOT NULL,
                property_type TEXT NOT NULL,
                name_zh TEXT NOT NULL,
                name_en TEXT NOT NULL,
                formula_shape TEXT NOT NULL,
                confidence TEXT NOT NULL,
                validation_status TEXT NOT NULL,
                metadata_json TEXT NOT NULL
            );
            CREATE VIRTUAL TABLE templates_fts USING fts5(
                template_id UNINDEXED,
                name_zh,
                name_en,
                intent,
                formula_shape,
                required_actions,
                tags,
                anti_patterns,
                tokenize='unicode61 remove_diacritics 2'
            );
            CREATE INDEX templates_facets
                ON templates(family, property_type, validation_status);
            """
        )
        for item in templates:
            validation_status = item["validation"]["status"]
            connection.execute(
                "INSERT INTO templates VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    item["template_id"],
                    item["family"],
                    item["property_type"],
                    item["name_zh"],
                    item["name_en"],
                    item["formula_shape"],
                    item["confidence"],
                    validation_status,
                    json.dumps(item, ensure_ascii=False, sort_keys=True),
                ),
            )
            actions = " ".join(
                f"{action['name']} arity {action['arity']} {' '.join(action['parameters'])}"
                for action in item["required_actions"]
            )
            connection.execute(
                "INSERT INTO templates_fts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    item["template_id"],
                    item["name_zh"],
                    item["name_en"],
                    item["intent"],
                    item["formula_shape"],
                    actions,
                    " ".join(item["retrieval_tags"]),
                    " ".join(item["anti_patterns"]),
                ),
            )
        connection.commit()
    finally:
        connection.close()


def _fts_query(text: str) -> str:
    tokens: list[str] = []
    seen: set[str] = set()
    for token in re.findall(r"[\w\u4e00-\u9fff]+", text.lower(), flags=re.UNICODE):
        if len(token) < 2 or token in seen:
            continue
        seen.add(token)
        tokens.append(token)
    return " OR ".join(f'"{token.replace(chr(34), chr(34) * 2)}"' for token in tokens[:40])


def _validation_records(library: Path) -> dict[str, dict[str, Any]]:
    path = library / "validation_results.jsonl"
    if not path.is_file():
        raise ValueError("property-template proof evidence is missing")
    records: dict[str, dict[str, Any]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        template_id = record.get("template_id")
        if not isinstance(template_id, str) or template_id in records:
            raise ValueError("property-template proof evidence has invalid template IDs")
        records[template_id] = record
    return records


def _bound_catalog(index_path: Path) -> dict[str, dict[str, Any]]:
    library = index_path.parent
    manifest_path = library / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError("property-template index manifest is missing")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    paths = (
        (index_path, "property_templates_sqlite_sha256", "template index"),
        (library / "templates.jsonl", "templates_sha256", "template catalog"),
        (library / "validation_results.jsonl", "validation_results_sha256", "proof evidence"),
    )
    for path, field, label in paths:
        expected = manifest.get(field)
        if (not is_sha256(expected) or not path.is_file()
                or hashlib.sha256(path.read_bytes()).hexdigest() != expected):
            raise ValueError(f"property-template {label} checksum is missing or mismatched")
    templates = load_property_templates(library / "templates.jsonl")
    catalog = {item["template_id"]: item for item in templates}
    if len(catalog) != len(templates) or manifest.get("template_count") != len(templates):
        raise ValueError("property-template catalog has duplicate or missing IDs")
    return catalog


def retrieve_property_templates(
    index_path: Path,
    query: str,
    *,
    families: Sequence[str] = (),
    property_types: Sequence[str] = (),
    verified_only: bool = True,
    top_k: int = 5,
) -> list[dict[str, Any]]:
    connection = sqlite3.connect(index_path)
    connection.row_factory = sqlite3.Row
    try:
        match = _fts_query(query)
        if match:
            rows = connection.execute(
                """
                SELECT t.*, bm25(templates_fts, 0.0, 1.1, 1.1, 1.0, 1.2, 0.9, 1.0, 0.4) lexical
                  FROM templates_fts JOIN templates t USING(template_id)
                 WHERE templates_fts MATCH ?
                 ORDER BY lexical
                """,
                (match,),
            ).fetchall()
        else:
            rows = connection.execute("SELECT t.*, 0.0 lexical FROM templates t").fetchall()
    finally:
        connection.close()
    wanted_families = {item.upper() for item in families}
    wanted_types = {item.lower() for item in property_types}
    selected: list[tuple[float, dict[str, Any]]] = []
    evidence: dict[str, dict[str, Any]] | None = None
    catalog: dict[str, dict[str, Any]] | None = None
    for row in rows:
        if verified_only and row["validation_status"] != "verified_pair":
            continue
        if wanted_families and row["family"].upper() not in wanted_families:
            continue
        if wanted_types and row["property_type"].lower() not in wanted_types:
            continue
        item = json.loads(row["metadata_json"])
        if verified_only:
            validation = item.get("validation", {})
            if not isinstance(validation, dict) or validation.get("status") != "verified_pair":
                raise ValueError("property-template index and proof metadata disagree")
            # Historical indexes used verified_pair without fixture and binary
            # binding. They remain visible only through audit retrieval.
            if not is_sha256(validation.get("tamarin_binary_sha256")):
                continue
            if validation.get("evidence_file") != "validation_results.jsonl":
                raise ValueError("property-template proof evidence path is invalid")
            if catalog is None:
                catalog = _bound_catalog(index_path)
            if (item != catalog.get(str(row["template_id"]))
                    or row["family"] != item.get("family")
                    or row["property_type"] != item.get("property_type")
                    or row["name_zh"] != item.get("name_zh")
                    or row["name_en"] != item.get("name_en")
                    or row["formula_shape"] != item.get("formula_shape")):
                raise ValueError("property-template index metadata differs from the bound catalog")
            if evidence is None:
                evidence = _validation_records(index_path.parent)
            receipt = evidence.get(str(item.get("template_id")))
            if (not receipt
                    or receipt.get("tamarin_binary_sha256") != validation["tamarin_binary_sha256"]
                    or not bound_pair_evidence(item, receipt, index_path.parent)):
                raise ValueError("property-template proof evidence has drifted")
        score = -float(row["lexical"] or 0.0)
        if row["validation_status"] == "verified_pair":
            score += 5.0
        if wanted_families:
            score += 2.0
        if wanted_types:
            score += 3.0
        item["retrieval_score"] = round(score, 6)
        selected.append((score, item))
    selected.sort(key=lambda pair: (-pair[0], pair[1]["template_id"]))
    return [item for _, item in selected[: max(1, min(int(top_k), 20))]]


__all__ = [
    "SCHEMA_VERSION",
    "build_property_template_index",
    "load_property_templates",
    "retrieve_property_templates",
]
