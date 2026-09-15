"""Validated security-property template retrieval for Tamarin generation."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Iterable, Sequence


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
    for row in rows:
        if verified_only and row["validation_status"] != "verified_pair":
            continue
        if wanted_families and row["family"].upper() not in wanted_families:
            continue
        if wanted_types and row["property_type"].lower() not in wanted_types:
            continue
        item = json.loads(row["metadata_json"])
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
