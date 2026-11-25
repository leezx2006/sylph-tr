"""Classify frozen model-catalog entries by their indexed top-level constructs."""
import argparse
import csv
import hashlib
import json
import sqlite3
from collections import Counter
from itertools import combinations
from pathlib import Path


KINDS = ("rule", "functions", "equations")
CATALOG_SHA256 = "d1d3c66552ad7546077449bdbf52525ac614d2144b05e59d87f021daf52aca56"
V9_SHA256 = "2544957707c3c11b7ed631cb3751df2afe4d277509b308f426c974bf8b8e3182"
V9_COUNTS = {"rule": 55, "functions": 1, "equations": 1}


def sha256(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def classify(catalog):
    if sha256(catalog) != CATALOG_SHA256:
        raise ValueError("Expected the model_catalog.sqlite3 used by the ablation")
    rows = []
    with sqlite3.connect(catalog.resolve().as_uri() + "?mode=ro", uri=True) as db:
        for mid, meta in db.execute("SELECT model_id, metadata_json FROM models ORDER BY model_id"):
            model = json.loads(meta)
            structure = model["structure"]
            counts = {k: structure["top_level_kinds"].get(k, 0) for k in KINDS}
            assert all(type(value) is int and value >= 0 for value in counts.values())
            assert counts["rule"] == structure["rule_count"]
            assert counts["equations"] == structure["equation_section_count"]
            assert mid == model["model_id"]
            present = [k for k in KINDS if counts[k]]
            rows.append({
                "model_id": mid,
                "theory_name": model["theory_name"],
                "source_path": model["source_path"],
                "source_sha256": model["source_sha256"],
                "artifact_class": structure["artifact_class"],
                **{f"has_{k}": int(counts[k] > 0) for k in KINDS},
                "indexed_rule_headers": counts["rule"],
                "indexed_functions_sections": counts["functions"],
                "indexed_equations_sections": counts["equations"],
                "indexed_combination": "+".join(present) or "none_recorded",
            })
        fts_ids = {r[0] for r in db.execute("SELECT model_id FROM models_fts")}
    assert len(rows) == len(fts_ids) == len({r["source_sha256"] for r in rows}) == 2658
    assert {r["model_id"] for r in rows} == fts_ids
    return rows


def verify_v9(cards):
    if sha256(cards) != V9_SHA256:
        raise ValueError("Expected the original v9 57-card catalog")
    entries = json.loads(cards.read_bytes())
    observed = Counter(entry["knowledge"]["reference_fragment"].lstrip().split()[0].rstrip(":")
                       for entry in entries)
    assert len({entry["document_id"] for entry in entries}) == 57
    assert observed == V9_COUNTS


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=Path("knowledge_base/active/model_catalog.sqlite3"))
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--verify-v9", type=Path, help="Optionally verify the historical card counts")
    args = parser.parse_args()
    if args.verify_v9:
        verify_v9(args.verify_v9)
    rows = classify(args.catalog)
    groups = Counter(row["indexed_combination"] for row in rows)
    bins = ["+".join(parts) or "none_recorded" for n in range(4) for parts in combinations(KINDS, n)]
    assert sum(groups[g] for g in bins) == len(rows)
    totals = {k: sum(row[f"has_{k}"] for row in rows) for k in KINDS}
    assert all(sum(groups[g] for g in bins if k in g.split("+")) == totals[k] for k in KINDS)
    args.output.mkdir(parents=True, exist_ok=True)
    table = args.output / "models.csv"
    with table.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    result = {
        "source": "knowledge_base/active/model_catalog.sqlite3",
        "catalog_sha256": CATALOG_SHA256,
        "unit": "unique model-catalog record",
        "models": len(rows),
        "indexed_presence": totals,
        "exclusive_combinations": {g: groups[g] for g in bins},
        "no_recorded_kind_by_artifact_class": dict(Counter(
            r["artifact_class"] for r in rows if r["indexed_combination"] == "none_recorded")),
        "indexed_occurrences": {key: sum(row[key] for row in rows) for key in (
            "indexed_rule_headers", "indexed_functions_sections", "indexed_equations_sections")},
        "historical_v9_first_construct_per_card": {
            "catalog_sha256": V9_SHA256, "cards": 57, "counts": V9_COUNTS},
        "models_csv_sha256": sha256(table),
    }
    (args.output / "summary.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf8")


if __name__ == "__main__":
    main()
