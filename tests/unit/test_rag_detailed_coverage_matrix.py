from __future__ import annotations

import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_schema import FIELDS, MODULE_BUCKETS


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "output/rag-build-implementation-20260928"


def test_detailed_matrix_maps_each_candidate_to_real_six_module_fields_and_probes():
    catalog = json.loads((ROOT / "knowledge_base/rag_cards/development/candidate-29.json").read_text(encoding="utf-8"))
    matrix = json.loads((OUT / "coverage-matrix-detailed-candidate-29.json").read_text(encoding="utf-8"))
    queries = json.loads((OUT / "evaluation/development-54-queries.json").read_text(encoding="utf-8"))["queries"]
    qids = {row["query_id"] for row in queries}
    by_id = {row["document_id"]: row for row in catalog["documents"]}
    assert matrix["catalog_sha256"] == canonical_sha256(catalog)
    assert len(matrix["rows"]) == len(by_id) == 29
    for row in matrix["rows"]:
        card = by_id[row["document_id"]]
        assert row["task_need"] == card["semantic_intent"]
        assert set(row["module_field_refs"]) == set(card["development_module_mapping"])
        assert row["source_passage_ids"] == card["knowledge"]["provenance"]["source_passage_ids"]
        assert row["positive_case"] and row["negative_case"]
        assert set(row["probe_query_ids"]) <= qids
        assert row["review_status"] == "pending_independent_review"
        for module, refs in row["module_field_refs"].items():
            allowed_kinds = {kind for kinds in MODULE_BUCKETS[module].values() for kind in kinds}
            assert refs
            for ref in refs:
                kind, field = ref.split(".", 1)
                assert kind in allowed_kinds
                assert field in FIELDS[kind]
