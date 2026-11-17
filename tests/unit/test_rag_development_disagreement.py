from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.development_disagreement import analyze_development_disagreement


def _inputs():
    queries = {
        "schema_version": "sylph-tr.rag-development-queries/1.0",
        "queries": [
            {"query_id": "q1", "module": "cryptography", "text": "signer key",
             "expected_evidence_document_ids": ["key"], "source_passage_id": "p1",
             "answer_in_corpus": None,
             "label_status": "machine_proposed_pending_independent_review",
             "split": "development"},
            {"query_id": "q2", "module": "goals", "text": "no applicable card",
             "expected_evidence_document_ids": [], "source_passage_id": "p2",
             "answer_in_corpus": None, "proposed_answer_in_corpus": False,
             "label_status": "machine_proposed_pending_independent_review",
             "split": "development"},
        ],
    }
    spec = {
        "schema_version": "sylph-tr.rag-development-comparison-spec/1.0",
        "label_status": "machine_proposed_unverified",
        "query_file_sha256": canonical_sha256(queries),
        "allowed_document_ids": ["key", "other"],
        "query_count": 2,
        "top_k": 2,
        "channels": ["no_rag", "bm25", "dense", "bm25_dense_rrf"],
        "index_manifest_sha256": "a" * 64,
        "encoder_fingerprint_sha256": "b" * 64,
    }
    comparison = {
        "schema_version": "sylph-tr.rag-development-retrieval-comparison/1.0",
        "label_status": "machine_proposed_unverified",
        "answer_quality_evaluated": False,
        "run_spec_sha256": canonical_sha256(spec),
        "index_manifest_sha256": spec["index_manifest_sha256"],
        "encoder_fingerprint_sha256": spec["encoder_fingerprint_sha256"],
        "allowed_document_ids": spec["allowed_document_ids"],
        "query_count": 2,
        "queries": [
            {"query_id": "q1", "module": "cryptography", "query_sha256": canonical_sha256("signer key"),
             "source_passage_id": "p1", "proposed_answer_in_corpus": True,
             "proposed_expected_evidence_document_ids": ["key"],
             "rankings": {"no_rag": [], "bm25": ["key", "other"],
                          "dense": ["other", "key"], "bm25_dense_rrf": ["other", "key"]}},
            {"query_id": "q2", "module": "goals", "query_sha256": canonical_sha256("no applicable card"),
             "source_passage_id": "p2", "proposed_answer_in_corpus": False,
             "proposed_expected_evidence_document_ids": [],
             "rankings": {"no_rag": [], "bm25": ["other"],
                          "dense": ["other"], "bm25_dense_rrf": ["other"]}},
        ],
    }
    return spec, queries, comparison


def test_disagreement_recomputes_paired_errors_and_no_answer_from_rankings():
    spec, queries, comparison = _inputs()
    report = analyze_development_disagreement(spec, queries, comparison)
    assert report["status"] == "development_observation_not_gold"
    assert report["answerable_query_count"] == 1
    assert report["proposed_no_answer_query_count"] == 1
    assert report["overall"]["bm25"]["top1_evidence_hits"] == 1
    assert report["overall"]["dense"]["top1_evidence_hits"] == 0
    assert report["overall"]["bm25_dense_rrf"]["top1_evidence_hits"] == 0
    assert report["paired"]["bm25_only_top1_query_ids"] == ["q1"]
    assert report["no_answer_recommended_query_ids"] == ["q2"]
    assert report["triage"][0]["query_id"] == "q1"
    assert report["triage"][0]["query_text"] == "signer key"


def test_disagreement_rejects_changed_query_or_ranked_card_outside_allowed_set():
    spec, queries, comparison = _inputs()
    changed = copy.deepcopy(queries)
    changed["queries"][0]["text"] = "different text"
    with pytest.raises(ValueError, match="query file digest"):
        analyze_development_disagreement(spec, changed, comparison)
    leaked = copy.deepcopy(comparison)
    leaked["queries"][0]["rankings"]["dense"][0] = "not-allowed"
    with pytest.raises(ValueError, match="outside allowed"):
        analyze_development_disagreement(spec, queries, leaked)


def test_cli_writes_immutable_development_report(tmp_path: Path):
    spec, queries, comparison = _inputs()
    paths = {name: tmp_path / f"{name}.json" for name in
             ("spec", "queries", "comparison", "report")}
    for name, value in (("spec", spec), ("queries", queries),
                        ("comparison", comparison)):
        paths[name].write_text(json.dumps(value), encoding="utf-8")
    script = Path(__file__).resolve().parents[2] / "tools/rag/analyze_development_disagreement.py"
    argv = [sys.executable, "-B", str(script), "--spec", str(paths["spec"]),
            "--queries", str(paths["queries"]), "--comparison",
            str(paths["comparison"]), "--report", str(paths["report"])]
    first = subprocess.run(argv, text=True, capture_output=True, check=False)
    assert first.returncode == 0, first.stderr
    report = json.loads(paths["report"].read_text(encoding="utf-8"))
    assert report["status"] == "development_observation_not_gold"
    second = subprocess.run(argv, text=True, capture_output=True, check=False)
    assert second.returncode == 2
    assert "already exists" in second.stderr
