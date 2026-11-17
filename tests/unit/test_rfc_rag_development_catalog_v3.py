"""Revised public-card sources stay pending and preserve frozen development data."""

import importlib.util
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/evaluation/prepare_rfc_rag_development_catalog_v3.py"
OLD = ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v2.json"
NEW = ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v3.json"


def test_v3_sources_are_narrowly_corrected_without_public_release():
    spec = importlib.util.spec_from_file_location("rfc_rag_catalog_v3", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    old_bytes = OLD.read_bytes()
    old = json.loads(old_bytes)
    current = module.build_snapshot(ROOT)
    assert OLD.read_bytes() == old_bytes
    assert current["schema_version"] == "sylph-tr.rfc-rag-development-snapshot/3.0"
    assert current["previous_snapshot_sha256"] == old["snapshot_sha256"]
    assert current["reviewed_public_snapshot"] is False
    assert current["runtime_admission_granted"] is False
    assert current["model_calls"] == current["prover_calls"] == 0
    assert current["snapshot_sha256"] == canonical_sha256({
        key: value for key, value in current.items() if key != "snapshot_sha256"})
    cards = {row["document_id"]: row for row in current["documents"]}
    assert set(cards) == {row["document_id"] for row in old["documents"]}
    assert "https://www.rfc-editor.org/rfc/rfc7515.html#section-10.3" in cards[
        "knowledge-jws-key-trust"]["source_ids"]
    assert "access-token binding" not in " ".join(cards["knowledge-jws-key-trust"][
        "knowledge"]["negative_conditions"])
    assert cards["knowledge-tamarin-state-resources"]["knowledge"]["provenance"][
        "interpretation_status"] == "analyst_development_pending_independent_review"
    assert set(cards["knowledge-hotp-attempt-window"]["source_ids"]) == {
        "https://www.rfc-editor.org/rfc/rfc4226.html#section-7.2",
        "https://www.rfc-editor.org/rfc/rfc4226.html#section-7.3",
        "https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2",
    }
    assert current == json.loads(NEW.read_text(encoding="utf8"))


def test_v3_offline_preview_binds_updated_catalog_without_generation_admission():
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_catalog_v3_preview", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    preview = module.build_preview(ROOT, catalog_name=NEW.name, candidate_revision="v12",
                                   query_revision="1.7", query_analysis_revision="1.1")
    previous = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v13.json")
                          .read_text(encoding="utf8"))
    catalog = json.loads(NEW.read_text(encoding="utf8"))
    assert preview["schema_version"] == "sylph-tr.rfc-rag-abc-preview/14.0"
    assert preview["previous_preview_sha256"] == previous["preview_sha256"]
    assert preview["catalog_snapshot_sha256"] == catalog["snapshot_sha256"]
    assert preview["parent_catalog_snapshot_sha256"] == catalog["previous_snapshot_sha256"]
    assert preview["model_calls"] == preview["prover_calls"] == 0
    assert preview["runtime_admission_granted"] is False
    assert preview["normal_generation_eligible"] is False
    for case in preview["cases"].values():
        for arm in case["arms"].values():
            assert arm["omitted_fact_ids"] == arm["omitted_relation_ids"] == []
    assert preview == json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v14.json")
                                 .read_text(encoding="utf8"))
