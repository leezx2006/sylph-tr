"""A public RAG release requires host-pinned review and exact document lineage."""
from copy import deepcopy
import importlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from unit.test_rfc_rag_development_catalog import catalog


def api():
    name = "sylph_tr.rag.knowledge_release"
    assert importlib.util.find_spec(name), "reviewed public release loader is missing"
    return importlib.import_module(name)


def candidate():
    development = catalog()
    documents = deepcopy(development["documents"][:2])
    for row in documents:
        row["knowledge"]["provenance"]["interpretation_status"] = "independently_reviewed"
    manifest = deepcopy(development["manifest"])
    manifest["documents"] = [
        {"document_id": row["document_id"], "kind": "protocol_unit",
         "family_ids": [row["family_id"]], "source_ids": row["source_ids"],
         "content_sha256": canonical_sha256(row), "derived_from": []}
        for row in documents
    ]
    reviews = [
        {"document_id": row["document_id"], "content_sha256": canonical_sha256(row),
         "source_ids": row["source_ids"], "author_id": "author-one",
         "reviewer_id": "reviewer-two", "source_fidelity": "accepted",
         "modeling_applicability": "accepted", "review_notes": "Synthetic review record for contract tests."}
        for row in documents
    ]
    body = {"schema_version": "sylph-tr.reviewed-public-release/1.0",
            "release_id": "synthetic-test-release", "status": "active",
            "documents": documents, "reviews": reviews, "manifest": manifest}
    return {**body, "release_sha256": canonical_sha256(body)}


def test_pinned_release_loads_exact_reviewed_cards_and_policy(tmp_path):
    release = candidate()
    path = tmp_path / "release.json"
    path.write_text(json.dumps(release, ensure_ascii=False), encoding="utf8")
    loaded = api().load_reviewed_public_release(path, expected_release_sha256=release["release_sha256"])
    assert loaded.release_sha256 == release["release_sha256"]
    assert loaded.documents == release["documents"]
    assert loaded.manifest == release["manifest"]
    assert loaded.review_count == len(release["documents"])
    from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy, filter_public_documents
    policy = resolve_benchmark_rag_policy("totp-development", host_manifest=loaded.manifest)
    safe, blocked = filter_public_documents(loaded.documents, policy)
    assert len(safe) == 2 and blocked == []


def test_development_snapshot_cannot_be_loaded_as_reviewed_release(tmp_path):
    development = catalog()
    path = tmp_path / "development.json"
    path.write_text(json.dumps(development, ensure_ascii=False), encoding="utf8")
    with pytest.raises(ValueError, match="schema|release"):
        api().load_reviewed_public_release(path, expected_release_sha256=development["snapshot_sha256"])


@pytest.mark.parametrize("change", ["document", "manifest", "review", "pending", "self_review", "revoked", "missing_review"])
def test_rehashed_release_cannot_hide_stale_or_unreviewed_content(tmp_path, change):
    release = candidate()
    if change == "document":
        release["documents"][0]["knowledge"]["reference_fragment"] += " altered"
    elif change == "manifest":
        release["manifest"]["documents"][0]["content_sha256"] = "0" * 64
    elif change == "review":
        release["reviews"][0]["content_sha256"] = "0" * 64
    elif change == "pending":
        release["documents"][0]["knowledge"]["provenance"]["interpretation_status"] = "analyst_development_pending_independent_review"
    elif change == "self_review":
        release["reviews"][0]["reviewer_id"] = release["reviews"][0]["author_id"]
    elif change == "revoked":
        release["status"] = "revoked"
    else:
        release["reviews"].pop()
    release["release_sha256"] = canonical_sha256({k: v for k, v in release.items() if k != "release_sha256"})
    path = tmp_path / "bad-release.json"
    path.write_text(json.dumps(release, ensure_ascii=False), encoding="utf8")
    with pytest.raises(ValueError):
        api().load_reviewed_public_release(path, expected_release_sha256=release["release_sha256"])


def test_pinned_digest_detects_post_publication_rewrite(tmp_path):
    release = candidate()
    original = release["release_sha256"]
    release["release_id"] = "same-content-different-publication"
    release["release_sha256"] = canonical_sha256({k: v for k, v in release.items() if k != "release_sha256"})
    path = tmp_path / "rewritten.json"
    path.write_text(json.dumps(release, ensure_ascii=False), encoding="utf8")
    with pytest.raises(ValueError, match="pinned|digest|hash"):
        api().load_reviewed_public_release(path, expected_release_sha256=original)


def test_abc_cli_uses_one_pinned_release_for_all_arms(tmp_path):
    from unit.test_layer1_rag_comparison import inputs
    release = candidate()
    release_path = tmp_path / "release.json"
    release_path.write_text(json.dumps(release, ensure_ascii=False), encoding="utf8")
    args = inputs()
    spec = {key: args[key] for key in ("case_id", "model_input", "model_config", "budget", "audit")}
    spec.update(public_release={"path": str(release_path),
                                "expected_release_sha256": release["release_sha256"]},
                task_id="totp-development")
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec, ensure_ascii=False), encoding="utf8")
    output = tmp_path / "run"
    script = Path(__file__).resolve().parents[2] / "tools/evaluation/prepare_layer1_rag_comparison.py"
    result = subprocess.run([sys.executable, str(script), "--spec", str(spec_path), "--output", str(output)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    comparison = json.loads((output / "comparison.json").read_text(encoding="utf8"))
    binding = json.loads((output / "release-binding.json").read_text(encoding="utf8"))
    assert binding["release_sha256"] == release["release_sha256"]
    assert binding["catalog_sha256"] == canonical_sha256(release["documents"])
    assert binding["comparison_sha256"] == comparison["comparison_sha256"]
    assert comparison["configured_catalog_sha256"] == binding["catalog_sha256"]
    assert all(record["retrieval"]["binding"]["layer1_query_strategy"] == arm
               for arm, record in comparison["arms"].items())


def test_abc_cli_rejects_rewritten_release_before_creating_run(tmp_path):
    from unit.test_layer1_rag_comparison import inputs
    release = candidate()
    pin = release["release_sha256"]
    release["documents"][0]["semantic_intent"] += " rewritten"
    release["release_sha256"] = canonical_sha256({k: v for k, v in release.items()
                                                  if k != "release_sha256"})
    release_path = tmp_path / "release.json"
    release_path.write_text(json.dumps(release, ensure_ascii=False), encoding="utf8")
    args = inputs()
    spec = {key: args[key] for key in ("case_id", "model_input", "model_config", "budget", "audit")}
    spec.update(public_release={"path": str(release_path), "expected_release_sha256": pin},
                task_id="totp-development")
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec, ensure_ascii=False), encoding="utf8")
    output = tmp_path / "run"
    script = Path(__file__).resolve().parents[2] / "tools/evaluation/prepare_layer1_rag_comparison.py"
    result = subprocess.run([sys.executable, str(script), "--spec", str(spec_path), "--output", str(output)],
                            capture_output=True, text=True)
    assert result.returncode != 0
    assert "pinned_digest" in result.stderr
    assert not output.exists()
