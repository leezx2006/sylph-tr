"""The real review exporter must carry current, explicitly undecided source rights."""

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.release_switch import _validate_source_rights


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "output/rag-build-implementation-20260928"
CLI = ROOT / "tools/rag/build_independent_review_packet.py"
CURRENT_INPUTS = {
    "catalog": ROOT / "knowledge_base/rag_cards/development/candidate-56-event-message-source-conditions-v1-20261002.json",
    "source-ledger": ROOT / "knowledge_base/rag_sources/source_ledger_candidate-56-local-cases-20261001.json",
    "claim-proposals": OUT / "review-machine-proposals-candidate-56-event-message-source-conditions-v1-20261002.json",
    "queries": OUT / "evaluation/development-144-local-repair-case-queries-20261001.json",
    "query-dossier": OUT / "evaluation/development-144-query-dossier-event-message-source-conditions-v1-20261002.json",
}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def export(path, inputs):
    return subprocess.run(
        [sys.executable, str(CLI), "--output-dir", str(path),
         *[arg for key, value in inputs.items() for arg in (f"--{key}", str(value))]],
        cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT / "src"),
                       "PYTHONIOENCODING": "utf-8", "HF_HUB_OFFLINE": "1"},
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )


@pytest.fixture(scope="module", params=["default-53", "current-56"])
def exported(request, tmp_path_factory):
    inputs = {} if request.param == "default-53" else CURRENT_INPUTS
    ledger_path = inputs.get("source-ledger", ROOT / "knowledge_base/rag_sources/source_ledger_candidate-53.json")
    target = tmp_path_factory.mktemp("来源审核") / request.param
    result = export(target, inputs)
    assert result.returncode == 0, result.stderr
    return target, inputs, ledger_path


def test_export_includes_a_complete_blank_rights_review_pinned_in_its_manifest(exported):
    target, _, ledger_path = exported
    path = target / "source-rights-review-template.json"
    assert path.is_file(), "source review export omitted the source-rights worksheet"
    value = read(path)
    ledger = read(ledger_path)
    assert value["source_ledger_sha256"] == canonical_sha256(ledger)
    assert value["source_ledger_sha256"] == read(target / "review-packet.json")["source_ledger_sha256"]
    assert value["author_id"] == value["reviewer_id"] == ""
    assert len(value["sources"]) == len(ledger["sources"])
    sources = {row["source_id"]: row for row in ledger["sources"]}
    assert set(sources) == {row["source_id"] for row in value["sources"]}
    for row in value["sources"]:
        source = sources[row["source_id"]]
        assert all(row[key] == source[key] for key in ("raw_sha256", "license", "redistribution"))
        assert row["basis_url"] == source["url"]
        assert row["decision"] == "unassessed"
        assert row["notice_locator"] == row["review_notes"] == ""
    manifest = read(target / "manifest.json")
    assert manifest["files_sha256"][path.name] == hashlib.sha256(path.read_bytes()).hexdigest()


def test_exported_template_is_consumable_by_the_existing_gate_only_after_explicit_decisions(exported, tmp_path):
    target, _, ledger_path = exported
    path = target / "source-rights-review-template.json"
    assert path.is_file(), "the existing rights gate needs a current template"
    config = {"source_ledger_path": str(ledger_path),
              "expected_source_ledger_sha256": canonical_sha256(read(ledger_path))}
    with pytest.raises(ValueError, match="pinned ledger or use scope"):
        _validate_source_rights(path, config)
    # Synthetic contract exercise only; these identities are not real reviewers.
    value = deepcopy(read(path))
    value.update(author_id="synthetic-export-author", reviewer_id="synthetic-export-reviewer")
    filled = tmp_path / "synthetic-rights-only.json"
    filled.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(ValueError, match="unassessed"):
        _validate_source_rights(filled, config)
    for row in value["sources"]:
        row.update(decision="accepted_for_local_runtime",
                   notice_locator="Synthetic notice for contract testing only",
                   review_notes="Synthetic test data, not a source-rights judgment.")
    filled.write_text(json.dumps(value), encoding="utf-8")
    _validate_source_rights(filled, config)


def test_export_never_overwrites_prior_reviewer_material(exported):
    target, inputs, _ = exported
    before = {p.relative_to(target): p.read_bytes() for p in target.rglob("*") if p.is_file()}
    result = export(target, inputs)
    assert result.returncode == 2
    assert "already exists" in result.stderr
    assert {p.relative_to(target): p.read_bytes() for p in target.rglob("*") if p.is_file()} == before


def test_changed_source_bytes_are_rejected_before_any_review_export(tmp_path):
    ledger = read(CURRENT_INPUTS["source-ledger"])
    ledger["sources"][0]["raw_sha256"] = "0" * 64
    ledger_path = tmp_path / "changed-source-ledger.json"
    ledger_path.write_text(json.dumps(ledger), encoding="utf-8")
    target = tmp_path / "rejected"
    result = export(target, {**CURRENT_INPUTS, "source-ledger": ledger_path})
    assert result.returncode == 2
    assert "failed verification" in result.stderr
    assert not target.exists()
