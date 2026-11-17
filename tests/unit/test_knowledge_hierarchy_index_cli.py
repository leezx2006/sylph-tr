"""Real CLI contracts using test vectors and actual source-bound card metadata."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from unit._knowledge_hierarchy_fixture import ROOT, LEDGER, write
from unit.test_knowledge_hierarchy_index import development, build, CACHE
from unit.test_knowledge_hierarchy_routing import config as routing_config


@pytest.fixture
def cli_case(development, tmp_path):
    snapshot, hierarchy, value = development
    route = routing_config()
    catalog_path = tmp_path / "catalog.json"
    hierarchy_path = tmp_path / "hierarchy.json"
    route_path = tmp_path / "routing.json"
    write(catalog_path, snapshot.catalog)
    write(hierarchy_path, value)
    write(route_path, route)
    index_path = tmp_path / "bound"
    manifest = build(index_path, snapshot, hierarchy, route)
    common = ["--namespace", "development", "--catalog", str(catalog_path),
        "--source-ledger", str(LEDGER), "--expected-source-ledger-sha256", snapshot.source_ledger_sha256,
        "--model-cache", str(CACHE), "--knowledge-hierarchy", str(hierarchy_path),
        "--expected-knowledge-hierarchy-sha256", hierarchy.hierarchy_sha256,
        "--hierarchy-routing", str(route_path), "--expected-hierarchy-routing-sha256", canonical_sha256(route)]
    checked = common + ["--index-dir", str(index_path), "--expected-index-manifest-sha256", canonical_sha256(manifest),
        "--expected-encoder-fingerprint-sha256", canonical_sha256(manifest["binding"]["encoder_fingerprint"])]
    return snapshot, hierarchy, common, checked, tmp_path


def run(tool, arguments):
    return subprocess.run([sys.executable, str(ROOT / "tools/rag" / tool), *arguments], cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONIOENCODING": "utf-8", "HF_HUB_OFFLINE": "1"},
        capture_output=True, text=True, encoding="utf-8", timeout=90)


def test_actual_validate_cli_accepts_bound_index_with_independent_class_and_route_pins(cli_case):
    snapshot, hierarchy, _, checked, _ = cli_case
    result = run("validate_reviewed_card_index.py", checked)
    assert result.returncode == 0, result.stderr
    value = json.loads(result.stdout)
    assert value["allowed_document_ids"] == [c["document_id"] for c in snapshot.documents]
    assert value["knowledge_hierarchy_sha256"] == hierarchy.hierarchy_sha256


@pytest.mark.parametrize("module,phase,expected", [
    ("initial_trust", "initial", "knowledge-jws-key-trust"),
    ("state_and_threat", "repair", "knowledge-tamarin-state-resources")])
def test_actual_query_cli_filters_phase_and_module_before_dense_search(cli_case, module, phase, expected):
    _, _, _, checked, _ = cli_case
    result = run("query_reviewed_card_index.py", checked + ["--query", "signature key trust state consume replay",
        "--min-score", "-1", "--module-id", module, "--phase", phase])
    assert result.returncode == 0, result.stderr
    value = json.loads(result.stdout)
    assert value["allowed_document_count"] == 1
    assert [hit["document_id"] for hit in value["hits"]] == [expected]
    assert value["hierarchy_route"]["query_modules"] == {"query": [module]}
    assert value["hierarchy_route"]["phase"] == phase


@pytest.mark.parametrize("missing", ["--knowledge-hierarchy", "--expected-knowledge-hierarchy-sha256",
    "--hierarchy-routing", "--expected-hierarchy-routing-sha256"])
def test_build_cli_rejects_incomplete_hierarchy_before_model_or_publication(cli_case, missing):
    _, _, common, _, folder = cli_case
    args = list(common)
    position = args.index(missing)
    del args[position:position + 2]
    args[args.index("--model-cache") + 1] = str(folder / "missing-model-must-not-be-used")
    output = folder / "rejected"
    result = run("build_reviewed_card_index.py", args + ["--output-dir", str(output)])
    assert result.returncode == 2
    assert "card index build rejected: hierarchy" in result.stderr
    assert not output.exists()


@pytest.mark.parametrize("control", ["wrong_pin", "revoked", "forbidden_source"])
def test_validate_cli_rejects_stale_or_forbidden_classification(cli_case, control):
    snapshot, hierarchy, _, checked, _ = cli_case
    args = list(checked)
    if control == "wrong_pin":
        args[args.index("--expected-knowledge-hierarchy-sha256") + 1] = "0" * 64
    elif control == "revoked":
        args += ["--revoked-hierarchy-sha256", hierarchy.hierarchy_sha256]
    else:
        # Source ledger IDs are distinct from legacy card citation URLs.
        args += ["--forbidden-source-id", "rfc7515"]
    result = run("validate_reviewed_card_index.py", args)
    assert result.returncode == 2
    assert "card index validation rejected: hierarchy" in result.stderr


@pytest.mark.parametrize("missing", ["--module-id", "--phase"])
def test_query_cli_requires_explicit_phase_and_modules_for_hierarchical_index(cli_case, missing):
    _, _, _, checked, _ = cli_case
    options = ["--query", "signature key trust", "--module-id", "initial_trust", "--phase", "initial"]
    position = options.index(missing)
    del options[position:position + 2]
    result = run("query_reviewed_card_index.py", checked + options)
    assert result.returncode == 2
    assert "card index query rejected: hierarchy.query" in result.stderr


def test_actual_recovery_cli_revalidates_current_classification_and_preserves_source_bytes(cli_case):
    _, hierarchy, _, checked, folder = cli_case
    result = run("recover_development_card_index.py", checked + ["--output-dir", str(folder / "recovered")])
    assert result.returncode == 0, result.stderr
    value = json.loads(result.stdout)
    assert value["knowledge_hierarchy_sha256"] == hierarchy.hierarchy_sha256
    for name in ("manifest.json", "vectors.faiss", "metadata.sqlite3"):
        assert (folder / "bound" / name).read_bytes() == (folder / "recovered" / name).read_bytes()
