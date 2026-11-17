"""Actual H1 commands must validate sources, reject bad inputs and preserve output."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from unit._knowledge_hierarchy_fixture import CATALOG, DRAFT, LEDGER, ROOT, development_inputs, write


def command(script, *arguments):
    path = ROOT / "tools/rag" / script
    assert path.is_file(), f"hierarchy CLI missing: {script}"
    return subprocess.run([sys.executable, str(path), *map(str, arguments)],
                          cwd=ROOT, capture_output=True, text=True, encoding="utf-8")


@pytest.mark.parametrize("script", ["validate_knowledge_hierarchy.py", "migrate_knowledge_hierarchy.py"])
def test_hierarchy_help_is_a_real_command(script):
    result = command(script, "--help")
    assert result.returncode == 0 and "--source-ledger" in result.stdout


@pytest.mark.parametrize("mutation", [None, "pin", "cycle", "formal", "source"])
def test_hierarchy_validation_cli_returns_count_or_explicit_failure(tmp_path, mutation):
    _snapshot, value = development_inputs()
    if mutation == "cycle":
        for a,b in ((0,1),(1,0)):
            value["entries"][a]["relations"] = [{"kind": "uses_concept",
                "target_document_id": value["entries"][b]["document_id"],
                "review_status": "pending_independent_review", "executable_dependency": False}]
    path = tmp_path / "hierarchy.json"
    write(path, value)
    args = ["--namespace", "formal" if mutation == "formal" else "development",
        "--hierarchy", path, "--expected-hierarchy-sha256",
        "0"*64 if mutation == "pin" else canonical_sha256(value),
        "--catalog", CATALOG, "--source-ledger", LEDGER]
    if mutation == "source": args += ["--forbidden-source-id", "rfc9449"]
    result = command("validate_knowledge_hierarchy.py", *args)
    if mutation is None:
        assert result.returncode == 0, result.stderr
        body = json.loads(result.stdout)
        assert body["layer_counts"] == {"K1": 9, "K2": 32, "K3": 12, "K4": 0}
        assert body["formal_admission"] is False
    else:
        assert result.returncode == 2 and "rejected" in result.stderr


def test_explicit_draft_migration_cli_is_repeat_safe_and_never_grants_formal_admission(tmp_path):
    output = tmp_path / "migrated.json"
    args = ["--draft", DRAFT, "--output", output, "--catalog", CATALOG, "--source-ledger", LEDGER]
    result = command("migrate_knowledge_hierarchy.py", *args)
    assert result.returncode == 0, result.stderr
    before = output.read_bytes()
    body = json.loads(before)
    assert body["schema_version"] == "sylph-tr.knowledge-hierarchy/1.0"
    assert body["classification_status"] == "pending_independent_review"
    assert body["release_sha256"] is None
    repeated = command("migrate_knowledge_hierarchy.py", *args)
    assert repeated.returncode == 2 and "rejected" in repeated.stderr
    assert output.read_bytes() == before

