"""Current offline behavior without inventing unavailable historical releases."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from tools.testing import check_historical_resources as resources
from tools.testing import run_test_group


ROOT = Path(__file__).resolve().parents[2]


def _contract(path="archive/missing.json", **changes):
    return {"schema_version": "sylph-tr.historical-test-resources/1.0", "group": "historical-resources",
        "entries": [{"id": "unit-synthetic", "version": "unit-only/1", "basis": "explicit unit fixture, not historical data",
            "modules": ["tests.synthetic.archive"], "resources": [{"path": path, "kind": "file", "visibility": "public", **changes}]}]}


def test_missing_historical_input_is_blocking_with_version_and_exact_path(tmp_path):
    report = resources.verify_resources(tmp_path, contract=_contract())
    assert report["ready"] is False
    assert report["blocking"][0]["path"] == "archive/missing.json"
    assert report["blocking"][0]["version"] == "unit-only/1"
    assert report["private_bytes_read"] is False
    assert report["downloads"] == report["model_calls"] == report["proof_calls"] == 0
    assert list(tmp_path.iterdir()) == []


def test_empty_archive_group_cannot_claim_success(tmp_path):
    contract = _contract()
    contract["entries"] = []
    with pytest.raises(ValueError, match="empty"):
        resources.verify_resources(tmp_path, contract=contract)


@pytest.mark.parametrize("path", ["../outside.json", str(ROOT / "pyproject.toml")])
def test_historical_contract_cannot_escape_its_root(tmp_path, path):
    with pytest.raises(ValueError, match="escapes"):
        resources.verify_resources(tmp_path, contract=_contract(path))


@pytest.mark.parametrize("visibility", ["private", "evaluation_only"])
@pytest.mark.parametrize("empty", [False, True])
def test_private_resources_are_not_opened_during_preflight(tmp_path, monkeypatch, visibility, empty):
    path = tmp_path / "private.json"
    path.write_text("" if empty else "unit-only sentinel")
    original = Path.read_bytes
    monkeypatch.setattr(Path, "read_bytes", lambda p: pytest.fail("preflight must not read oracle bytes") if p == path else original(p))
    report = resources.verify_resources(tmp_path, contract=_contract("private.json", visibility=visibility, sha256="0" * 64))
    assert report["ready"]
    assert "no_private_bytes_read" in report["resources"][0]["hash_check"]
    assert report["resources"][0]["verification_scope"] == "file_existence_metadata_only"
    assert report["resources"][0]["integrity_verified"] is False


@pytest.mark.parametrize("pinned", [False, True])
def test_empty_public_file_blocks_before_pytest_even_without_a_hash(tmp_path, pinned):
    import hashlib
    (tmp_path / "public.json").write_bytes(b"")
    descriptor = {"sha256": hashlib.sha256(b"").hexdigest()} if pinned else {}
    report = resources.verify_resources(tmp_path, contract=_contract("public.json", **descriptor))
    assert report["ready"] is False
    assert len(report["blocking"]) == 1
    assert report["blocking"][0]["reason"] == "empty_public_file"
    assert report["blocking"][0]["size_bytes"] == 0
    assert report["blocking"][0]["integrity_verified"] is False


def test_nonempty_unpinned_public_file_does_not_claim_integrity_or_origin(tmp_path):
    (tmp_path / "public.json").write_text("explicit unit-only bytes")
    report = resources.verify_resources(tmp_path, contract=_contract("public.json"))
    assert report["ready"] is True
    row = report["resources"][0]
    assert row["verification_scope"] == "public_file_size_metadata_only"
    assert row["size_bytes"] > 0
    assert row["integrity_verified"] is False
    assert row["hash_check"] == "not_pinned; content_and_origin_not_authenticated"


@pytest.mark.parametrize("visibility", ["public", "private", "evaluation_only"])
def test_directory_readiness_counts_metadata_without_claiming_content_validation(tmp_path, monkeypatch, visibility):
    directory = tmp_path / "unit-directory"
    directory.mkdir()
    (directory / "not-validated-empty-file").write_bytes(b"")
    monkeypatch.setattr(Path, "read_bytes", lambda path: pytest.fail("ordinary directory preflight must not read member content"))
    report = resources.verify_resources(tmp_path, contract=_contract("unit-directory", kind="directory", visibility=visibility, min_files=1))
    assert report["ready"] is True
    row = report["resources"][0]
    assert row["file_count"] == 1
    assert row["verification_scope"] == "directory_file_count_metadata_only"
    assert row["integrity_verified"] is False
    assert report["private_bytes_read"] is False


@pytest.mark.parametrize("visibility", ["private", "evaluation_only"])
def test_snapshot_verification_cannot_read_nonpublic_resources(tmp_path, monkeypatch, visibility):
    monkeypatch.setattr(Path, "read_bytes", lambda path: pytest.fail("private snapshot bytes must never be hashed"))
    with pytest.raises(ValueError, match="public visibility"):
        resources.verify_resources(tmp_path, contract=_contract("private-snapshot", kind="crypform_snapshot", visibility=visibility, min_files=1))


def test_archive_runner_refuses_before_pytest_when_resource_missing(monkeypatch):
    monkeypatch.setattr(run_test_group, "check_manifest", lambda: None)
    monkeypatch.setitem(run_test_group.GROUPS, "historical-resources", ("tests.synthetic.archive",))
    monkeypatch.setattr(resources, "verify_resources", lambda: {"modules": ["tests.synthetic.archive"], "ready": False, "blocking": [{"path": "missing"}]})
    monkeypatch.setattr(run_test_group.subprocess, "run", lambda *a, **k: pytest.fail("missing frozen inputs must not become an empty successful pytest run"))
    assert run_test_group.run_group("historical-resources") == 2


def _script(relative, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _public_novel(runner):
    return {"schema_version": runner.PUBLIC_SCHEMA, "tasks": [
        {"task_id": f"unit-{i}", "protocol_family": f"unit-family-{i}", "protocol_id": f"Unit{i}",
         "natural_language": "Synthetic public unit input; no historical score is claimed."} for i in range(2)]}


def test_current_novel_planner_freezes_budget_and_denies_early_oracle_join(tmp_path):
    runner = _script("tools/evaluation/run_semantic_action_novel_blind.py", "current_novel_unit")
    public = _public_novel(runner)
    source = tmp_path / "unit-public.json"
    source.write_text(json.dumps(public))
    loaded = runner.load_public_experiment(source)
    assert runner._contains_forbidden_oracle_key(loaded) is False
    output = tmp_path / "output"
    budget = {"cell_timeout_seconds": 60, "model_timeout_seconds": 10, "proof_timeout_seconds": 5}
    plan = runner._load_or_create_plan(loaded, output, "executable_operator", budget)
    assert plan["execution_budget"] == budget
    assert plan["oracle_loaded_during_generation"] is False
    runner._state(plan, output)
    with pytest.raises(RuntimeError, match="before every output is frozen"):
        runner._validated_frozen_rows(output, plan)
    with pytest.raises(RuntimeError, match="immutable"):
        runner._load_or_create_plan(loaded, output, "executable_operator", {**budget, "proof_timeout_seconds": 6})


def test_retired_v3_public_planner_is_deterministic_without_oracle_or_execution(tmp_path, monkeypatch):
    import sys
    runner = _script("tools/evaluation/run_semantic_v3_blind_ablation.py", "current_v3_public_unit")
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    split = tmp_path / "knowledge_base/semantic_sketches-v3/blind-splits.json"
    split.parent.mkdir(parents=True)
    tasks = [{"task_id": f"unit-task-{i}", "target_family_id": f"unit-family-{i}",
        "target_pilot_id": f"unit-pilot-{i}", "excluded_rag_family_ids": [f"unit-family-{i}"]} for i in range(15)]
    split.write_text(json.dumps({"leave_one_family_out_tasks": tasks}))
    original = runner._read
    reads = []
    def read(path):
        assert path.name != "blind-oracle.json", "planner must never read hidden oracle"
        reads.append(path)
        return original(path)
    monkeypatch.setattr(runner, "_read", read)
    output = tmp_path / "planned-unit-only"
    monkeypatch.setattr(sys, "argv", ["unit-planner", "--output", str(output)])
    assert runner.main() == 0
    frozen = (output / "experiment-plan.json").read_bytes()
    plan = json.loads(frozen)
    assert plan["run_count"] == 75
    assert plan["oracle_loaded_during_generation"] is False
    assert {row["arm"] for row in plan["runs"]} == {"A", "B", "C", "D", "E"}
    assert runner.main() == 0
    assert (output / "experiment-plan.json").read_bytes() == frozen
    assert all(path.name != "blind-oracle.json" for path in reads)


@pytest.mark.parametrize("status", ["verified", "falsified", "unknown", "timeout", "tool_error", "cancelled", "missing"])
def test_current_repair_assurance_cannot_turn_unresolved_proof_into_success(status):
    from sylph_tr.acceptance.repair_assurance import build_semantic_preservation_certificate
    case = ROOT / "benchmarks/sylph_tr_legacy/cases/shared_key_message"
    source = (case / "reference.spthy").read_text(encoding="utf-8")
    proof_rows = [{"lemma": "UnitReach", "category": "executability", "status": "verified"}]
    if status != "missing":
        proof_rows.append({"lemma": "UnitSecurity", "category": "secrecy", "status": status})
    certificate = build_semantic_preservation_certificate(source, source,
        semantic_contract_source=(case / "semantic_contract.yaml").read_text(encoding="utf-8"),
        required_actions=[{"name": "MessageSecret", "arity": 1}],
        requirement_packet_sha256="1" * 64, property_oracle_sha256="2" * 64, threat_model_sha256="3" * 64,
        after_proof_results=proof_rows)
    assert certificate["passed"] is (status == "verified")
    assert certificate["checks"]["hidden_security_goals_reproved"] is (status == "verified")
    assert "unrestricted natural-language equivalence" in certificate["interpretation_boundary"]
