"""State declaration witnesses must retain actual target data, not echo source."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest
from sylph_tr.verification.lean_kernel_client import LeanKernelClient
from sylph_tr.verification.lean_development import run_development_lean

from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, validate_requirement_environment
from sylph_tr.verification.lean_block_export import export_lean_blocks
from sylph_tr.verification.event_compilation import check_event_compilation
from unit.test_verified_state_provenance import verified_state_fixture
from unit.test_state_compilation_check import state_only_fixture


def exported_fixture():
    env, plan = verified_state_fixture()
    compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    return env, plan, compiled, export_lean_blocks(env, plan, compiled)


def test_actual_state_fields_include_verified_kind_and_freshness():
    _, _, _, report = exported_fixture()
    routes = report["state_declarations"]
    assert [(r["step_id"], r["kind"], r["state_id"]) for r in routes] == [
        ("BobChallenge", "create_state", "PendingChallenge"),
        ("BobVerify", "consume_state", "PendingChallenge"),
        ("BobVerify", "create_state", "VerifiedPending"),
        ("BobCommitLater", "consume_state", "VerifiedPending")]
    row = routes[2]
    assert row["source_header"] == row["target_header"] == {"state_id": 1, "owner": 1, "persistent": False}
    assert [f["kind"] for f in row["target_layout"]] == ["message"] * 4 + ["verified"]
    assert [f["kind"] for f in routes[0]["target_references"]] == ["freshVariable"]
    assert [f["kind"] for f in routes[1]["target_references"]] == ["boundVariable"]
    assert [f["kind"] for f in row["target_references"]] == ["publicAtom", "publicAtom"] + ["boundVariable"] * 3
    assert not row["execution_refinement_proved"]
    assert not report["full_refinement_proved"]
    assert len([b for b in report["boundary_operations"] if b["kind"] in {"create_state", "consume_state"}]) == 4


@pytest.mark.parametrize("source,origin", [("public", "publicAtom"), ("initial", "boundVariable"), ("fresh", "freshVariable")])
def test_initial_state_declaration_retains_source_category(source, origin):
    env, plan = state_only_fixture(source)
    compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    report = export_lean_blocks(env, plan, compiled)
    rows = [r for r in report["state_declarations"] if r["kind"] == "initialize_state"]
    assert len(rows) == 1
    assert rows[0]["source_references"] == rows[0]["target_references"]
    assert rows[0]["target_references"][0]["kind"] == origin
    assert rows[0]["target_header"]["persistent"] is True


@pytest.mark.parametrize("fault", ["owner", "layout", "origin", "verified_kind"])
def test_raw_surface_crosscheck_rejects_changed_target_even_if_prior_checker_is_faulty(fault):
    env, plan, compiled, _ = exported_fixture()
    # A deliberately faulty upstream checker isolates the exporter's target
    # extraction. This is not an allowed production bypass or proof input.
    checked = check_event_compilation(validate_requirement_environment(env), plan, compiled)
    changed = deepcopy(compiled)
    rule = next(r for r in changed["codegen_units"] if r.get("name") == "Step_BobVerify")
    fact = next(f for f in rule["conclusions"] if f["name"] == "State_VerifiedPending")
    if fault == "owner":
        fact["arguments"][0] = "'Alice'"
    elif fault == "layout":
        fact["arguments"][3], fact["arguments"][4] = fact["arguments"][4], fact["arguments"][3]
    elif fault == "origin":
        fact["arguments"][3] = "~challenge"
    else:
        fact["arguments"][-1] = "auth_transcript"
    with patch("sylph_tr.verification.lean_block_export.check_event_compilation", return_value=checked):
        with pytest.raises(ValueError, match=r"Step_BobVerify\.conclusions\[0\].*codegen_units"):
            export_lean_blocks(env, plan, changed)


@pytest.mark.parametrize("case,route_count", [("signature", 4), ("public", 2), ("initial", 2), ("fresh", 2)])
@pytest.mark.real_lean
def test_actual_state_declarations_replay_in_lean_with_per_route_negative_controls(tmp_path, case, route_count):
    root = Path(__file__).resolve().parents[2]
    lean = Path(LeanKernelClient.discover().lake_path)
    if case == "signature":
        env, plan, compiled, _ = exported_fixture()
    else:
        env, plan = state_only_fixture(case)
        compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    source = tmp_path / "input.json"
    source.write_text(json.dumps({"requirement_environment": env, "semantic_action_plan": plan,
                                 "compiled_protocol": compiled}), encoding="utf-8")
    run = subprocess.run([sys.executable, str(root / "tools/evaluation/run_lean_block_bridge.py"),
                          "--evidence", str(source), "--negative-control"], cwd=root,
                         env={**os.environ, "PYTHONPATH": str(root / "src"), "PYTHONIOENCODING": "utf-8"},
                         capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert run.returncode == 0, run.stdout + run.stderr
    report = json.loads((Path(run.stdout.strip().splitlines()[-1]) / "summary.json").read_text(encoding="utf-8"))
    row = report["cases"][0]
    assert row["candidate_state_declarations_checked"]
    assert row["state_declarations"] == route_count
    negatives = row["state_negative_controls"]
    assert len(negatives) == 3 * route_count
    assert {n["changed_field"] for n in negatives} == {"owner", "field_layout", "reference_origin"}
    assert all(n["mismatch_rejected"] for n in negatives)
    assert not report["full_refinement_proved"] and not report["certification_unlocked"]
