"""Preserve transcript tuple grouping and replay its actual computations."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.lean_block_export import export_lean_blocks, parse_target_term
from unit.test_verified_state_provenance import verified_state_fixture
from unit.test_signature_staged_binding import staged


def pair(left, right):
    return {"kind": "binary", "symbol": "pair", "left": left, "right": right}


A, B, C, D = ({"kind": "ref", "slot": n} for n in range(4))


@pytest.mark.parametrize("term,expected", [
    ("<a,b,c>", pair(A, pair(B, C))),
    ("<<a,b>,c,d>", pair(pair(A, B), pair(C, D))),
    ("<a,<b,c>,d>", pair(A, pair(pair(B, C), D))),
    ("sign(<a,b,c>,ltk_signer)", {"kind": "binary", "symbol": "sign", "left": pair(A, pair(B, C)),
                                  "right": {"kind": "privateKey", "key": [7, 9]}}),
])
def test_nary_tuple_parser_retains_order_and_explicit_nesting(term, expected):
    assert parse_target_term(term, {"a": 0, "b": 1, "c": 2, "d": 3}, {}, {"signer": [7, 9]}) == expected


@pytest.mark.parametrize("term", ["<a>", "<a,b,>", "<a,,b>", "<a,b,c", "<a,b>c"])
def test_malformed_tuple_is_not_silently_normalized(term):
    with pytest.raises(ValueError, match="unsupported"):
        parse_target_term(term, {"a": 0, "b": 1, "c": 2}, {}, {})


def test_transcript_operations_enter_existing_block_witnesses():
    env, plan = verified_state_fixture()
    compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    exported = export_lean_blocks(env, plan, compiled)
    rows = exported["transcript_bindings"]
    assert [(r["step_id"], r["operation_index"], r["kind"]) for r in rows] == [
        ("AliceResponse", 1, "build_transcript"), ("BobVerify", 2, "build_transcript")]
    assert all(r["actual_term"] == "<'alice_id', 'bob_id', challenge>" for r in rows)
    assert all(r["source_components"] == ["alice_id", "bob_id", "challenge"] for r in rows)
    assert not any(b["kind"] == "build_transcript" for b in exported["boundary_operations"])
    assert not exported["full_refinement_proved"]


@pytest.mark.parametrize("mode", ["flat", "staged"])
def test_real_lean_checks_each_transcript_construction_and_rejects_reordering(tmp_path, mode):
    root = Path(__file__).resolve().parents[2]
    if not Path("D:/Lean4/lean/bin/lean.exe").is_file():
        pytest.skip("requires local Lean")
    if mode == "flat":
        env, plan = verified_state_fixture()
    else:
        candidate = staged()
        env, plan = candidate["augmented_requirement_environment"], candidate["semantic_action_plan"]
    compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"requirement_environment": env, "semantic_action_plan": plan,
                                "compiled_protocol": compiled}), encoding="utf-8")
    # Staged evidence exercises the bridge's full negative-control matrix;
    # a local complete replay took 158s, beyond the flat case's 120s limit.
    run = subprocess.run([sys.executable, str(root / "tools/evaluation/run_lean_block_bridge.py"),
                          "--evidence", str(path), "--negative-control"], cwd=root,
        env={**os.environ, "PYTHONPATH": str(root / "src"), "PYTHONIOENCODING": "utf-8"},
        capture_output=True, text=True, encoding="utf-8", timeout=300 if mode == "staged" else 120)
    assert run.returncode == 0, run.stdout + run.stderr
    output = Path(run.stdout.strip().splitlines()[-1])
    summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    exported = json.loads((output / "0/export.json").read_text(encoding="utf-8"))
    expected = [(s["step_id"], i, op["kind"]) for s in plan["steps"] for i, op in enumerate(s["operations"])
                if op["kind"] in {"build_transcript", "bind_identity", "bind_context"}]
    assert [(r["step_id"], r["operation_index"], r["kind"]) for r in exported["transcript_bindings"]] == expected
    controls = summary["cases"][0]["transcript_negative_controls"]
    assert len(controls) == len(expected)
    assert all(r["mismatch_rejected"] for r in controls)
    assert not summary["full_refinement_proved"]
