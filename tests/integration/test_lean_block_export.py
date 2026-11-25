"""A development bridge must use real target terms and disclose its omissions."""
import pytest
from sylph_tr.verification.lean_kernel_client import LeanKernelClient
from sylph_tr.verification.lean_development import run_development_lean
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from unit.test_event_argument_correspondence import field_agreement_fixture
from unit.test_event_compilation_check import rerender
from sylph_tr.hashing import text_sha256


def exported_fixture():
    from sylph_tr.verification.lean_block_export import export_lean_blocks
    env, plan = field_agreement_fixture()
    compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    return export_lean_blocks(env, plan, compiled)


def test_real_local_blocks_have_separate_source_and_target_terms():
    result = exported_fixture()
    assert result["status"] == "exported_unchecked"
    assert result["full_refinement_proved"] is False
    assert [len(b["source_instructions"]) for b in result["blocks"]] == [6, 8]
    sender, receiver = result["blocks"]
    assert sender["source_instructions"][2]["expression"]["kind"] == "sign"
    assert sender["target_instructions"][2]["expression"]["kind"] == "binary"
    assert sender["target_instructions"][2]["expression"]["symbol"] == "sign"
    assert receiver["target_instructions"][1]["expression"]["kind"] == "checkedDecrypt"
    assert receiver["target_instructions"][3]["expression"]["kind"] == "checkedProject"
    assert receiver["target_instructions"][3]["expression"]["first"] is False
    assert {b["kind"] for b in result["boundary_operations"]} == {"fresh_value", "receive_message", "send_message", "terminate"}
    assert result["covered_operation_count"] + len(result["boundary_operations"]) == result["source_operation_count"]


def test_changed_real_term_is_not_replaced_by_source_expectation():
    from sylph_tr.verification.lean_block_export import export_lean_blocks
    env, plan = field_agreement_fixture()
    c = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    rule = next(u for u in c["codegen_units"] if u.get("name") == "Step_PushNotification")
    next(b for b in rule["let_bindings"] if b["name"] == "signature")["term"] = "sign(plaintext, ltk_ltkA)"
    rerender(c)
    c["model_sha256"] = text_sha256(c["model_spthy"])
    with pytest.raises(ValueError, match="compilation evidence"):
        export_lean_blocks(env, plan, c)


def test_term_parser_uses_actual_nested_arguments_and_rejects_unknown_syntax():
    from sylph_tr.verification.lean_block_export import parse_target_term
    values = {"message": 1, "ciphertext": 2}
    keys = {"ltkA": [0, 10], "ltkB": [1, 20]}
    parsed = parse_target_term("sign(aenc(message, pk_ltkB), ltk_ltkA)", values, {}, keys)
    assert parsed == {"kind": "binary", "symbol": "sign", "left": {
        "kind": "binary", "symbol": "aenc", "left": {"kind": "ref", "slot": 1},
        "right": {"kind": "registeredPublic", "key": [1, 20]}}, "right": {"kind": "privateKey", "key": [0, 10]}}
    with pytest.raises(ValueError, match="unsupported"):
        parse_target_term("unknown(message)", values, {}, keys)
    with pytest.raises(ValueError, match="unsupported"):
        parse_target_term("message trailing", values, {}, keys)


def test_generated_claims_do_not_mark_lean_run_or_full_protocol_proved():
    result = exported_fixture()
    assert result["lean_executed"] is False
    assert result["certification_unlocked"] is False
    assert result["model_sha256"]
    assert result["compiled_evidence_sha256"]
    assert result["lean_source_sha256"] == text_sha256(result["lean_source"])
    assert result["surface_shared_trace"]["status"] == "unsupported"
    assert result["surface_shared_trace"]["diagnostics"] == ["finite shared trace lacks required signature events"]
    assert result["surface_shared_trace_refinement_proved"] is False


def test_written_witness_bytes_match_hashed_source_on_windows(tmp_path):
    from sylph_tr.verification.lean_block_export import write_lean_witness
    path = tmp_path / "Witness.lean"
    source = "import SignatureBlock\nexample : True := by trivial\n"
    write_lean_witness(path, source)
    assert path.read_bytes() == b"import SignatureBlock\nexample : True := by trivial\n"


def test_event_arguments_preserve_the_actual_target_instead_of_rebuilding_it():
    from sylph_tr.verification.lean_block_export import export_lean_blocks
    env, plan = field_agreement_fixture()
    c = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    rule = next(u for u in c["codegen_units"] if u.get("name") == "Step_PushNotification")
    next(a for a in rule["actions"] if a["name"] == "Event_NotificationSecret")["arguments"] = ["ciphertext"]
    rerender(c)
    c["model_sha256"] = text_sha256(c["model_spthy"])
    result = export_lean_blocks(env, plan, c)
    source = result["blocks"][0]["source_instructions"][4]
    target = result["blocks"][0]["target_instructions"][4]
    assert source == {"kind": "emit", "label": 2, "expression": {"kind": "ref", "slot": result["value_slots"]["na"]}}
    assert target == {"kind": "emit", "label": 2, "expression": {"kind": "ref", "slot": result["value_slots"]["ciphertext"]}}
    assert not result["lean_executed"]


@pytest.mark.parametrize("fault", ["order", "duplicate", "extra", "arity"])
def test_event_structure_is_not_silently_normalized(fault):
    from copy import deepcopy
    from sylph_tr.verification.lean_block_export import export_lean_blocks
    env, plan = field_agreement_fixture()
    c = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    rule = next(u for u in c["codegen_units"] if u.get("name") == "Step_PushNotification")
    actions = rule["actions"]
    if fault == "order":
        actions[0], actions[1] = actions[1], actions[0]
    elif fault == "duplicate":
        actions.insert(1, deepcopy(actions[1]))
    elif fault == "extra":
        actions.insert(1, {"name": "Event_Undeclared", "arguments": ["ciphertext"]})
    else:
        actions[1]["arguments"].append("ciphertext")
    rerender(c)
    c["model_sha256"] = text_sha256(c["model_spthy"])
    with pytest.raises(ValueError, match="event"):
        export_lean_blocks(env, plan, c)


@pytest.mark.parametrize("equal,right", [(True, 1), (False, 2)])
def test_explicit_comparison_replays_the_actual_guard(equal, right):
    from unit.test_mac_comparison_compilation import comparison_fixture
    from sylph_tr.verification.lean_block_export import export_lean_blocks
    env, plan = comparison_fixture(equal)
    c = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    result = export_lean_blocks(env, plan, c)
    expected = {"kind": "requireEqual", "left": {"kind": "atom", "slot": 1}, "right": {"kind": "atom", "slot": right}}
    assert result["blocks"][-1]["source_instructions"] == [expected]
    assert result["blocks"][-1]["target_instructions"] == [expected]


def test_event_field_vector_is_packed_in_declared_order_with_arity():
    result = exported_fixture()
    source = result["blocks"][0]["source_instructions"][-1]
    target = result["blocks"][0]["target_instructions"][-1]
    assert result["event_arities"]["FieldsSent"] == 2
    assert source["expression"] == {"kind": "pair", "left": {"kind": "atom", "slot": result["value_slots"]["A"]}, "right": {"kind": "ref", "slot": result["value_slots"]["na"]}}
    assert target["expression"] == {"kind": "binary", "symbol": "pair", "left": source["expression"]["left"], "right": source["expression"]["right"]}


@pytest.mark.parametrize("case,expected_kinds", [
    ("comparison", ["emit", "requireEqual"]),
    ("verification", ["emit", "verifyBind", "assign"]),
    ("guarded", ["emit", "emit"]),
])
@pytest.mark.real_lean
def test_real_lean_rejects_each_supported_instruction_corruption(tmp_path, case, expected_kinds):
    import json
    import os
    from pathlib import Path
    import subprocess
    import sys
    from unit.test_mac_comparison_compilation import comparison_fixture
    lean = Path(LeanKernelClient.discover().lake_path)
    if case == "comparison":
        env, plan = comparison_fixture(False)
    else:
        env, plan = field_agreement_fixture()
        # Explicitly separate verify from the following local block. This is
        # a compiler/bridge test variant, not a repair of the Sigfox model.
        if case == "verification":
            env["messages"].append({"id": "Receipt", "sender": "B", "receiver": "A", "fields": ["ciphertext"]})
            plan["steps"][1]["operations"].insert(2, {"kind": "send_message", "message_id": "Receipt"})
    evidence = tmp_path / "input.json"
    evidence.write_text(json.dumps({"requirement_environment": env, "semantic_action_plan": plan,
        "compiled_protocol": compile_semantic_action_plan(plan, env)["compiled_protocol"]}), encoding="utf-8")
    root = Path(__file__).resolve().parents[2]
    run = subprocess.run([sys.executable, str(root / "tools/evaluation/run_lean_block_bridge.py"),
        "--evidence", str(evidence), "--lake", str(lean), "--negative-control"], cwd=root,
        env={**os.environ, "PYTHONPATH": str(root / "src"), "PYTHONIOENCODING": "utf-8"},
        capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert run.returncode == 0, run.stdout + run.stderr
    summary = json.loads((Path(run.stdout.strip().splitlines()[-1]) / "summary.json").read_text(encoding="utf-8"))
    assert "formal_tests" in summary
    assert summary["formal_tests"]["return_code"] == 0
    assert summary["cases"][0]["candidate_block_proofs_checked"]
    assert "negative_controls" in summary["cases"][0]
    controls = summary["cases"][0]["negative_controls"]
    assert [row["instruction_kind"] for row in controls] == expected_kinds
    assert all(row["mismatch_rejected"] for row in controls)
    if case == "guarded":
        assert "guard_negative_controls" in summary["cases"][0]
        guards = summary["cases"][0]["guard_negative_controls"]
        assert len(guards) == 2
        assert all(row["mismatch_rejected"] for row in guards)


def test_verification_binding_preserves_output_slot_message_signature_and_key():
    result = exported_fixture()
    receiver = result["blocks"][1]
    assert receiver["source_operation_indices"][0] == 1
    source, target = receiver["source_instructions"][0], receiver["target_instructions"][0]
    assert source == {"kind": "verifyBind", "slot": result["value_slots"]["verified"],
        "message": {"kind": "ref", "slot": result["value_slots"]["ciphertext"]},
        "signature": {"kind": "ref", "slot": result["value_slots"]["signature"]}, "key": [0, 0]}
    assert target == {"kind": "verifyBind", "slot": source["slot"], "message": source["message"],
        "signature": source["signature"], "public_key": {"kind": "registeredPublic", "key": [0, 0]}}


def test_verify_term_parser_does_not_swap_message_and_signature():
    from sylph_tr.verification.lean_block_export import parse_target_term
    assert parse_target_term("verify(sig, payload, pk_signer)", {"sig": 1, "payload": 2}, {}, {"signer": [3, 4]}) == {
        "kind": "verification", "signature": {"kind": "ref", "slot": 1},
        "message": {"kind": "ref", "slot": 2}, "public_key": {"kind": "registeredPublic", "key": [3, 4]}}


def test_guarded_events_require_the_verified_slot_and_count_source_ops_once():
    result = exported_fixture()
    receiver = result["blocks"][1]
    for side in ("source", "target"):
        instructions = receiver[side + "_instructions"]
        assert [i["kind"] for i in instructions] == [
            "verifyBind", "assign", "assign", "assign", "requireVerified", "emit", "requireVerified", "emit"]
        assert instructions[4] == instructions[6] == {"kind": "requireVerified", "slot": 4}
    assert result["covered_operation_count"] == 12
    assert result["exported_instruction_count"] == 14
    links = result["event_guard_links"]
    assert [link["event_id"] for link in links] == ["NotificationCommit", "FieldsDelivered"]
    assert all(link["guard_ref"] == "verified" and link["producer_operation_index"] == 1
        and link["actual_eq_arguments"] == ["verified", "true"] for link in links)


def test_guard_cannot_be_assumed_across_an_unproved_boundary():
    from sylph_tr.verification.lean_block_export import export_lean_blocks
    env, plan = field_agreement_fixture(corrupt=True)
    c = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    result = export_lean_blocks(env, plan, c)
    blocked = [b for b in result["boundary_operations"] if b["kind"] == "emit_commit"]
    assert len(blocked) == 1
    assert blocked[0]["unresolved_verified_refs"] == ["verified"]
    assert "FieldsDelivered" not in [link["event_id"] for link in result["event_guard_links"]]
    flow = result["verified_flow_projection"]
    assert not flow["projection_complete"]
    assert flow["boundary_operations"] == [{
        "step_id": "AcceptNotification", "operation_index": 7,
        "event_id": "FieldsDelivered", "guard_ref": "verified",
        "reason": "guarded event is outside a uniquely checked finite block/state link"}]
    assert result["covered_operation_count"] + len(result["boundary_operations"]) == result["source_operation_count"]
