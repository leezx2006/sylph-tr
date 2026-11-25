"""Actual state facts must join blocks without inventing missing inputs."""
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

from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from sylph_tr.verification.lean_block_export import export_lean_blocks
from unit.test_verified_state_provenance import verified_state_fixture
from unit.test_state_compilation_check import state_only_fixture
from unit.test_mac_comparison_compilation import comparison_fixture


def evidence(case="signature"):
    env, plan = verified_state_fixture() if case == "signature" else state_only_fixture(case)
    return {"requirement_environment": env, "semantic_action_plan": plan,
            "compiled_protocol": compile_semantic_action_plan(plan, env)["compiled_protocol"]}


def export(data):
    return export_lean_blocks(data["requirement_environment"], data["semantic_action_plan"], data["compiled_protocol"])


def test_segments_join_only_adjacent_blocks_and_state_operations():
    report = export(evidence())
    segments = report["machine_segments"]
    assert [(s["step_id"], [x["kind"] for x in s["source_items"]]) for s in segments] == [
        ("BobChallenge", ["fresh", "state"]),
        ("AliceResponse", ["receive", "block"]),
        ("BobVerify", ["receive", "state", "block", "state"]),
        ("BobCommitLater", ["state", "block"])]
    assert report["covered_operation_count"] == 6
    assert report["finite_machine_operation_count"] == 13
    assert report["tamarin_surface_crosschecked"] is True
    assert report["tamarin_surface_crosscheck"]["variable_source_audit_passed"] is True
    assert report["surface_scope_rule_count"] == 5
    assert report["lean_source"].count("theorem raw_surface_scope_sound_") == 5
    assert report["surface_substitution_rule_count"] == 5
    assert report["lean_source"].count("theorem raw_surface_substitution_sound_") == 5
    assert report["surface_rule_execution_rule_count"] == 5
    assert report["lean_source"].count("theorem raw_surface_rule_execution_sound_") == 5
    assert report["surface_rule_execution_refinement_proved"] is False
    assert "no proof against Tamarin unification" in report["surface_rule_execution_boundary"]
    trace = report["surface_shared_trace"]
    assert trace["status"] == "exported_unchecked"
    assert trace["rule_count"] == 5
    assert [fact["name"] for fact in trace["initial_pool"]] == ["Fr", "Fr"]
    assert [operation["kind"] for operation in trace["operations"]] == [
        "apply_rule",
        "apply_rule", "enqueue_output", "deliver_packet",
        "apply_rule", "enqueue_output", "deliver_packet",
        "apply_rule",
        "apply_rule",
    ]
    assert [event["name"] for event in trace["required_events"]] == [
        "Event_AliceRunning", "Event_BobCommit"
    ]
    assert report["lean_source"].count("theorem raw_surface_shared_trace_sound") == 1
    assert report["surface_shared_trace_refinement_proved"] is False
    bridge = report["surface_signature_bridge"]
    assert bridge["status"] == "exported_unchecked"
    assert bridge["pair_symbol"] == report["surface_term_symbol_slots"]["function:pair"]
    assert bridge["signature_term"] == trace["operations"][5]["message"]
    assert bridge["message_term"] == trace["operations"][5]["message"]["arguments"][0]
    assert bridge["key_atom"] == 1000000 + report["surface_variable_slots"]["ltk_alice_sk"]
    assert bridge["key"] == report["key_slots"]["alice_sk"]
    assert bridge["typed_block_index"] == 0
    assert bridge["typed_message_slot"] == report["value_slots"]["auth_transcript"]
    assert bridge["typed_signature_slot"] == report["value_slots"]["alice_signature"]
    assert bridge["typed_verify_block_index"] == 1
    assert bridge["typed_verified_slot"] == report["value_slots"]["verified_auth"]
    assert bridge["typed_verify_signature_slot"] == report["value_slots"]["alice_signature"]
    assert bridge["typed_initial_locals"] == [{
        "slot": report["value_slots"]["challenge"],
        "target": {"kind": "atom", "slot": report["fresh_declarations"][0]["finite_witness_atom"]},
    }]
    assert bridge["message_atom_projection"] == [
        {"surface_atom": report["surface_term_symbol_slots"]["atom:'alice_id'"],
         "target_atom": report["public_atom_slots"]["alice_id"]},
        {"surface_atom": report["surface_term_symbol_slots"]["atom:'bob_id'"],
         "target_atom": report["public_atom_slots"]["bob_id"]},
        {"surface_atom": 1000000 + report["surface_variable_slots"]["challenge"],
         "target_atom": report["fresh_declarations"][0]["finite_witness_atom"]},
    ]
    assert report["lean_source"].count("theorem raw_surface_signature_guard_refinement") == 1
    assert report["lean_source"].count(
        "theorem raw_surface_signature_typed_block_correspondence") == 1
    assert report["lean_source"].count(
        "theorem raw_surface_signature_typed_verification_correspondence") == 1
    assert report["surface_signature_bridge_refinement_proved"] is False
    alice = next(rule for rule in report["surface_substitution_rules"]
                 if rule["name"] == "Step_AliceResponse")
    assert [binding["name_slot"] for binding in alice["bindings"]] == [
        report["surface_variable_slots"]["auth_transcript"],
        report["surface_variable_slots"]["alice_signature"],
    ]
    assert alice["initial_substitution"] == [
        {"variable_slot": report["surface_variable_slots"]["challenge"],
         "ground_atom": 1000000 + report["surface_variable_slots"]["challenge"]},
        {"variable_slot": report["surface_variable_slots"]["ltk_alice_sk"],
         "ground_atom": 1000000 + report["surface_variable_slots"]["ltk_alice_sk"]},
    ]
    alice_execution = next(rule for rule in report["surface_rule_execution_rules"]
                           if rule["name"] == "Step_AliceResponse")
    assert len(alice_execution["initial_pool"]) == 2
    assert [fact["name"] for fact in alice_execution["premises"]] == [
        "Ltk_alice_sk", "In"
    ]
    assert alice_execution["premises"][0]["persistent"] is True
    assert alice_execution["initial_pool"][0]["persistent"] is True
    assert alice_execution["initial_pool"][0]["symbol_slot"] == \
        report["surface_fact_symbol_slots"]["Ltk_alice_sk"]
    assert len([b for b in report["boundary_operations"] if b["kind"] in {"create_state", "consume_state"}]) == 4
    assert not report["full_refinement_proved"] and not report["certification_unlocked"]
    assert all(not s["raw_msr_refinement_proved"] for s in segments)


def test_fresh_value_is_bound_to_the_actual_fr_premise_without_claiming_global_freshness():
    report = export(evidence())
    assert report["fresh_declaration_count"] == 1
    row = report["fresh_declarations"][0]
    assert row["step_id"] == "BobChallenge"
    assert row["operation_index"] == 0
    assert row["value_ref"] == "challenge"
    assert row["actual_fact_path"] == ["codegen_units", 1, "premises", 0]
    assert row["actual_arguments"] == ["~challenge"]
    assert row["source_slot"] == report["value_slots"]["challenge"]
    assert row["target_slot"] == report["value_slots"]["challenge"]
    assert not row["global_freshness_refinement_proved"]


def test_fresh_path_rejects_a_compiled_fr_for_a_different_reference():
    data = deepcopy(evidence())
    rule = next(row for row in data["compiled_protocol"]["codegen_units"]
                if row.get("name") == "Step_BobChallenge")
    next(fact for fact in rule["premises"] if fact["name"] == "Fr")["arguments"] = ["~alice_signature"]
    with pytest.raises(ValueError, match="differs from codegen_units|compilation evidence rejected|actual Fr fact"):
        export(data)


def test_receive_is_normalized_before_state_but_remains_an_unproved_boundary():
    report = export(evidence())
    bob = [s for s in report["machine_segments"] if s["step_id"] == "BobVerify"]
    assert len(bob) == 1
    assert bob[0]["source_operation_indices"] == [0, 2, 3, 4]
    assert bob[0]["normalized_input_operation_index"] == 1
    boundary = next(b for b in report["boundary_operations"]
                    if b["step_id"] == "BobVerify" and b["operation_index"] == 1)
    assert boundary["kind"] == "receive_message"
    assert boundary["finite_input_binding_only"] is True


def test_actual_receive_patterns_are_extracted_independently():
    report = export(evidence())
    rows = report["receive_declarations"]
    assert [(r["step_id"], r["message_id"], r["source_fields"], r["actual_arguments"]) for r in rows] == [
        ("AliceResponse", "ChallengeMessage", ["challenge"], ["challenge"]),
        ("BobVerify", "AuthenticationMessage", ["alice_signature"], ["alice_signature"])]
    # AuthenticationMessage deliberately carries only the signature in this fixture;
    # challenge is recovered from state and used inside verification.
    assert rows[1]["target_pattern_actual"] == rows[1]["target_pattern_source_encoding"]
    assert all(not r["raw_input_refinement_proved"] for r in rows)


def test_message_routes_bind_actual_out_and_in_to_declared_fields():
    report = export(evidence())
    rows = report["message_routes"]
    assert [(r["message_id"], r["sender_step_id"], r["sender_operation_index"], r["actual_out_fact_path"],
             r["actual_out_arguments"], r["receiver_step_id"], r["receiver_operation_index"],
             r["actual_in_fact_path"], r["actual_in_arguments"]) for r in rows] == [
        ("ChallengeMessage", "BobChallenge", 2, ["codegen_units", 1, "conclusions", 0],
         ["~challenge"], "AliceResponse", 0, ["codegen_units", 2, "premises", 1], ["challenge"]),
        ("AuthenticationMessage", "AliceResponse", 4, ["codegen_units", 2, "conclusions", 0],
         ["alice_signature"], "BobVerify", 1, ["codegen_units", 3, "premises", 2],
         ["alice_signature"])]
    for row in rows:
        assert row["target_send_pattern_actual"] == row["target_pattern_source_encoding"]
        assert row["target_receive_pattern_actual"] == row["target_pattern_source_encoding"]
        assert row["route_references"] == [
            {"kind": "local", "slot": report["value_slots"][row["source_fields"][0]]}]
        assert row["raw_surface_crosschecked"] is True
        assert not row["raw_network_refinement_proved"]
    assert rows[0]["raw_out_surface_path"] == ["rules", 1, "conclusions", 0]
    assert rows[0]["raw_in_surface_path"] == ["rules", 2, "premises", 1]
    assert rows[1]["raw_out_surface_path"] == ["rules", 2, "conclusions", 0]
    assert rows[1]["raw_in_surface_path"] == ["rules", 3, "premises", 2]
    assert rows[0]["raw_out_arguments"] == ["~challenge"]
    assert rows[0]["raw_in_arguments"] == ["challenge"]
    assert rows[1]["raw_out_arguments"] == ["alice_signature"]
    assert rows[1]["raw_in_arguments"] == ["alice_signature"]


def test_signature_routes_link_the_actual_sender_and_receiver_machine_segments():
    report = export(evidence())
    assert [(row["message_id"], row["sender_segment_index"], row["receiver_segment_index"],
             row["honest_segment_linked"]) for row in report["message_routes"]] == [
        ("ChallengeMessage", 0, 1, True),
        ("AuthenticationMessage", 1, 2, True)]


def test_commit_event_uses_verified_capability_loaded_from_state():
    report = export(evidence())
    segment = next(row for row in report["machine_segments"] if row["step_id"] == "BobCommitLater")
    assert [item["kind"] for item in segment["source_items"]] == ["state", "block"]
    block = report["blocks"][segment["source_items"][1]["block_index"]]
    assert [row["kind"] for row in block["source_instructions"]] == ["requireVerified", "emit"]
    link = next(row for row in report["event_guard_links"] if row["event_id"] == "BobCommit")
    assert link["producer_operation_index"] == 0
    assert link["producer_kind"] == "consume_state"
    assert link["actual_eq_arguments"] is None
    route = report["state_declarations"][link["state_guard_route_index"]]
    assert route["step_id"] == "BobCommitLater"
    assert route["operation_index"] == 0
    assert route["actual_fact_path"] == link["actual_state_fact_path"]
    assert not link["state_route_refinement_proved"]
    assert not link["normalization_proved"]


def test_actual_verified_state_chain_is_projected_to_the_finite_provenance_model():
    report = export(evidence())
    flow = report["verified_flow_projection"]
    assert [row["kind"] for row in flow["operations"]] == [
        "verify", "save", "enterRule", "restore", "emit"]
    verified = report["value_slots"]["verified_auth"]
    saved_state = next(i for i, row in enumerate(report["state_declarations"])
                       if row["state_id"] == "VerifiedPending" and row["kind"] == "create_state")
    restored_state = next(i for i, row in enumerate(report["state_declarations"])
                          if row["state_id"] == "VerifiedPending" and row["kind"] == "consume_state")
    assert flow["operations"][0]["capability"] == verified
    assert flow["operations"][0]["actual_eq_action_path"] == [
        "codegen_units", 3, "actions", 1]
    assert flow["operations"][0]["actual_eq_arguments"] == ["verified_auth", "true"]
    assert flow["operations"][1]["state_route_index"] == saved_state
    assert flow["operations"][1]["actual_state_fact_path"] == [
        "codegen_units", 3, "conclusions", 0]
    assert flow["operations"][3]["state_route_index"] == restored_state
    assert flow["operations"][3]["actual_state_fact_path"] == [
        "codegen_units", 4, "premises", 0]
    assert flow["operations"][4]["capability"] == verified
    assert flow["operations"][4]["actual_event_path"] == [
        "codegen_units", 4, "actions", 0]
    assert flow["operations"][4]["actual_event_arguments"] == [
        "'alice_id'", "'bob_id'", "challenge", "auth_transcript"]
    assert flow["projection_complete"]
    assert flow["boundary_operations"] == []
    assert not flow["raw_tamarin_refinement_proved"]


def test_verified_flow_independently_rejects_a_missing_actual_eq_origin():
    data = deepcopy(evidence())
    rule = next(row for row in data["compiled_protocol"]["codegen_units"]
                if row.get("name") == "Step_BobVerify")
    rule["actions"] = [action for action in rule["actions"] if action["name"] != "Eq"]
    with patch("sylph_tr.verification.lean_block_export.check_event_compilation",
               return_value={"passed": True, "violations": []}):
        with pytest.raises(ValueError, match="differs from codegen_units|actual successful Eq guard"):
            export(data)


@pytest.mark.parametrize("case", ["signature", "public"])
@pytest.mark.real_lean
def test_real_lean_checks_machine_segments_and_rejects_missing_state_action(tmp_path, case):
    root = Path(__file__).resolve().parents[2]
    LeanKernelClient.discover()
    path = tmp_path / "input.json"
    path.write_text(json.dumps(evidence(case)), encoding="utf-8")
    run = subprocess.run([sys.executable, str(root / "tools/evaluation/run_lean_block_bridge.py"),
                          "--evidence", str(path), "--negative-control"], cwd=root,
        env={**os.environ, "PYTHONPATH": str(root / "src"), "PYTHONIOENCODING": "utf-8"},
        capture_output=True, text=True, encoding="utf-8", timeout=180)
    assert run.returncode == 0, run.stdout + run.stderr
    output = Path(run.stdout.strip().splitlines()[-1])
    summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    assert summary["state_matching_tests"]["return_code"] == 0
    assert summary["honest_routing_tests"]["return_code"] == 0
    assert summary["verified_flow_tests"]["return_code"] == 0
    assert summary["surface_scope_tests"]["return_code"] == 0
    assert summary["surface_substitution_tests"]["return_code"] == 0
    assert summary["surface_rule_execution_tests"]["return_code"] == 0
    assert summary["surface_trace_tests"]["return_code"] == 0
    assert summary["surface_signature_bridge_tests"]["return_code"] == 0
    assert summary["surface_state_bridge_tests"]["return_code"] == 0
    result = summary["cases"][0]
    assert result["candidate_machine_segments_checked"]
    assert result["machine_segments"] == (4 if case == "signature" else 1)
    controls = result["machine_negative_controls"]
    assert len(controls) == result["machine_segments"]
    assert all(c["mismatch_rejected"] for c in controls)
    assert result["receive_declarations"] == (2 if case == "signature" else 1)
    assert len(result["receive_negative_controls"]) == result["receive_declarations"]
    assert all(c["mismatch_rejected"] for c in result["receive_negative_controls"])
    assert result["message_routes"] == (2 if case == "signature" else 1)
    assert len(result["message_route_negative_controls"]) == result["message_routes"]
    assert all(c["mismatch_rejected"] for c in result["message_route_negative_controls"])
    assert result["lean"]["return_code"] == 0
    assert result["lean"]["stdout"].count("message_route_enqueue_compilation_") == result["message_routes"]
    assert result["lean"]["stdout"].count("message_route_observe_compilation_") == result["message_routes"]
    assert result["candidate_raw_tamarin_surface_checked"]
    assert result["candidate_surface_scope_checked"]
    assert result["surface_scope_rules"] == (5 if case == "signature" else 3)
    assert len(result["surface_scope_negative_controls"]) == result["surface_scope_rules"]
    assert all(c["mismatch_rejected"] for c in result["surface_scope_negative_controls"])
    assert result["candidate_surface_substitution_checked"]
    assert result["surface_substitution_rules"] == (5 if case == "signature" else 3)
    assert len(result["surface_substitution_negative_controls"]) == result["surface_substitution_rules"]
    assert all(c["mismatch_rejected"] for c in result["surface_substitution_negative_controls"])
    assert result["candidate_surface_rule_execution_checked"]
    assert result["surface_rule_execution_rules"] == (5 if case == "signature" else 3)
    assert len(result["surface_rule_execution_negative_controls"]) == \
        result["surface_rule_execution_rules"]
    assert all(c["mismatch_rejected"]
               for c in result["surface_rule_execution_negative_controls"])
    if case == "signature":
        assert result["candidate_surface_shared_trace_checked"]
        assert len(result["surface_shared_trace_negative_controls"]) == 3
        assert all(c["mismatch_rejected"]
                   for c in result["surface_shared_trace_negative_controls"])
        assert result["candidate_surface_signature_bridge_checked"]
        assert result["candidate_surface_state_bridge_checked"]
        assert result["surface_state_bridge_schema_count"] == 2
        assert len(result["surface_signature_bridge_negative_controls"]) == 1
        assert result["surface_signature_bridge_negative_controls"][0]["mismatch_rejected"]
    else:
        assert not result["candidate_surface_shared_trace_checked"]
        assert result["surface_shared_trace_negative_controls"] == []
        assert not result["candidate_surface_signature_bridge_checked"]
        assert not result["candidate_surface_state_bridge_checked"]
        assert result["surface_signature_bridge_negative_controls"] == []
    assert result["candidate_finite_adversary_checked"]
    assert result["fresh_declarations"] == 1
    assert len(result["fresh_negative_controls"]) == result["fresh_declarations"]
    assert all(c["mismatch_rejected"] for c in result["fresh_negative_controls"])
    assert result["verified_flow_operations"] == (5 if case == "signature" else 0)
    if case == "signature":
        assert result["verified_flow_negative_control"]["mismatch_rejected"]
    else:
        assert result["verified_flow_negative_control"] is None
    assert not summary["full_refinement_proved"] and not summary["certification_unlocked"]

    if case == "signature":
        exported = json.loads((output / "0/export.json").read_text(encoding="utf-8"))
        segment = next(i for i, row in enumerate(exported["machine_segments"])
                       if row["step_id"] == "AliceResponse")
        challenge = exported["value_slots"]["challenge"]
        owner, key_id = exported["key_slots"]["alice_sk"]
        probe = output / "0/ReceivedChallenge.lean"
        suffix = f"""
def missingAtomInverse : SignatureBridge := {{
  raw_surface_signature_bridge with surfaceAtom := fun _ => none
}}
example : checkedProjectGround missingAtomInverse raw_surface_signature_message = none := by decide

-- These are mismatched raw inputs, not a mutation of the expected output.
def collapsedMessages : SignatureBridge := {{
  raw_surface_signature_bridge with messageAtom := fun _ => 0
}}
example : projectedSignatureGuard collapsedMessages
  (.app2 7 (.atom 2) (.atom 1000003)) (.atom 3)
  (.app1 6 (.atom 1000003)) = false := by decide
example : projectedSignatureGuard raw_surface_signature_bridge
  (.app2 7 (.atom 2) (.atom 1000003)) (.atom 2)
  (.app1 6 (.atom 1000003)) = true := by decide
example : checkedProjectGround raw_surface_signature_bridge (.atom 0) = none := by decide

def collapsedKeys : SignatureBridge := {{
  raw_surface_signature_bridge with keyOfAtom := fun atom =>
    if atom = 1000003 ∨ atom = 1000053 then some ⟨0, 0⟩ else none
}}
example : projectedSignatureGuard collapsedKeys raw_surface_signature_term
  raw_surface_signature_message (.app1 6 (.atom 1000053)) = false := by decide
example : raw_surface_projected_trace_result.isSome = true := by decide
example : runProjectedTrace collapsedMessages raw_surface_shared_trace_rules
  raw_surface_shared_trace_ops raw_surface_shared_trace_initial = none := by decide
example : runProjectedTrace missingAtomInverse raw_surface_shared_trace_rules
  raw_surface_shared_trace_ops raw_surface_shared_trace_initial = none := by decide
example (signature message publicKey : GroundTerm)
    (h : projectedSignatureGuard raw_surface_signature_bridge signature message publicKey = true) :
    surfaceSignatureGuard raw_surface_signature_bridge signature message publicKey = true :=
  projected_signature_guard_sound raw_surface_signature_bridge signature message publicKey h

def receivedChallenge (value : Nat) : Nat → Option Message :=
  fun n => if n = {challenge} then some (.atom value) else none
def emptySignatureMachine : Machine Message :=
  ⟨⟨fun _ => none, [], fun _ => false⟩, [], 99⟩
def signatureContexts (_actor : Nat) : KeyContext := ⟨[⟨{owner}, {key_id}⟩], []⟩
example : (runSourceMachine (fun _ => []) signatureContexts
  (source_machine_{segment} (fun _ => 0) (receivedChallenge 10)) emptySignatureMachine).isSome = true := by decide
example : (runSourceMachine (fun _ => []) signatureContexts
  (source_machine_{segment} (fun _ => 0) (fun _ => none)) emptySignatureMachine).isNone = true := by decide
example : (runTargetMachine (fun _ => []) signatureContexts
  (target_machine_{segment} (fun _ => 0) (receivedChallenge 10))
  (encodeMachine emptySignatureMachine)).isSome = true := by decide
"""
        probe.write_text(exported["lean_source"] + suffix, encoding="utf-8")
        checked = run_development_lean([LeanKernelClient.discover().lake_path, str(probe)], cwd=root,
            env={**os.environ, "LEAN_PATH": str(output / "build")}, capture_output=True,
            text=True, encoding="utf-8", timeout=30)
        assert checked.returncode == 0, checked.stdout + checked.stderr

        first_route, second_route = exported["message_routes"]
        bob_challenge = first_route["sender_segment_index"]
        alice_response = first_route["receiver_segment_index"]
        bob_verify = second_route["receiver_segment_index"]
        bob_commit = next(i for i, row in enumerate(exported["machine_segments"])
                          if row["step_id"] == "BobCommitLater")
        alice = exported["owner_slots"]["Alice"]
        bob = exported["owner_slots"]["Bob"]
        verified = exported["value_slots"]["verified_auth"]
        event_count = 2
        trace_probe = output / "0/HonestRouteTrace.lean"
        suffix = f"""
def honestPolicy (_state : Nat) : List Nat := [{bob}]
def honestContexts (actor : Nat) : KeyContext :=
  if actor = {alice} then ⟨[⟨{owner}, {key_id}⟩], []⟩ else ⟨[], [⟨{owner}, {key_id}⟩]⟩
def honestStart : Machine Message :=
  ⟨⟨fun _ => none, [], fun _ => false⟩, [], {bob}⟩
def publicOnlyAttacker : KeyContext := ⟨[], [⟨{owner}, {key_id}⟩]⟩
def sourceObservedChallenge : Option (Knowledge Message) := do
  let m0 ← runSourceMachine honestPolicy honestContexts
    (source_machine_{bob_challenge} (fun _ => 0) (fun _ => none)) honestStart
  let packet ← sourcePacket message_route_references_0 m0.runtime
  pure (sourceObservePacket [] packet)
def sourceChallengeForgery : Option (Knowledge Message) := do
  let knowledge ← sourceObservedChallenge
  sourceKnowledgeClosure publicOnlyAttacker [.sign 0 ⟨{owner}, {key_id}⟩] knowledge
def sourceHonestTrace : Option (Machine Message) := do
  let m0 ← runSourceMachine honestPolicy honestContexts
    (source_machine_{bob_challenge} (fun _ => 0) (fun _ => none)) honestStart
  let network0 ← sourceEnqueue message_route_references_0 m0 []
  let delivered1 ← sourceDeliver {alice} 0 network0 m0
  let m1 ← runSourceMachine honestPolicy honestContexts
    (List.drop 1 (source_machine_{alice_response} (fun _ => 0) (fun _ => none)))
    delivered1.2
  let network1 ← sourceEnqueue message_route_references_1 m1 delivered1.1
  let delivered2 ← sourceDeliver {bob} 0 network1 m1
  let m2 ← runSourceMachine honestPolicy honestContexts
    (List.drop 1 (source_machine_{bob_verify} (fun _ => 0) (fun _ => none)))
    delivered2.2
  runSourceMachine honestPolicy honestContexts
    (source_machine_{bob_commit} (fun _ => 0) (fun _ => none)) m2
def targetVerifiedTrace : Option (Machine Target) := do
  let m0 ← runTargetMachine honestPolicy honestContexts
    (target_machine_{bob_challenge} (fun _ => 0) (fun _ => none)) (encodeMachine honestStart)
  let network0 ← targetEnqueue message_route_references_0 m0 []
  let delivered1 ← targetDeliver {alice} 0 network0 m0
  let m1 ← runTargetMachine honestPolicy honestContexts
    (List.drop 1 (target_machine_{alice_response} (fun _ => 0) (fun _ => none)))
    delivered1.2
  let network1 ← targetEnqueue message_route_references_1 m1 delivered1.1
  let delivered2 ← targetDeliver {bob} 0 network1 m1
  let m2 ← runTargetMachine honestPolicy honestContexts
    (List.drop 1 (target_machine_{bob_verify} (fun _ => 0) (fun _ => none)))
    delivered2.2
  pure m2
def targetHonestTrace : Option (Machine Target) := do
  let m2 ← targetVerifiedTrace
  runTargetMachine honestPolicy honestContexts
    (target_machine_{bob_commit} (fun _ => 0) (fun _ => none)) m2
example : raw_state_frame_0.isSome = true := by decide
example : raw_state_frame_1.isSome = true := by decide
example : targetVerifiedTrace.map (fun m => m.pool) =
  raw_state_frame_1.map (fun frame => [frame]) := by decide
example : (runTargetMachine honestPolicy honestContexts
  (target_machine_{bob_challenge} (fun _ => 0) (fun _ => none)) (encodeMachine honestStart)).map
  (fun m => m.pool) = raw_state_frame_0.map (fun frame => [frame]) := by decide
example : sourceHonestTrace.isSome = true := by decide
example : targetHonestTrace.isSome = true := by decide
example : sourceObservedChallenge.isSome = true := by decide
example : sourceChallengeForgery = none := by decide
example : sourceHonestTrace.map (fun m => m.runtime.verified {verified}) = some true := by decide
example : targetHonestTrace.map (fun m => m.runtime.verified {verified}) = some true := by decide
example : sourceHonestTrace.map (fun m => m.runtime.events.length) = some {event_count} := by decide
example : targetHonestTrace.map (fun m => m.runtime.events.length) = some {event_count} := by decide
"""
        trace_probe.write_text(exported["lean_source"] + suffix, encoding="utf-8")
        checked = run_development_lean([LeanKernelClient.discover().lake_path, str(trace_probe)], cwd=root,
            env={**os.environ, "LEAN_PATH": str(output / "build")}, capture_output=True,
            text=True, encoding="utf-8", timeout=30)
        assert checked.returncode == 0, checked.stdout + checked.stderr

    if case == "public":
        # The actual persistent fact includes a fixed public identity. Reading
        # a different literal must fail; do not assign the expected atom first.
        exported = json.loads((output / "0/export.json").read_text(encoding="utf-8"))
        route_id = next(i for i, r in enumerate(exported["state_declarations"])
                        if r["kind"] == "read_persistent_state")
        slot = exported["value_slots"]["alice_id"]
        probe = output / "0/PublicRead.lean"
        prefix = exported["lean_source"]
        suffix = f"""
def publicReadInitial (atom : Nat) : Machine Message :=
  ⟨⟨fun _ => none, [], fun _ => false⟩,
   [⟨source_state_header_{route_id}, source_state_layout_{route_id}, [.message (.atom atom)]⟩], 1⟩
example : (runSourceMachine (fun _ => [1]) (fun _ => ⟨[], []⟩)
  (source_machine_0 (fun _ => 0) (fun _ => none)) (publicReadInitial {slot})).isSome = true := by decide
example : (runSourceMachine (fun _ => [1]) (fun _ => ⟨[], []⟩)
  (source_machine_0 (fun _ => 0) (fun _ => none)) (publicReadInitial 999999)).isNone = true := by decide
example : (runTargetMachine (fun _ => [1]) (fun _ => ⟨[], []⟩)
  (target_machine_0 (fun _ => 0) (fun _ => none)) (encodeMachine (publicReadInitial 999999))).isNone = true := by decide
"""
        probe.write_text(prefix + suffix, encoding="utf-8")
        checked = run_development_lean([LeanKernelClient.discover().lake_path, str(probe)], cwd=root,
            env={**os.environ, "LEAN_PATH": str(output / "build")}, capture_output=True,
            text=True, encoding="utf-8", timeout=30)
        assert checked.returncode == 0, checked.stdout + checked.stderr

        # Saving a public constant must not require it in local variables.
        data = evidence("public")
        env, plan = data["requirement_environment"], data["semantic_action_plan"]
        next(s for s in env["states"] if s["id"] == "Record")["initial"] = False
        plan["steps"][1]["operations"][1] = {"kind": "create_state", "state_id": "Record"}
        data["compiled_protocol"] = compile_semantic_action_plan(plan, env)["compiled_protocol"]
        saved = export(data)
        save_probe = output / "0/PublicSave.lean"
        suffix = f"""
def emptyPublicMachine : Machine Message := ⟨⟨fun _ => none, [], fun _ => false⟩, [], 1⟩
example : (runSourceMachine (fun _ => [1]) (fun _ => ⟨[], []⟩)
  (source_machine_0 (fun _ => 0) (fun _ => none)) emptyPublicMachine).map
  (fun m => m.pool.map (fun f => f.cells)) = some [[.message (.atom {slot})]] := by decide
example : (runTargetMachine (fun _ => [1]) (fun _ => ⟨[], []⟩)
  (target_machine_0 (fun _ => 0) (fun _ => none)) (encodeMachine emptyPublicMachine)).map
  (fun m => m.pool.map (fun f => f.cells)) = some [[.message (.atom {slot})]] := by decide
"""
        save_probe.write_text(saved["lean_source"] + suffix, encoding="utf-8")
        checked = run_development_lean([LeanKernelClient.discover().lake_path, str(save_probe)], cwd=root,
            env={**os.environ, "LEAN_PATH": str(output / "build")}, capture_output=True,
            text=True, encoding="utf-8", timeout=30)
        assert checked.returncode == 0, checked.stdout + checked.stderr


def shared_state_and_network_fixture():
    env, plan = comparison_fixture()
    env["states"].append({"id": "PendingSecret", "owner": "Alice", "access_roles": ["Alice", "Bob"],
                          "persistent": False, "initial": False, "fields": ["secret"]})
    plan["steps"][0]["operations"].insert(2, {"kind": "create_state", "state_id": "PendingSecret"})
    plan["steps"][1]["operations"][1] = {"kind": "consume_state", "state_id": "PendingSecret"}
    return env, plan


def test_implicit_shared_state_network_binding_cannot_compile_export_or_claim_refinement(tmp_path):
    env, plan = shared_state_and_network_fixture()
    for entry in (lambda: compile_semantic_action_plan(plan, env),
                  # An unrelated, valid compiled artifact cannot authorize the
                  # ambiguous source plan or produce a refinement export.
                  lambda: export_lean_blocks(env, plan, evidence()['compiled_protocol'])):
        with pytest.raises(SemanticActionError) as rejected:
            entry()
        assert rejected.value.code == 'capability.ambiguous_state_evidence_binding'
        assert rejected.value.path == 'steps[1].operations[1]'
    from sylph_tr.runtime.workflow.semantic_action_pipeline import (
        run_semantic_action_pipeline, SemanticActionPipelineConfig)
    result = run_semantic_action_pipeline(run_id='ambiguous-shared-binding',
        requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(tamarin='MUST_NOT_RUN', artifact_dir=tmp_path))
    assert result['status'] == 'semantic_action_rejected'
    assert result['diagnostic']['code'] == 'capability.ambiguous_state_evidence_binding'
    assert not result['accepted'] and not result['semantic_fidelity_passed']
    assert not result.get('certification_unlocked') and not result.get('full_refinement_proved')
    assert 'proof_queue' not in result and 'rule_seal_report' not in result


def explicit_state_network_comparison_fixture():
    """A new explicit plan, not an upgrade of the rejected implicit fixture.

    Independent state/network observations use different refs. Projection and
    an actual equality guard express their required correspondence.
    """
    env, plan = comparison_fixture()
    env['values'].extend([
        {'id': 'secret_frame', 'type': {'kind': 'Pair', 'items': [
            {'kind': 'Nonce'}, {'kind': 'Agent'}]}, 'creator': None, 'public': False},
        {'id': 'recovered_secret', 'type': {'kind': 'Nonce'}, 'creator': None, 'public': False},
    ])
    env['states'].append({'id': 'PendingSecret', 'owner': 'Alice', 'access_roles': ['Alice', 'Bob'],
        'persistent': False, 'initial': False, 'fields': ['secret_frame']})
    plan['steps'][0]['operations'][2:2] = [
        {'kind': 'build_pair', 'left_ref': 'secret', 'right_ref': 'alice_id', 'output_ref': 'secret_frame'},
        {'kind': 'create_state', 'state_id': 'PendingSecret'},
    ]
    plan['steps'][1]['operations'][1:2] = [
        {'kind': 'consume_state', 'state_id': 'PendingSecret'},
        {'kind': 'project_pair', 'pair_ref': 'secret_frame', 'index': 0, 'output_ref': 'recovered_secret'},
        {'kind': 'compare_bound_field', 'left_ref': 'secret', 'right_ref': 'recovered_secret'},
    ]
    return env, plan


def test_explicit_projection_and_guard_bind_independent_state_and_network_observations():
    env, plan = explicit_state_network_comparison_fixture()
    compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    rule = next(r for r in compiled["codegen_units"] if r.get("name") == "Step_RecoverSecret")
    state = next(f for f in rule["premises"] if f["name"] == "State_PendingSecret")
    incoming = next(f for f in rule["premises"] if f["name"] == "In")
    assert state["arguments"] == ["'Alice'", "secret_frame"]
    assert incoming["arguments"] == ["secret"]
    assert rule['let_bindings'] == [{'name': 'recovered_secret', 'term': 'fst(secret_frame)'}]
    assert {'name': 'Eq', 'arguments': ['secret', 'recovered_secret'], 'persistent': False} in rule['actions']
    producer = next(r for r in compiled['codegen_units'] if r.get('name') == 'Step_SendSecret')
    assert {'name': 'secret_frame', 'term': '<~secret, \'alice_id\'>'} in producer['let_bindings']
    assert next(s for s in env["states"] if s["id"] == "PendingSecret")["fields"] == ["secret_frame"]
    assert next(m for m in env["messages"] if m["id"] == "Delivery")["fields"] == ["secret"]
    report = export_lean_blocks(env, plan, compiled)
    assert not report["full_refinement_proved"]
    assert not report['certification_unlocked']
    assert any(s["step_id"] == "RecoverSecret" and s["source_operation_indices"] == [1, 2, 3]
               for s in report["machine_segments"])
    segment = next(s for s in report["machine_segments"] if s["step_id"] == "RecoverSecret")
    assert [i["kind"] for i in segment["source_items"]] == ["receive", "state", "block"]
    block = report['blocks'][segment['source_items'][-1]['block_index']]
    assert [op['kind'] for op in block['source_instructions']] == ['assign', 'requireEqual']
    assert segment["normalized_input_operation_index"] == 0


@pytest.mark.real_lean
def test_shared_network_input_and_state_value_execute_only_when_equal(tmp_path):
    root = Path(__file__).resolve().parents[2]
    LeanKernelClient.discover()
    env, plan = explicit_state_network_comparison_fixture()
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"requirement_environment": env, "semantic_action_plan": plan,
                                "compiled_protocol": compile_semantic_action_plan(plan, env)["compiled_protocol"]}), encoding="utf-8")
    run = subprocess.run([sys.executable, str(root / "tools/evaluation/run_lean_block_bridge.py"),
                          "--evidence", str(path), "--negative-control"], cwd=root,
        env={**os.environ, "PYTHONPATH": str(root / "src"), "PYTHONIOENCODING": "utf-8"},
        capture_output=True, text=True, encoding="utf-8", timeout=90)
    assert run.returncode == 0, run.stdout + run.stderr
    output = Path(run.stdout.strip().splitlines()[-1])
    exported = json.loads((output / "0/export.json").read_text(encoding="utf-8"))
    probe = output / "0/SharedInputState.lean"
    secret_slot = exported["value_slots"]["secret"]
    fresh_atom = exported["fresh_declarations"][0]["finite_witness_atom"]
    producer = next(i for i, s in enumerate(exported["machine_segments"]) if s["step_id"] == "SendSecret")
    consumer = next(i for i, s in enumerate(exported["machine_segments"]) if s["step_id"] == "RecoverSecret")
    route = next(i for i, r in enumerate(exported["state_declarations"]) if r["kind"] == "create_state")
    suffix = f"""
def startShared : Machine Message :=
  ⟨⟨fun _ => none, [], fun _ => false⟩, [], 0⟩
def inputShared (value : Nat) : Nat → Option Message :=
  fun n => if n = {secret_slot} then some (.atom value) else none
def sharedProgram (value : Nat) : List SourceOp :=
  source_machine_{producer} (fun _ => 0) (fun _ => none) ++
  source_machine_{consumer} (fun _ => 0) (inputShared value)
example : (runSourceMachine (fun _ => [0, 1]) (fun _ => ⟨[], []⟩)
  (sharedProgram {fresh_atom}) startShared).isSome = true := by decide
example : (runSourceMachine (fun _ => [0, 1]) (fun _ => ⟨[], []⟩)
  (sharedProgram 20) startShared).isNone = true := by decide
example : (runTargetMachine (fun _ => [0, 1]) (fun _ => ⟨[], []⟩)
  ((sharedProgram 20).map compileOp) (encodeMachine startShared)).isNone = true := by decide
"""
    probe.write_text(exported["lean_source"] + suffix, encoding="utf-8")
    checked = run_development_lean([LeanKernelClient.discover().lake_path, str(probe)], cwd=root,
        env={**os.environ, "LEAN_PATH": str(output / "build")}, capture_output=True,
        text=True, encoding="utf-8", timeout=30)
    assert checked.returncode == 0, checked.stdout + checked.stderr
