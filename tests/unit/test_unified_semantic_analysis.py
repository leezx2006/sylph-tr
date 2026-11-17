"""Host observations, not model claims, bind analysis and repair locations."""
from copy import deepcopy
import json

import pytest

from unit.test_semantic_action_plan import base_environment, base_plan
from sylph_tr.generation.planning.semantic_action_context import dependency_context
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan


def analysis(env=None, plan=None, **kwargs):
    return dependency_context(env or base_environment(), plan=plan or base_plan(),
        candidate_id="public-test-candidate", max_chars=200000, **kwargs)["semantic_analysis"]


def operation(result, step, kind):
    return next(r for r in result["records"] if r["location"]["source_step_id"] == step and r["kind"] == kind)


def test_received_key_integrity_check_is_analyzed_without_identity_authentication():
    from unit.test_semantic_action_plan import received_signature_fixture
    env, plan = received_signature_fixture()
    row = operation(analysis(env, plan), 'BobAccept', 'verify_received_signature')
    assert row['result'] == 'satisfied'
    assert {item['ref'] for item in row['inputs']} == {'auth_transcript', 'alice_signature', 'advertised_key'}
    assert row['facts']['verification']['applicable'] is True
    assert row['facts']['capability']['declared_key']['trust_source'] == 'network'
    assert row['event_obligation'] is None


def test_actual_checked_bindings_distinguish_same_ref_in_two_roles():
    result = analysis()
    signer = operation(result, "AliceResponse", "sign_registered")
    verifier = operation(result, "BobAccept", "verify_registered_signature")
    a = next(i for i in signer["inputs"] if i["ref"] == "auth_transcript")
    b = next(i for i in verifier["inputs"] if i["ref"] == "auth_transcript")
    assert a["local_token"] != b["local_token"]
    assert signer["result"] == verifier["result"] == "satisfied"
    assert set(signer["facts"]) == {"data", "capability", "verification", "state"}
    assert not any(e["source"] == signer["occurrence_id"] and e["target"] == verifier["occurrence_id"] and e["kind"] == "local_value" for e in result["edges"])


def test_failed_operation_and_unchecked_suffix_are_not_success():
    plan = base_plan()
    plan["steps"][2]["operations"][3]["key_ref"] = "alice_sk"
    result = analysis(plan=plan)
    failed = operation(result, "BobAccept", "verify_registered_signature")
    tail = operation(result, "BobAccept", "emit_commit")
    assert failed["result"] == "unsatisfied"
    assert failed["constraint_id"] == "type.verification_key"
    assert failed["next_actions"] == ["authorized_local_repair", "stop"]
    assert tail["result"] == "unknown"
    assert tail["facts"]["verification"]["result"] == "unknown"


def test_state_premise_reordering_preserves_source_location():
    plan = base_plan()
    ops = plan["steps"][2]["operations"]
    consume = ops.pop(0)
    ops.insert(3, consume)
    result = analysis(plan=plan)
    consume_record = operation(result, "BobAccept", "consume_state")
    assert consume_record["location"]["source_operation_index"] == 3
    assert consume_record["location"]["scheduled_operation_index"] == 1
    assert consume_record["result"] == "satisfied"
    assert consume_record["facts"]["state"]["before_available"] is True
    assert consume_record["facts"]["state"]["after_available"] is False


def test_duplicate_operations_have_distinct_deterministic_occurrences():
    plan = base_plan()
    compare = {"kind": "compare_bound_field", "left_ref": "challenge", "right_ref": "challenge"}
    plan["steps"][1]["operations"][1:1] = [compare, deepcopy(compare)]
    result = analysis(plan=plan)
    rows = [r for r in result["records"] if r["kind"] == "compare_bound_field"]
    assert len({r["occurrence_id"] for r in rows}) == 2
    assert [r["location"]["source_operation_index"] for r in rows] == [1, 2]
    assert result == analysis(plan=plan)


def test_explicit_message_and_state_edges_are_not_authentication_claims():
    result = analysis()
    send = operation(result, "AliceResponse", "send_message")
    receive = operation(result, "BobAccept", "receive_message")
    message_edges = [e for e in result["edges"] if e["source"] == send["occurrence_id"] and e["target"] == receive["occurrence_id"]]
    assert len(message_edges) == 1
    assert message_edges[0]["kind"] == "declared_message"
    assert message_edges[0]["authority"] == "requirement_declaration_not_sender_authentication"
    assert any(e["kind"] == "state_resource" for e in result["edges"])


def test_network_key_remains_rejected_and_guidance_cannot_claim_trust():
    env = base_environment()
    env["keys"][1]["trust_source"] = "network"
    result = analysis(env=env)
    row = operation(result, "BobAccept", "verify_registered_signature")
    assert row["result"] == "unsatisfied"
    assert row["facts"]["capability"]["declared_key"]["trust_source"] == "network"
    assert row["facts"]["capability"]["result"] == "unsatisfied"


def test_candidate_identity_changes_without_accepting_supplied_analysis():
    env, plan = base_environment(), base_plan()
    first = analysis(env, plan)
    plan["steps"][1]["operations"].insert(1, {"kind": "compare_bound_field", "left_ref": "challenge", "right_ref": "challenge"})
    second = analysis(env, plan)
    assert first["binding"]["input_sha256"] != second["binding"]["input_sha256"]
    assert first["binding"]["public_requirement_sha256"] == second["binding"]["public_requirement_sha256"]
    forged = deepcopy(plan)
    forged["semantic_analysis"] = first
    rejected = analysis(env, forged)
    assert rejected["status"] == "rejected"
    assert not any(r["result"] == "satisfied" for r in rejected["records"])


def test_bounded_context_marks_analysis_incomplete_and_never_claims_full_graph():
    view = dependency_context(base_environment(), plan=base_plan(), candidate_id="c", max_chars=3000)
    assert view["semantic_analysis"]["complete"] is False
    assert view["semantic_analysis"]["omissions"]["count"] > 0
    assert view["omissions"]["count"] > 0


def test_plaintext_and_hash_receive_remains_legal():
    env, plan = base_environment(), base_plan()
    env["values"].append({"id": "challenge_hash", "type": {"kind": "Hash", "message_type": {"kind": "Challenge"}}, "creator": None, "public": False})
    env["messages"][0]["fields"].append("challenge_hash")
    plan["steps"][0]["operations"].insert(1, {"kind": "hash_value", "input_ref": "challenge", "output_ref": "challenge_hash"})
    assert compile_semantic_action_plan(plan, env)["compiled_protocol"]["local_derivability"]["passed"]
    row = operation(analysis(env, plan), "AliceResponse", "receive_message")
    assert {v["ref"] for v in row["outputs"]} == {"challenge", "challenge_hash"}


def test_unavailable_state_not_replaced_by_known_fields():
    plan = base_plan()
    plan["steps"][2]["operations"].insert(1, {"kind": "consume_state", "state_id": "PendingChallenge"})
    result = analysis(plan=plan)
    failed = [r for r in result["records"] if r["constraint_id"] == "lifecycle.state_unavailable"]
    assert len(failed) == 1
    assert failed[0]["facts"]["state"]["before_available"] is False
    assert any(v["ref"] == "challenge" for v in failed[0]["facts"]["data"]["available_values"])


def test_initial_guidance_reports_no_uncomputed_prefix_as_satisfied():
    result = dependency_context(base_environment(), candidate_id="initial", max_chars=200000)["semantic_analysis"]
    assert result["status"] == "not_run"
    assert not result["records"]
    assert result["prefix_status"] == "unknown_not_yet_generated"


def test_unrelated_premise_failure_does_not_claim_every_fact_failed():
    plan = base_plan()
    plan["steps"][2]["operations"][3]["key_ref"] = "alice_sk"
    row = operation(analysis(plan=plan), "BobAccept", "verify_registered_signature")
    assert row["facts"]["data"]["result"] == "unknown"
    assert row["facts"]["capability"]["result"] == "unsatisfied"
    assert row["facts"]["verification"]["result"] == "unknown"


def test_only_signature_received_does_not_invent_message_binding():
    plan = base_plan()
    del plan["steps"][2]["operations"][2]
    row = operation(analysis(plan=plan), "BobAccept", "verify_registered_signature")
    assert row["constraint_id"] == "scope.unbound_value"
    assert next(v for v in row["inputs"] if v["ref"] == "auth_transcript")["local_token"] is None
    assert next(v for v in row["inputs"] if v["ref"] == "alice_signature")["local_token"] is not None


def test_only_hash_received_does_not_invent_preimage_binding():
    env, plan = base_environment(), base_plan()
    env["security_goals"] = []
    env["values"].append({"id": "challenge_hash", "type": {"kind": "Hash", "message_type": {"kind": "Challenge"}}, "creator": None, "public": False})
    env["messages"] = [{"id": "HashMessage", "sender": "Bob", "receiver": "Alice", "fields": ["challenge_hash"]}]
    plan["steps"] = [
        {"step_id": "BobHash", "role": "Bob", "operations": [
            {"kind": "fresh_value", "value_ref": "challenge"},
            {"kind": "hash_value", "input_ref": "challenge", "output_ref": "challenge_hash"},
            {"kind": "send_message", "message_id": "HashMessage"}]},
        {"step_id": "AliceCannotRecover", "role": "Alice", "operations": [
            {"kind": "receive_message", "message_id": "HashMessage"},
            {"kind": "hash_value", "input_ref": "challenge", "output_ref": "challenge_hash"},
            {"kind": "terminate"}]}]
    row = operation(analysis(env, plan), "AliceCannotRecover", "hash_value")
    assert row["constraint_id"] == "scope.unbound_value"
    assert row["inputs"] == [{"ref": "challenge", "local_token": None}]


def test_network_verified_shape_does_not_enter_host_evidence():
    env, plan = base_environment(), base_plan()
    env["values"][-1]["public"] = True
    env["messages"][1]["fields"].append("verified_auth")
    del plan["steps"][2]["operations"][3]
    row = operation(analysis(env, plan), "BobAccept", "emit_commit")
    assert row["constraint_id"] == "event.commit_before_verification"
    assert "verified_auth" not in row["facts"]["verification"]["before"]


@pytest.mark.parametrize("carry_message", [False, True])
def test_verification_state_transfer_requires_same_carried_message(carry_message):
    env, plan = base_environment(), base_plan()
    fields = ["challenge", "verified_auth"] + (["auth_transcript"] if carry_message else [])
    env["states"].append({"id": "VerifiedPending", "owner": "Bob", "access_roles": ["Bob"],
        "persistent": False, "initial": False, "fields": fields})
    plan["steps"][2]["operations"] = plan["steps"][2]["operations"][:4] + [{"kind": "create_state", "state_id": "VerifiedPending"}]
    suffix = [{"kind": "consume_state", "state_id": "VerifiedPending"}]
    if not carry_message:
        suffix.append({"kind": "build_transcript", "output_ref": "auth_transcript", "components": ["alice_id", "bob_id", "challenge"]})
    suffix += [{"kind": "emit_commit", "event_id": "BobCommit"}, {"kind": "terminate"}]
    plan["steps"].append({"step_id": "BobFinish", "role": "Bob", "operations": suffix})
    row = operation(analysis(env, plan), "BobFinish", "emit_commit")
    proof = row["facts"]["verification"]["before"]["verified_auth"]
    if carry_message:
        assert row["result"] == "satisfied"
        message = next(v["local_token"] for v in row["inputs"] if v["ref"] == "auth_transcript")
        assert proof["message_token"] == message
    else:
        assert row["constraint_id"] == "event.verification_binding_lost"
        assert proof["message_token"] is None


def test_host_phase_split_keeps_every_original_operation_identity():
    env, plan = base_environment(), base_plan()
    env["messages"].append({"id": "Greeting", "sender": "Alice", "receiver": "Bob", "fields": ["alice_id"]})
    plan["steps"][1]["operations"].insert(0, {"kind": "send_message", "message_id": "Greeting"})
    plan["steps"][0]["operations"].insert(0, {"kind": "receive_message", "message_id": "Greeting"})
    result = analysis(env, plan)
    greeting = next(r for r in result["records"] if r["message_id"] == "Greeting" and r["kind"] == "send_message")
    assert greeting["location"]["source_step_id"] == "AliceResponse"
    assert greeting["location"]["source_operation_index"] == 0
    assert greeting["location"]["scheduled_step_id"] == "AliceResponse__host_presend"
    assert greeting["result"] == "satisfied"
    assert all(r["result"] == "satisfied" for r in result["records"])
    assert len(result["records"]) == sum(len(s["operations"]) for s in plan["steps"])


def test_unsupported_operation_never_becomes_checked_or_editable():
    plan = base_plan()
    plan["steps"][1]["operations"][1]["kind"] = "magic_unhash"
    row = operation(analysis(plan=plan), "AliceResponse", "magic_unhash")
    assert row["result"] == "unsupported"
    assert row["next_actions"] == ["stop_unsupported"]


def test_public_context_does_not_expose_hidden_property_schedule_reference():
    env = base_environment()
    env["security_goals"][0]["id"] = "HiddenAssessmentGoalNeverSend"
    env["security_goals"][0].update(running_event="PublicRunning", commit_event="PublicCommit")
    env["events"] += [
        {"id": "PublicRunning", "kind": "running", "arguments": ["alice_id", "bob_id"], "guard_verified": []},
        {"id": "PublicCommit", "kind": "commit", "arguments": ["alice_id", "bob_id"], "guard_verified": ["verified_auth"]}]
    env["states"].append({"id": "VerifiedPending", "owner": "Bob", "access_roles": ["Bob"],
        "persistent": False, "initial": False, "fields": ["auth_transcript", "verified_auth"]})
    plan = base_plan()
    plan["steps"][2]["operations"][-1] = {"kind": "create_state", "state_id": "VerifiedPending"}
    plan["steps"] += [
        {"step_id": "AliceObservation", "role": "Alice", "operations": [{"kind": "emit_running", "event_id": "PublicRunning"}]},
        {"step_id": "BobObservation", "role": "Bob", "operations": [
            {"kind": "consume_state", "state_id": "VerifiedPending"},
            {"kind": "emit_commit", "event_id": "PublicCommit"}, {"kind": "terminate"}]}]
    view = dependency_context(env, plan=plan, candidate_id="public", max_chars=200000)
    assert "HiddenAssessmentGoalNeverSend" not in json.dumps(view)


@pytest.mark.parametrize("field", ["state_id", "key_ref", "message_id"])
def test_malformed_reference_is_diagnostic_not_analysis_crash(field):
    plan = base_plan()
    kind = {"state_id": "consume_state", "key_ref": "verify_registered_signature", "message_id": "receive_message"}[field]
    operation_to_change = next(o for o in plan["steps"][2]["operations"] if o["kind"] == kind)
    operation_to_change[field] = ["not", "an", "identifier"]
    result = analysis(plan=plan)
    assert result["status"] == "rejected"
    assert operation(result, "BobAccept", kind)["result"] != "satisfied"


def test_plain_data_operation_does_not_claim_to_have_verified_a_signature():
    row = operation(analysis(), "BobChallenge", "fresh_value")
    assert row["facts"]["verification"]["applicable"] is False
    assert row["facts"]["verification"]["result"] == "unknown"
