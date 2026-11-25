"""Admission is a language boundary, never a proof or fidelity certificate."""
from copy import deepcopy

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.semantic_action_plan import (
    SemanticActionError, compile_semantic_action_plan, validate_requirement_environment,
)
from unit.test_semantic_action_plan import base_environment, base_plan


def bounded_fixture():
    env, plan = base_environment(), base_plan()
    env["security_goals"][0].update(id="PeerAgreement", kind="noninjective_agreement")
    env["events"][0]["emitter_roles"] = ["Alice"]
    env["events"][1]["emitter_roles"] = ["Bob"]
    env["translation_profile"] = {
        "schema_version": "sylph-tr.translation-profile/1.0",
        "profile_id": "signed-authentication-v1",
        "threat_model": {"network": "active", "signing_keys": "uncompromised"},
        "identity_bindings": {"Alice": "alice_id", "Bob": "bob_id"},
    }
    return env, plan


def test_supported_input_is_fully_compiled_and_profile_is_identity_bound():
    env, plan = bounded_fixture()
    original = deepcopy(env)
    result = compile_semantic_action_plan(plan, env)
    normalized = validate_requirement_environment(env).normalized
    assert normalized["translation_profile"] == original["translation_profile"]
    assert result["typed_action_ir"]["requirement_sha256"] == canonical_sha256(normalized)
    properties = result["compiled_protocol"]["property_ast"]["properties"]
    assert [(p["id"], p["kind"]) for p in properties] == [
        ("HostDerivedExecutability", "exists_trace"),
        ("PeerAgreement", "noninjective_agreement"),
        ("ProfileTriggerReachable_PeerAgreement", "exists_trace"),
    ]
    assert env == original  # Admission cannot rewrite the user's contract.


def test_trigger_reachability_uses_actual_compiled_commit_parameters():
    env, plan = bounded_fixture()
    result = compile_semantic_action_plan(plan, env)
    properties = result["protocol_dsl"]["security_properties"]
    auth = next(p for p in properties if p["id"] == "PeerAgreement")
    witness = next(p for p in properties if p["id"] == "ProfileTriggerReachable_PeerAgreement")
    assert witness["events"] == [auth["events"][1]]
    assert witness["events"][0]["arguments"][0] == {
        "kind": "public_constant", "value": "alice_id", "type": "agent",
    }


@pytest.mark.parametrize("change,code", [
    ("third_role", "profile.roles"), ("persistent", "profile.state"),
    ("initial_state", "profile.state"), ("cross_role_state", "profile.state"),
    ("network_key", "profile.keys"), ("extra_key", "requirement.key_pair"),
    ("injective", "profile.goals"), ("no_goals", "profile.goals"),
    ("exists_only", "profile.goals"), ("compromise", "profile.threat_model"),
    ("identity_alias", "profile.identity"), ("missing_identity", "profile.identity"),
    ("unrestricted_emitter", "profile.events"), ("future_version", "profile.version"),
    ("extra_profile_field", "profile.fields"), ("different_field_order", "requirement.agreement_correspondence_required"),
    ("extra_unused_value", "profile.type"),
])
def test_out_of_scope_input_is_rejected_not_simplified(change, code):
    env, plan = bounded_fixture()
    if change == "third_role": env["roles"].append({"id": "Carol", "initial_values": []})
    if change == "persistent": env["states"][0]["persistent"] = True
    if change == "initial_state": env["states"][0]["initial"] = True
    if change == "cross_role_state": env["states"][0]["access_roles"].append("Alice")
    if change == "network_key": env["keys"][1]["trust_source"] = "network"
    if change == "extra_key":
        key = deepcopy(env["keys"][0]); key["id"] = "another_sk"; env["keys"].append(key)
    if change == "injective": env["security_goals"][0]["kind"] = "injective_agreement"
    if change == "no_goals": env["security_goals"] = []
    if change == "exists_only": env["security_goals"][0]["kind"] = "exists_trace"
    if change == "compromise": env["translation_profile"]["threat_model"]["signing_keys"] = "reveal_after_completion"
    if change == "identity_alias": env["translation_profile"]["identity_bindings"]["Alice"] = "bob_id"
    if change == "missing_identity": del env["translation_profile"]["identity_bindings"]["Alice"]
    if change == "unrestricted_emitter": del env["events"][0]["emitter_roles"]
    if change == "future_version": env["translation_profile"]["schema_version"] = "future"
    if change == "extra_profile_field": env["translation_profile"]["approved"] = True
    if change == "different_field_order": env["events"][1]["arguments"][:2] = ["bob_id", "alice_id"]
    if change == "extra_unused_value":
        env["values"].append({"id": "unused_dh", "type": {"kind": "DhExponent", "owner": "Alice"}, "creator": "Alice", "public": False})
    original = deepcopy(env)
    with pytest.raises(SemanticActionError) as failure:
        compile_semantic_action_plan(plan, env)
    assert failure.value.code == code
    assert env == original


def test_unknown_operation_is_rejected_by_profile_before_elaboration():
    env, plan = bounded_fixture()
    plan["steps"][0]["operations"].insert(0, {"kind": "future_crypto_operation"})
    with pytest.raises(SemanticActionError) as failure:
        compile_semantic_action_plan(plan, env)
    assert failure.value.code == "profile.operation"


def test_removing_profile_changes_identity_and_does_not_grant_bounded_status():
    env, plan = bounded_fixture()
    bounded = compile_semantic_action_plan(plan, env)
    del env["translation_profile"]
    legacy = compile_semantic_action_plan(plan, env)
    assert bounded["typed_action_ir"]["requirement_sha256"] != legacy["typed_action_ir"]["requirement_sha256"]
    assert not any(p["id"].startswith("ProfileTriggerReachable_") for p in legacy["protocol_dsl"]["security_properties"])


def test_profile_never_silently_interprets_free_text_compromise_assumptions():
    env, plan = bounded_fixture()
    env["provenance"] = {
        "schema_version": "sylph-tr.requirement-provenance/1.0", "source_kind": "trusted_import",
        "natural_language_sha256": "a" * 64, "requirement_semantic_plan_sha256": "b" * 64,
        "threat_assumptions": ["Reveal signing key after completion; require forward secrecy"],
        "modeling_abstractions": [],
    }
    with pytest.raises(SemanticActionError) as failure:
        compile_semantic_action_plan(plan, env)
    assert failure.value.code == "requirement_plan.threat_unsupported"


def test_focused_trigger_witness_cannot_replace_full_honest_execution():
    from sylph_tr.generation.protocol_dsl import validate_protocol_dsl
    env, plan = bounded_fixture()
    projection = compile_semantic_action_plan(plan, env)
    dsl = deepcopy(projection["protocol_dsl"])
    dsl["security_properties"] = [p for p in dsl["security_properties"] if p["id"] != "HostDerivedExecutability"]
    report = validate_protocol_dsl(dsl)
    assert not report["passed"]
    assert "dsl.honest_trace.witness_coverage" in {row["code"] for row in report["violations"]}


@pytest.mark.parametrize("unused", ["message", "state"])
def test_declared_protocol_steps_cannot_be_silently_omitted(unused):
    env, plan = bounded_fixture()
    if unused == "message":
        env["messages"].append({"id": "RequiredNotification", "sender": "Alice", "receiver": "Bob", "fields": ["alice_id"]})
    else:
        state = deepcopy(env["states"][0]); state["id"] = "RequiredPendingState"; env["states"].append(state)
    with pytest.raises(SemanticActionError) as failure:
        compile_semantic_action_plan(plan, env)
    assert failure.value.code == "profile.coverage"


def test_projection_api_cannot_bypass_profile_operation_gate():
    from sylph_tr.generation.semantic_action_plan import project_semantic_action_plan_to_protocol_dsl
    env, plan = bounded_fixture()
    plan["steps"][0]["operations"].insert(0, {"kind": "compare_bound_field", "left_ref": "alice_id", "right_ref": "bob_id"})
    with pytest.raises(SemanticActionError) as failure:
        project_semantic_action_plan_to_protocol_dsl(plan, env)
    assert failure.value.code == "profile.operation"


@pytest.mark.parametrize("case,code", [("secret_field", "profile.goals"), ("network_verified", "profile.messages"), ("public_verified", "profile.type")])
def test_irrelevant_goal_fields_and_local_capability_export_are_rejected(case, code):
    env, plan = bounded_fixture()
    if case == "secret_field": env["security_goals"][0]["secret_ref"] = "challenge"
    if case == "network_verified": env["messages"][1]["fields"].append("verified_auth")
    if case == "public_verified": env["values"][-1]["public"] = True
    with pytest.raises(SemanticActionError) as failure:
        validate_requirement_environment(env)
    assert failure.value.code == code


def test_llm_response_and_repair_schemas_offer_only_profile_operations():
    from sylph_tr.generation.semantic_action_plan import semantic_action_plan_contract, semantic_action_plan_patch_contract
    env, _ = bounded_fixture()
    schema = semantic_action_plan_contract(env)
    operations = schema["properties"]["steps"]["items"]["properties"]["operations"]["items"]["oneOf"]
    offered = {row["properties"]["kind"]["enum"][0] for row in operations}
    assert {"sign_registered", "verify_registered_signature", "consume_state"} <= offered
    assert not offered & {"compute_mac", "derive_session_key", "encrypt_registered", "read_persistent_state", "emit_secret", "project_pair"}
    transcript = next(row for row in operations if row["properties"]["kind"]["enum"] == ["build_transcript"])
    assert transcript["properties"]["components"]["minItems"] == 2
    patch = semantic_action_plan_patch_contract(env, failed_step_id="BobAccept")
    assert "compute_mac" not in str(patch)


def test_single_component_transcript_is_outside_binary_tuple_profile():
    env, plan = bounded_fixture()
    plan["steps"][1]["operations"][1]["components"] = ["alice_id"]
    with pytest.raises(SemanticActionError) as failure:
        compile_semantic_action_plan(plan, env)
    assert failure.value.code == "profile.operation"


def test_declared_transcript_relation_cannot_be_silently_omitted():
    env, plan = bounded_fixture()
    env["values"].append({"id": "required_context", "type": {"kind": "Transcript"}, "creator": None, "public": False})
    env["semantic_relations"] = {"transcripts": {"required_context": ["alice_id", "bob_id"]},
        "authentications": {}, "hash_bindings": {}, "dh_exchanges": {}}
    with pytest.raises(SemanticActionError) as failure:
        compile_semantic_action_plan(plan, env)
    assert failure.value.code == "profile.coverage"


def test_local_verified_capability_cannot_be_serialized_inside_transcript():
    env, plan = bounded_fixture()
    env["values"].append({"id": "ack", "type": {"kind": "Transcript"}, "creator": None, "public": False})
    plan["steps"][-1]["operations"].insert(-1, {
        "kind": "build_transcript", "output_ref": "ack", "components": ["bob_id", "verified_auth"],
    })
    with pytest.raises(SemanticActionError) as failure:
        compile_semantic_action_plan(plan, env)
    assert failure.value.code == "profile.local_capability"


def test_requirement_cannot_embed_verified_capability_in_transcript_relation():
    env, _ = bounded_fixture()
    env["values"].append({"id": "ack", "type": {"kind": "Transcript"}, "creator": None, "public": False})
    env["semantic_relations"] = {"transcripts": {"ack": ["bob_id", "verified_auth"]},
        "authentications": {}, "hash_bindings": {}, "dh_exchanges": {}}
    with pytest.raises(SemanticActionError) as failure:
        validate_requirement_environment(env)
    assert failure.value.code == "profile.local_capability"


def test_llm_transcript_component_choices_exclude_verified_capabilities():
    from sylph_tr.generation.semantic_action_plan import semantic_action_plan_contract
    env, _ = bounded_fixture()
    operations = semantic_action_plan_contract(env)["properties"]["steps"]["items"]["properties"]["operations"]["items"]["oneOf"]
    build = next(row for row in operations if row["properties"]["kind"]["enum"] == ["build_transcript"])
    assert "verified_auth" not in build["properties"]["components"]["items"]["enum"]
    assert "auth_transcript" in build["properties"]["components"]["items"]["enum"]
