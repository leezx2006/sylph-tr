"""Agreement compares local observations; it must not invent their equality."""
from copy import deepcopy
import pytest

from sylph_tr.generation.semantic_action_plan import SemanticActionError, compile_semantic_action_plan, validate_requirement_environment
from sylph_tr.generation.requirement_semantic_plan import elaborate_requirement_semantic_plan
from unit.test_sigfox_document_branches import sigfox_branch_fixture
from unit.test_semantic_pair_fields import requirement_pair_fixture


def field_agreement_fixture(branch="identity", corrupt=False):
    env, plan = sigfox_branch_fixture(branch)
    original_ref = "A" if branch == "identity" else "pkA_value"
    for key in env["keys"]:
        if key["kind"] in {"signing_private", "decryption_private"}:
            key["initialization"] = "at_most_once"
    delivered_ref = "recovered_na"
    if corrupt:
        delivered_ref = "unrelated_na"
        env["values"].append({"id": delivered_ref, "type": {"kind": "Nonce"}, "creator": "B", "public": False})
        plan["steps"][1]["operations"].insert(-1, {"kind": "fresh_value", "value_ref": delivered_ref})
    env["events"].extend([
        {"id": "FieldsSent", "kind": "running", "arguments": [original_ref, "na"], "guard_verified": [], "emitter_roles": ["A"]},
        {"id": "FieldsDelivered", "kind": "commit", "arguments": ["recovered_identity", delivered_ref], "guard_verified": ["verified"], "emitter_roles": ["B"]},
    ])
    env["security_goals"].append({"id": "DeliveredFieldsAgreement", "kind": "noninjective_agreement", "running_event": "FieldsSent", "commit_event": "FieldsDelivered", "secret_ref": None,
        "argument_correspondence": [{"running_ref": original_ref, "commit_ref": "recovered_identity"}, {"running_ref": "na", "commit_ref": delivered_ref}]})
    plan["steps"][0]["operations"].insert(-1, {"kind": "emit_running", "event_id": "FieldsSent"})
    plan["steps"][1]["operations"].insert(-1, {"kind": "emit_commit", "event_id": "FieldsDelivered"})
    return env, plan


def test_different_local_references_need_explicit_correspondence():
    env, _ = field_agreement_fixture()
    del env["security_goals"][-1]["argument_correspondence"]
    with pytest.raises(SemanticActionError) as caught:
        validate_requirement_environment(env)
    assert caught.value.code == "requirement.agreement_correspondence_required"


@pytest.mark.parametrize("branch", ["identity", "public_key"])
def test_goal_binds_patterns_but_does_not_rewrite_actual_event_arguments(branch):
    env, plan = field_agreement_fixture(branch)
    result = compile_semantic_action_plan(plan, env)
    dsl = result["protocol_dsl"]
    goal = next(p for p in dsl["security_properties"] if p["id"] == "DeliveredFieldsAgreement")
    assert goal["events"][0]["arguments"] == goal["events"][1]["arguments"]
    assert [a["kind"] for a in goal["events"][0]["arguments"]] == ["variable", "variable"]
    emitted = {a["name"]: a for t in dsl["transitions"] for a in t["emitted_actions"]}
    assert [a["name"] for a in emitted["FieldsDelivered"]["arguments"]] == ["recovered_identity", "recovered_na"]
    assert emitted["FieldsSent"]["arguments"][0] != emitted["FieldsDelivered"]["arguments"][0]
    assert result["typed_action_ir"]["security_goals"][-1]["argument_correspondence"] == env["security_goals"][-1]["argument_correspondence"]


@pytest.mark.parametrize("change", ["unknown", "wrong_type", "missing", "duplicate", "empty", "extra", "not_list"])
def test_invalid_argument_correspondence_fails_closed(change):
    env, _ = field_agreement_fixture()
    pairs = env["security_goals"][-1]["argument_correspondence"]
    if change == "unknown": pairs[0]["running_ref"] = "missing"
    elif change == "wrong_type": pairs[0]["commit_ref"], pairs[1]["commit_ref"] = pairs[1]["commit_ref"], pairs[0]["commit_ref"]
    elif change == "missing": pairs.pop()
    elif change == "duplicate": pairs[1] = deepcopy(pairs[0])
    elif change == "empty": pairs.clear()
    elif change == "extra": pairs[0]["assume_equal"] = True
    else: env["security_goals"][-1]["argument_correspondence"] = "automatic"
    with pytest.raises(SemanticActionError):
        validate_requirement_environment(env)


def test_requirement_plan_can_name_receiver_local_fields():
    requirement, plan = requirement_pair_fixture()
    # The finite current source contract names the session observation directly.
    requirement["security_intents"][0]["agreement_fields"] = ["challenge", "auth_transcript"]
    requirement["security_intents"][0]["received_agreement_fields"] = ["challenge", "recovered_transcript"]
    env = elaborate_requirement_semantic_plan(requirement, source_text="Compare sent transcript to recovered transcript.")["requirement_environment"]
    goal = env["security_goals"][0]
    assert goal["argument_correspondence"] == [{"running_ref": "challenge", "commit_ref": "challenge"},
                                               {"running_ref": "auth_transcript", "commit_ref": "recovered_transcript"}]
    commit = next(e for e in env["events"] if e["kind"] == "commit")
    assert commit["arguments"] == ["challenge", "recovered_transcript"]
    compile_semantic_action_plan(plan, env)


def test_new_event_binding_remains_uncertified(tmp_path):
    from sylph_tr.benchmark.semantic_action_pipeline import run_semantic_action_pipeline, SemanticActionPipelineConfig
    from integration.test_semantic_action_pipeline import adapter
    env, plan = field_agreement_fixture()
    result = run_semantic_action_pipeline(run_id="field-binding", requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path / "runs"))
    assert "event_argument_correspondence.concrete_refinement_unproved" in result["certification_blockers"]
    assert result["accepted"] is False
