"""Key agreement must compare observations, never alias the protocol's keys."""

from copy import deepcopy

import pytest

from sylph_tr.generation.protocol_dsl import compile_protocol_dsl, validate_protocol_dsl
from sylph_tr.generation.semantic_action_plan import (
    SemanticActionError,
    compile_semantic_action_plan,
    validate_requirement_environment,
)
from sylph_tr.generation.requirement_semantic_plan import elaborate_requirement_semantic_plan
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan


def local_key_fixture(*, correspondence=True, key_names=("Ka", "Kb")):
    env, plan = base_environment(), base_plan()
    for role, ref in zip(("Alice", "Bob"), key_names):
        env["values"].append({"id": ref, "type": {"kind": "SessionKey", "owners": ["Alice", "Bob"]},
                              "creator": role, "public": False})
        next(row for row in env["roles"] if row["id"] == role)["initial_values"].append(ref)
    env["events"][0]["arguments"] = ["alice_id", "bob_id", "challenge", key_names[0]]
    env["events"][1]["arguments"] = ["alice_id", "bob_id", "challenge", key_names[1]]
    env["security_goals"] = [{"id": "KeyConsistency", "kind": "session_key_consistency",
        "running_event": "AliceRunning", "commit_event": "BobCommit", "secret_ref": None}]
    if correspondence:
        env["security_goals"][0]["argument_correspondence"] = [
            {"running_ref": left, "commit_ref": right}
            for left, right in zip(env["events"][0]["arguments"], env["events"][1]["arguments"])
        ]
    return env, plan


def transported_key_fixture():
    """Positive equality fixture, NOT a confidential key exchange.

    Alice starts with a key, signs the context including it, then sends it
    in clear. Bob verifies that context. This deliberately isolates agreement
    from secrecy and per-session freshness; neither is claimed here.
    """
    env, plan = base_environment(), base_plan()
    env["values"].append({"id": "Ka", "type": {"kind": "SessionKey", "owners": ["Alice", "Bob"]},
                          "creator": "Alice", "public": False})
    env["messages"][1]["fields"].append("Ka")
    env["roles"][0]["initial_values"].append("Ka")
    for step in plan["steps"]:
        for operation in step["operations"]:
            if operation["kind"] == "build_transcript":
                operation["components"].append("Ka")
    fields = ["alice_id", "bob_id", "challenge", "Ka"]
    for event in env["events"]:
        event["arguments"] = list(fields)
    env["security_goals"] = [{"id": "KeyConsistency", "kind": "session_key_consistency",
        "running_event": "AliceRunning", "commit_event": "BobCommit", "secret_ref": None,
        "argument_correspondence": [{"running_ref": ref, "commit_ref": ref} for ref in fields]}]
    return env, plan


def direct_dsl_fixture():
    # The already-supported noninjective path provides real rule generation;
    # expectations below do NOT come from a second call to that compiler.
    env, plan = local_key_fixture()
    env["security_goals"][0]["kind"] = "noninjective_agreement"
    dsl = compile_semantic_action_plan(plan, env)["protocol_dsl"]
    dsl["security_properties"][-1]["kind"] = "session_key_consistency"
    return dsl


def test_different_keys_without_correspondence_are_rejected():
    env, _ = local_key_fixture(correspondence=False)
    with pytest.raises(SemanticActionError) as caught:
        validate_requirement_environment(env)
    assert caught.value.code == "requirement.agreement_correspondence_required"


@pytest.mark.parametrize("change", ["missing_running", "missing_commit", "wrong_running_kind", "wrong_commit_kind"])
def test_key_consistency_requires_running_and_commit_events(change):
    env, _ = local_key_fixture(correspondence=False)
    if change == "missing_running":
        env["security_goals"][0]["running_event"] = None
    elif change == "missing_commit":
        env["security_goals"][0]["commit_event"] = None
    elif change == "wrong_running_kind":
        env["events"][0]["kind"] = "secret"
    else:
        env["events"][1]["kind"] = "running"
    with pytest.raises(SemanticActionError):
        validate_requirement_environment(env)


def test_key_consistency_without_a_session_key_is_rejected():
    env = base_environment()
    env["security_goals"][0]["kind"] = "session_key_consistency"
    with pytest.raises(SemanticActionError) as caught:
        validate_requirement_environment(env)
    assert caught.value.code == "requirement.session_key_consistency_key"


@pytest.mark.parametrize("change", ["missing_key_pair", "missing_context_pair", "wrong_type", "duplicate_pair"])
def test_key_correspondence_must_cover_key_and_context_with_matching_types(change):
    env, _ = local_key_fixture()
    pairs = env["security_goals"][0]["argument_correspondence"]
    if change == "missing_key_pair":
        pairs.pop()
    elif change == "missing_context_pair":
        pairs.pop(2)
    elif change == "wrong_type":
        pairs[2]["commit_ref"], pairs[3]["commit_ref"] = pairs[3]["commit_ref"], pairs[2]["commit_ref"]
    else:
        pairs.append(deepcopy(pairs[-1]))
    with pytest.raises(SemanticActionError):
        validate_requirement_environment(env)


def test_key_correspondence_binds_property_only_and_preserves_independent_keys():
    env, plan = local_key_fixture()
    untouched = deepcopy((env, plan))
    compiled = compile_semantic_action_plan(plan, env)
    dsl = compiled["protocol_dsl"]
    goal = dsl["security_properties"][-1]
    assert goal["events"][0]["arguments"] == goal["events"][1]["arguments"]
    emitted = {a["name"]: a for t in dsl["transitions"] for a in t["emitted_actions"]}
    assert emitted["AliceRunning"]["arguments"][-1]["name"] == "Ka"
    assert emitted["BobCommit"]["arguments"][-1]["name"] == "Kb"
    formula = compiled["compiled_protocol"]["property_ast"]["properties"][-1]["formula_ast"]
    assert formula["body"]["left"]["fact"]["arguments"] == formula["body"]["right"]["body"]["operands"][0]["fact"]["arguments"]
    assert all(binding["sort"] == "time" for binding in formula["body"]["right"]["variables"])
    assert (env, plan) == untouched
    assert compile_semantic_action_plan(plan, env)["compiled_protocol"]["model_spthy"] == compiled["compiled_protocol"]["model_spthy"]


@pytest.mark.parametrize("change", ["unbound_key", "unbound_context", "wrong_key_type", "single_event", "extra_event", "compromise_exception"])
def test_direct_dsl_cannot_weaken_key_consistency(change):
    dsl = direct_dsl_fixture()
    goal = dsl["security_properties"][-1]
    if change == "unbound_key":
        goal["events"][0]["arguments"][-1]["name"] = "unrelated_key"
    elif change == "unbound_context":
        goal["events"][0]["arguments"][2]["name"] = "unrelated_context"
    elif change == "wrong_key_type":
        for event in goal["events"]:
            event["arguments"][-1]["type"] = "nonce"
    elif change == "single_event":
        goal["events"].pop(0)
    elif change == "extra_event":
        goal["events"].insert(1, deepcopy(goal["events"][0]))
    else:
        dsl["compromise_capabilities"] = [{"id": "RevealAlice", "kind": "reveal_long_term_key", "key_id": "alice_sk"}]
        goal["compromise_exceptions"] = ["RevealAlice"]
    validation = validate_protocol_dsl(dsl)
    assert not validation["passed"]
    assert any(row["code"].startswith("dsl.property.session_key_consistency") for row in validation["violations"])
    with pytest.raises(ValueError):
        compile_protocol_dsl(dsl)


def test_direct_dsl_requires_actual_key_typed_event_arguments():
    dsl = compile_semantic_action_plan(base_plan(), base_environment())["protocol_dsl"]
    dsl["security_properties"][-1]["kind"] = "session_key_consistency"
    validation = validate_protocol_dsl(dsl)
    assert not validation["passed"]
    assert any(row["code"] == "dsl.property.session_key_consistency_key" for row in validation["violations"])


def test_valid_direct_dsl_key_agreement_remains_compilable():
    dsl = direct_dsl_fixture()
    assert validate_protocol_dsl(dsl)["passed"]
    assert compile_protocol_dsl(dsl)["property_ast"]["properties"][-1]["kind"] == "session_key_consistency"


@pytest.mark.parametrize("names", [("a", "a2"), ("a2", "a22"), ("i", "j"), ("agreement_value_3", "agreement_value_3_2")])
def test_local_key_names_do_not_change_formula_binding(names):
    env, plan = local_key_fixture(key_names=names)
    result = compile_semantic_action_plan(plan, env)
    formula = result["compiled_protocol"]["property_ast"]["properties"][-1]["formula_ast"]
    witness = formula["body"]["right"]
    assert [row["sort"] for row in witness["variables"]] == ["time"]
    assert formula["body"]["left"]["fact"]["arguments"] == witness["body"]["operands"][0]["fact"]["arguments"]
    emitted = {a["name"]: a for t in result["protocol_dsl"]["transitions"] for a in t["emitted_actions"]}
    assert emitted["AliceRunning"]["arguments"][-1]["name"] == names[0]
    assert emitted["BobCommit"]["arguments"][-1]["name"] == names[1]


def test_declared_correspondence_handles_different_event_field_order():
    env, plan = local_key_fixture()
    env["events"][1]["arguments"] = ["Kb", "bob_id", "alice_id", "challenge"]
    compiled = compile_semantic_action_plan(plan, env)
    formula = compiled["compiled_protocol"]["property_ast"]["properties"][-1]["formula_ast"]
    witness_args = formula["body"]["right"]["body"]["operands"][0]["fact"]["arguments"]
    commit_args = formula["body"]["left"]["fact"]["arguments"]
    assert commit_args == [witness_args[3], witness_args[1], witness_args[0], witness_args[2]]


@pytest.mark.parametrize("explicit", [False, True])
def test_actual_transport_of_one_key_remains_compilable(explicit):
    env, plan = transported_key_fixture()
    if not explicit:
        del env["security_goals"][0]["argument_correspondence"]
    compiled = compile_semantic_action_plan(plan, env)
    assert validate_protocol_dsl(compiled["protocol_dsl"])["passed"]


def test_requirement_plan_rejects_key_consistency_without_key_fields():
    requirement = signed_challenge_requirement_plan()
    requirement["security_intents"][0]["kind"] = "session_key_consistency"
    with pytest.raises(SemanticActionError):
        elaborate_requirement_semantic_plan(requirement, source_text="Require agreement on the session key.")


def test_requirement_plan_can_map_two_local_session_key_observations():
    requirement = signed_challenge_requirement_plan()
    requirement["dh_exchanges"] = [
        {"exchange_id": f"Exchange{suffix}", "role_a": "Alice", "role_b": "Bob",
         "exponent_a_ref": f"x{suffix}", "exponent_b_ref": f"y{suffix}",
         "share_a_ref": f"gx{suffix}", "share_b_ref": f"gy{suffix}",
         "session_key_ref": key}
        for suffix, key in (("A", "Ka"), ("B", "Kb"))
    ]
    intent = requirement["security_intents"][0]
    intent.update(kind="session_key_consistency", agreement_fields=["alice_id", "bob_id", "challenge", "Ka"],
                  received_agreement_fields=["alice_id", "bob_id", "challenge", "Kb"])
    env = elaborate_requirement_semantic_plan(requirement, source_text="Compare the two observed session keys.")["requirement_environment"]
    assert env["security_goals"][0]["argument_correspondence"][-1] == {"running_ref": "Ka", "commit_ref": "Kb"}
    assert env["events"][0]["arguments"][-1] == "Ka"
    assert env["events"][1]["arguments"][-1] == "Kb"
