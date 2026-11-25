from copy import deepcopy

from sylph_tr.generation.signature_operator_search import (
    synthesize_signature_operator_graph,
)
from sylph_tr.generation.signature_goal_search import signature_goal_contract, validate_signature_goal
import sylph_tr.generation.signature_operator_search as legacy_search


def signature_goal():
    # Requirements only: no message sequence, transcript, state, or event IDs.
    return {
        "schema_version": "sylph-tr.signature-goal/1.0",
        "protocol_id": "AuthorizationTrial",
        "signer": "Applicant",
        "verifier": "Authority",
        "inputs": [
            {"value_id": "scope", "kind": "request", "source": "initial", "source_role": "Applicant"},
            {"value_id": "context", "kind": "payload", "source": "initial", "source_role": "Authority"},
        ],
        "agreement_fields": ["scope", "context"],
        "trusted_key_source": "registered",
        "key_initialization": "repeatable",
        "injective": True,
        "freshness_allowed": True,
        "before_challenge": [],
        "confirmation_required": False,
        "max_messages": 4,
        "threat_model": {"network": "active", "signing_keys": "uncompromised"},
    }


def test_goal_v2_cannot_invent_an_unavailable_signing_key():
    goal = signature_goal()
    goal.update(schema_version="sylph-tr.signature-goal/2.0", signing_key_available=False)
    assert validate_signature_goal(goal) == goal
    result = synthesize_signature_operator_graph(goal)
    assert result["supported"] is False
    assert result["diagnostics"][0]["code"] == "signature_goal.signing_key_unavailable"
    assert "semantic_action_plan" not in result
    assert "augmented_requirement_environment" not in result


def test_goal_v2_available_key_can_synthesize_without_rewriting_requirements():
    goal = signature_goal()
    goal.update(schema_version="sylph-tr.signature-goal/2.0", signing_key_available=True)
    result = synthesize_signature_operator_graph(goal)
    assert result["supported"] is True, result.get("diagnostics")
    assert result["signature_goal"] == goal


def test_model_contract_requires_explicit_key_availability():
    schema = signature_goal_contract("KeyContract")
    assert schema["properties"]["schema_version"]["const"] == "sylph-tr.signature-goal/3.0"
    assert schema["properties"]["signing_key_available"] == {"type": "boolean"}
    assert "signing_key_available" in schema["required"]


def test_goal_v2_missing_or_nonboolean_key_flag_is_not_implicitly_available():
    for malformed in (None, "false", 0, []):
        goal = signature_goal()
        goal["schema_version"] = "sylph-tr.signature-goal/2.0"
        if malformed is not None:
            goal["signing_key_available"] = malformed
        result = synthesize_signature_operator_graph(goal)
        assert result["supported"] is False
        assert result["diagnostics"][0]["code"] == "signature_goal.invalid"


def test_goal_search_can_change_local_schedule_without_changing_messages_or_goals():
    goal = signature_goal()
    goal.update(injective=False, freshness_allowed=False, inputs=[], agreement_fields=[], max_messages=1)
    constraints = {"derivation_policy": "interleaved"}
    first = synthesize_signature_operator_graph(goal, synthesis_constraints=constraints)
    assert first["supported"] is True, first.get("diagnostics")
    second = synthesize_signature_operator_graph(goal, synthesis_constraints={
        **constraints, "blocked_candidate_ids": [first["search"]["accepted_candidate_id"]],
    })
    assert second["supported"] is True, second.get("diagnostics")
    first_env, second_env = (r["augmented_requirement_environment"] for r in (first, second))
    assert first_env["messages"] == second_env["messages"]
    assert first_env["security_goals"] == second_env["security_goals"]
    schedules = [[op["operator"] for op in r["goal_search"]["knowledge_plan"]["actions"]
                  if op["kind"] == "derive"] for r in (first, second)]
    # Distinct legal histories may change a derivation's position relative to
    # the transfer without changing the order of the local derivations alone.
    assert first["goal_search"]["knowledge_plan"]["actions"] != second["goal_search"]["knowledge_plan"]["actions"]
    assert all(set(schedule) == {"construct_transcript", "reconstruct_transcript", "sign", "verify_signature",
                                 "emit_running", "emit_commit"}
               for schedule in schedules)
    assert first["semantic_action_plan"] != second["semantic_action_plan"]
    assert second["goal_search"]["knowledge_plan"]["derivation_policy"] == "interleaved"


def test_goal_without_transcript_or_events_generates_typed_protocol():
    goal = signature_goal()
    original = deepcopy(goal)

    result = synthesize_signature_operator_graph(goal)

    assert result["supported"] is True, result.get("diagnostics")
    assert goal == original
    environment = result["augmented_requirement_environment"]
    transcript = environment["semantic_relations"]["transcripts"]["HostSignatureTranscript"]
    assert set(transcript) == {
        "HostSignerIdentity", "HostVerifierIdentity", "HostSignatureChallenge", "scope", "context"
    }
    # Goal-guided first witness is bounded and replayable, not necessarily the
    # old minimum-message witness. Both required private inputs must cross.
    assert 0 < len(environment["messages"]) <= goal["max_messages"]
    assert any(row["sender"] == "Applicant" and row["receiver"] == "Authority"
               and "scope" in row["fields"] for row in environment["messages"])
    assert any(row["sender"] == "Authority" and row["receiver"] == "Applicant"
               and "context" in row["fields"] for row in environment["messages"])
    assert result["search"]["search_policy"]["optimality_guaranteed"] is False
    assert result["goal_search"]["input_contains_message_topology"] is False
    assert result["goal_search"]["input_contains_transcript"] is False


def test_goal_order_constraint_changes_message_topology_without_changing_goal():
    goal = signature_goal()
    free = synthesize_signature_operator_graph(goal)
    goal["before_challenge"] = ["scope"]

    constrained = synthesize_signature_operator_graph(goal)

    assert constrained["supported"] is True, constrained.get("diagnostics")
    environment = constrained["augmented_requirement_environment"]
    assert len(environment["messages"]) == 3
    assert environment["messages"][0]["fields"] == ["scope"]
    assert environment["messages"][0]["sender"] == "Applicant"
    assert environment["security_goals"] == free["augmented_requirement_environment"]["security_goals"]


def test_goal_message_budget_never_drops_required_prechallenge_transfer():
    goal = signature_goal()
    goal["before_challenge"] = ["scope"]
    goal["max_messages"] = 2

    result = synthesize_signature_operator_graph(goal)

    assert result["supported"] is False
    assert result["diagnostics"][0]["code"] == "signature_goal.unsatisfiable"


def test_goal_rejects_embedded_action_plan_instead_of_ignoring_it():
    goal = signature_goal()
    goal["semantic_action_plan"] = {"steps": []}

    result = synthesize_signature_operator_graph(goal)

    assert result["supported"] is False
    assert result["diagnostics"][0]["code"] == "signature_goal.invalid"


def test_goal_candidate_preserves_every_transfer_of_its_knowledge_search_witness():
    result = synthesize_signature_operator_graph(signature_goal())

    assert result["supported"] is True, result.get("diagnostics")
    witness = result["goal_search"]["knowledge_plan"]
    assert witness["found"] is True
    messages = {row["id"]: row for row in result["augmented_requirement_environment"]["messages"]}
    actual = [messages[op["message_id"]] for step in result["semantic_action_plan"]["steps"]
              for op in step["operations"] if op["kind"] == "send_message"]
    assert [{"sender": row["sender"], "receiver": row["receiver"], "fields": sorted(row["fields"])} for row in actual] == witness["messages"]
    assert witness["proof_authority"] == "none"


def test_goal_path_does_not_call_challenge_response_candidate_classifier(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("legacy challenge/response classifier was called")
    monkeypatch.setattr(legacy_search, "_candidate_space", forbidden)

    result = synthesize_signature_operator_graph(signature_goal())

    assert result["supported"] is True, result.get("diagnostics")
    assert result["search"]["lowering_mode"] == "knowledge_witness_direct"
    assert all(message["id"].startswith("HostTransfer")
               for message in result["augmented_requirement_environment"]["messages"])


def test_goal_cegis_block_excludes_exact_persistent_state_candidate():
    first = synthesize_signature_operator_graph(
        signature_goal(), synthesis_constraints={"explore_state_reuse_first": True}
    )
    assert first["supported"] is True
    assert first["search"]["accepted_state_policy"] == "persistent"
    assert any(op["kind"] == "read_persistent_state" for step in first["semantic_action_plan"]["steps"] for op in step["operations"])

    second = synthesize_signature_operator_graph(
        signature_goal(), synthesis_constraints={
            "explore_state_reuse_first": True,
            "blocked_candidate_ids": [first["search"]["accepted_candidate_id"]],
            "counterexample_constraints": [{"source": "tamarin_attack"}],
        },
    )
    assert second["supported"] is True
    assert second["search"]["accepted_candidate_id"] != first["search"]["accepted_candidate_id"]
    assert second["search"]["accepted_state_policy"] == "linear"
    assert any(op["kind"] == "consume_state" for step in second["semantic_action_plan"]["steps"] for op in step["operations"])


def test_verifier_initial_agreement_values_are_carried_across_rule_boundary():
    goal = signature_goal()
    goal["inputs"] = [{"value_id": "serverContext", "kind": "payload", "source": "initial", "source_role": "Authority"}]
    goal["agreement_fields"] = ["serverContext"]

    result = synthesize_signature_operator_graph(goal)

    assert result["supported"] is True
    carried = {value for state in result["augmented_requirement_environment"]["states"] for value in state["fields"]}
    assert "serverContext" in carried


def test_model_facing_goal_contract_cannot_emit_protocol_answers():
    schema = signature_goal_contract("FreshProtocol")
    assert schema["additionalProperties"] is False
    assert set(schema["properties"]) == {
        "schema_version", "protocol_id", "signer", "verifier", "inputs",
        "agreement_fields", "trusted_key_source", "injective", "freshness_allowed",
        "before_challenge", "confirmation_required", "max_messages", "threat_model",
        "signing_key_available", "key_initialization",
        "commit_order", "anonymity_required", "unavailable_verifier_fields",
    }
    assert set(schema["properties"]).isdisjoint(
        {"messages", "transcripts", "events", "states", "tamarin", "action_plan"}
    )


def test_missing_or_unknown_registration_policy_blocks_goal_lowering():
    for unknown in ("missing", None):
        goal = signature_goal()
        if unknown == "missing":
            goal.pop("key_initialization")
        else:
            goal["key_initialization"] = unknown
        original = deepcopy(goal)
        result = synthesize_signature_operator_graph(goal)
        assert result["supported"] is False
        assert result["diagnostics"][0]["code"] == "signature_goal.key_initialization_unknown"
        assert "semantic_action_plan" not in result
        assert goal == original
    schema = signature_goal_contract("UnknownRegistration")
    assert "key_initialization" in schema["required"]
    assert schema["properties"]["key_initialization"]["enum"] == ["repeatable", "at_most_once", None]


def test_explicit_registration_policy_survives_goal_lowering():
    for policy in ("repeatable", "at_most_once"):
        goal = signature_goal()
        goal["key_initialization"] = policy
        result = synthesize_signature_operator_graph(goal)
        assert result["supported"] is True, result.get("diagnostics")
        assert result["signature_goal"]["key_initialization"] == policy
        keys = result["augmented_requirement_environment"]["keys"]
        signing_keys = [key for key in keys if key["kind"] == "signing_private"]
        assert signing_keys and all(key["initialization"] == policy for key in signing_keys)


def test_blocked_owner_candidate_searches_other_challenge_origin_without_changing_goals():
    goal = signature_goal()
    goal["inputs"], goal["agreement_fields"] = [], []
    first = synthesize_signature_operator_graph(goal)
    second = synthesize_signature_operator_graph(goal, synthesis_constraints={
        "blocked_candidate_ids": [first["search"]["accepted_candidate_id"]],
    })
    assert second["supported"] is True, second.get("diagnostics")
    assert first["goal_search"]["accepted_design"]["challenge_owner"] == "Authority"
    assert second["goal_search"]["accepted_design"]["challenge_owner"] == "Applicant"
    assert len(first["augmented_requirement_environment"]["messages"]) == 2
    assert 0 < len(second["augmented_requirement_environment"]["messages"]) <= goal["max_messages"]
    assert all(row["sender"] == "Applicant" and row["receiver"] == "Authority"
               for row in second["augmented_requirement_environment"]["messages"])
    assert first["augmented_requirement_environment"]["security_goals"] == second["augmented_requirement_environment"]["security_goals"]
    assert first["augmented_requirement_environment"]["events"] == second["augmented_requirement_environment"]["events"]


def test_owner_order_changes_candidate_order_not_frozen_authentication():
    goal = signature_goal()
    goal["inputs"], goal["agreement_fields"] = [], []
    constraints = {"challenge_owner_order": ["Applicant", "Authority"]}
    first = synthesize_signature_operator_graph(goal, synthesis_constraints=constraints)
    assert first["supported"] is True, first.get("diagnostics")
    assert first["goal_search"]["accepted_design"]["challenge_owner"] == "Applicant"
    second = synthesize_signature_operator_graph(goal, synthesis_constraints={
        **constraints, "blocked_candidate_ids": [first["search"]["accepted_candidate_id"]],
    })
    assert second["supported"] is True, second.get("diagnostics")
    assert second["goal_search"]["accepted_design"]["challenge_owner"] == "Authority"
    assert second["signature_goal"] == goal


def test_signature_search_varies_optional_fields_without_rewriting_security_goal():
    goal = signature_goal()
    goal["inputs"].append({"value_id": "operationTag", "kind": "payload", "source": "initial", "source_role": "Applicant"})
    first = synthesize_signature_operator_graph(goal)
    second = synthesize_signature_operator_graph(goal, synthesis_constraints={
        "blocked_candidate_ids": [first["search"]["accepted_candidate_id"]],
    })
    assert second["supported"] is True, second.get("diagnostics")
    assert second["goal_search"]["accepted_design"]["challenge_owner"] == "Authority"
    a, b = [c["augmented_requirement_environment"] for c in (first, second)]
    assert "operationTag" not in a["semantic_relations"]["transcripts"]["HostSignatureTranscript"]
    assert "operationTag" in b["semantic_relations"]["transcripts"]["HostSignatureTranscript"]
    assert any("operationTag" in row["fields"] for row in b["messages"])
    assert a["events"] == b["events"]
    assert a["security_goals"] == b["security_goals"]
    assert second["signature_goal"] == goal


def test_signature_design_budget_exhaustion_does_not_mean_unsatisfiable():
    goal = signature_goal()
    goal["inputs"].append({"value_id": "tag", "kind": "payload", "source": "public", "source_role": None})
    first = synthesize_signature_operator_graph(goal)
    exhausted = synthesize_signature_operator_graph(goal, max_candidates=1, synthesis_constraints={
        "blocked_candidate_ids": [first["search"]["accepted_candidate_id"]],
    })
    assert exhausted["supported"] is False
    assert exhausted["diagnostics"][0]["code"] == "signature_goal.budget_exhausted"


def test_maximal_first_field_order_is_not_a_different_requirement():
    goal = signature_goal()
    goal["inputs"].append({"value_id": "operationTag", "kind": "payload", "source": "initial", "source_role": "Applicant"})
    result = synthesize_signature_operator_graph(goal, synthesis_constraints={"signature_field_order": "maximal_first"})
    assert result["supported"] is True, result.get("diagnostics")
    assert result["goal_search"]["accepted_design"]["additional_signed_fields"] == ["operationTag"]
    assert result["signature_goal"] == goal


def test_noninjective_goal_without_protocol_freshness_generates_one_message():
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan

    goal = signature_goal()
    goal.update(injective=False, freshness_allowed=False, inputs=[], agreement_fields=[])
    result = synthesize_signature_operator_graph(goal)
    assert result["supported"] is True, result.get("diagnostics")
    environment = result["augmented_requirement_environment"]
    assert len(environment["messages"]) == 1
    assert not any(row["id"] == "HostSignatureChallenge" for row in environment["values"])
    assert not any(op["kind"] == "fresh_value" for step in result["semantic_action_plan"]["steps"] for op in step["operations"])
    projected = compile_semantic_action_plan(result["semantic_action_plan"], environment)
    assert any(row["kind"] == "noninjective_agreement" for row in projected["typed_action_ir"]["security_goals"])
    assert result["signature_goal"] == goal


def test_injective_goal_is_not_downgraded_when_freshness_is_forbidden():
    goal = signature_goal()
    goal["freshness_allowed"] = False
    result = synthesize_signature_operator_graph(goal)
    assert result["supported"] is False
    assert result["diagnostics"][0]["code"] == "signature_goal.unsatisfiable"


def test_blocked_candidate_can_change_message_packing_with_same_semantic_design():
    goal = signature_goal()
    goal.update(injective=False, freshness_allowed=False, inputs=[], agreement_fields=[], max_messages=2)
    first = synthesize_signature_operator_graph(goal)
    second = synthesize_signature_operator_graph(goal, synthesis_constraints={
        "blocked_candidate_ids": [first["search"]["accepted_candidate_id"]],
    })
    assert second["supported"] is True, second.get("diagnostics")
    assert first["goal_search"]["accepted_design"]["challenge_owner"] is None
    assert second["goal_search"]["accepted_design"]["challenge_owner"] is None
    a, b = [c["augmented_requirement_environment"] for c in (first, second)]
    assert len(a["messages"]) == 1
    assert len(b["messages"]) == 2
    assert a["semantic_relations"] == b["semantic_relations"]
    assert a["security_goals"] == b["security_goals"]
    assert a["events"] == b["events"]
    assert first["search"]["accepted_candidate_id"] != second["search"]["accepted_candidate_id"]


def test_single_design_history_budget_is_not_false_exhaustion():
    goal = signature_goal()
    goal.update(injective=False, freshness_allowed=False, inputs=[], agreement_fields=[], max_messages=2)
    first = synthesize_signature_operator_graph(goal)
    result = synthesize_signature_operator_graph(goal, max_candidates=1, synthesis_constraints={
        "blocked_candidate_ids": [first["search"]["accepted_candidate_id"]],
    })
    assert result["supported"] is False
    assert result["diagnostics"][0]["code"] == "signature_goal.budget_exhausted"
