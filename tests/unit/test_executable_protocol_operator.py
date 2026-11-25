from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import pytest

from sylph_tr.benchmark.semantic_action_pipeline import (
    SemanticActionPipelineConfig,
    run_semantic_action_pipeline,
)

from sylph_tr.generation.executable_protocol_operator import (
    EXECUTABLE_COMPOSITION_VERSION,
    classify_repair_escalation,
    compose_signed_challenge_vertical_slice,
    executable_operator_catalog,
    executable_operator_selection_contract,
)
from sylph_tr.generation.requirement_semantic_plan import (
    elaborate_requirement_semantic_plan,
)
from sylph_tr.generation.semantic_action_plan import SemanticActionError, compile_semantic_action_plan


def _signed_login_plan() -> dict:
    return {
        "schema_version": "sylph-tr.requirement-semantic-plan/1.0",
        "protocol_id": "OperatorSignedLogin",
        "roles": [{"role_id": "Client"}, {"role_id": "Server"}],
        "base_values": [
            {"value_id": "client_identity", "kind": "agent", "source": "public", "source_role": None},
            {"value_id": "server_identity", "kind": "agent", "source": "public", "source_role": None},
            {"value_id": "account", "kind": "request", "source": "initial", "source_role": "Client"},
            {"value_id": "session_id", "kind": "session_id", "source": "initial", "source_role": "Server"},
            {"value_id": "selected_algorithm", "kind": "payload", "source": "initial", "source_role": "Server"},
            {"value_id": "login_challenge", "kind": "challenge", "source": "fresh", "source_role": "Server"},
        ],
        "transcripts": [
            {
                "transcript_id": "login_transcript",
                "components": [
                    "client_identity",
                    "server_identity",
                    "session_id",
                    "login_challenge",
                    "account",
                    "selected_algorithm",
                ],
            }
        ],
        "hash_bindings": [],
        "authentications": [
            {
                "authentication_id": "client_login_signature",
                "kind": "signature",
                "producer_role": "Client",
                "verifier_role": "Server",
                "message_ref": "login_transcript",
                "evidence_ref": "login_signature",
                "verified_ref": "login_signature_verified",
                "verification_trust_source": "registered",
                "key_initialization": "repeatable",
            }
        ],
        "dh_exchanges": [],
        "messages": [
            {
                "message_id": "server_login_challenge",
                "sender": "Server",
                "receiver": "Client",
                "fields": ["session_id", "login_challenge"],
            },
            {
                "message_id": "client_signed_login",
                "sender": "Client",
                "receiver": "Server",
                "fields": ["login_transcript", "login_signature"],
            },
            {
                "message_id": "server_login_confirmation",
                "sender": "Server",
                "receiver": "Client",
                "fields": ["session_id"],
            },
        ],
        "states": [
            {
                "state_id": "pending_login",
                "owner": "Server",
                "access_roles": ["Server"],
                "lifecycle": "linear",
                "initial": False,
                "fields": ["session_id", "login_challenge"],
            }
        ],
        "security_intents": [
            {"goal_id": "login_exec", "kind": "exists_trace"},
            {
                "goal_id": "server_login_agreement",
                "kind": "injective_agreement",
                "agreement_fields": ["login_transcript"],
                "verified_ref": "login_signature_verified",
            },
        ],
        "threat_assumptions": [
            "Dolev-Yao without key compromise.",
            "The adversary controls the network.",
            "The Client verification key is obtained from a registered source.",
        ],
        "modeling_abstractions": [
            "The server challenge is fresh per symbolic login session.",
            "Wall-clock algorithm policy is abstracted as a bound public choice.",
        ],
    }


def _environment() -> dict:
    return elaborate_requirement_semantic_plan(
        _signed_login_plan(),
        source_text="Client signs a fresh Server login challenge and Server commits after verification.",
    )["requirement_environment"]


def test_catalog_contains_twelve_executable_host_constructors() -> None:
    catalog = executable_operator_catalog()
    assert len(catalog["operators"]) == 12
    assert len({row["operator_id"] for row in catalog["operators"]}) == 12
    assert all(row["ir_constructor"]["deterministic"] for row in catalog["operators"])
    assert all(row["proof_authority"] == "none_requires_fresh_rule_seal_and_tamarin" for row in (op["provenance"] for op in catalog["operators"]))


def test_selection_contract_is_closed_and_uses_declared_roles() -> None:
    contract = executable_operator_selection_contract(
        _environment(),
        candidate_operator_ids=["fresh_challenge", "signed_transcript_authentication"],
    )
    assert contract["additionalProperties"] is False
    assert contract["properties"]["role_bindings"]["additionalProperties"]["enum"] == ["Client", "Server"]


def test_vertical_slice_closes_messages_state_and_local_transcript() -> None:
    composition = compose_signed_challenge_vertical_slice(
        _environment(), retrieval_unit_ids=["iso9798-3-4-signature-challenge/v3"]
    )
    assert composition["supported"] is True
    augmented = composition["augmented_requirement_environment"]
    messages = {row["id"]: row for row in augmented["messages"]}
    states = {row["id"]: row for row in augmented["states"]}
    assert "selected_algorithm" in messages["server_login_challenge"]["fields"]
    assert "account" in messages["client_signed_login"]["fields"]
    assert "selected_algorithm" in states["pending_login"]["fields"]
    assert (
        augmented["semantic_relations"]["transcripts"]
        ["login_transcript_local_at_Server"]
        == augmented["semantic_relations"]["transcripts"]["login_transcript"]
    )
    assert all(row["origin"]["source_hash"] for row in composition["action_origins"])
    projection = compile_semantic_action_plan(
        composition["semantic_action_plan"], augmented
    )
    assert projection["typed_action_ir"]["deterministic"] is True
    assert projection["compiled_protocol"]["model_spthy"].startswith("theory ")


def test_network_transcript_without_local_reconstruction_is_not_emitted_by_composer() -> None:
    composition = compose_signed_challenge_vertical_slice(_environment())
    verifier_step = next(
        row
        for row in composition["semantic_action_plan"]["steps"]
        if row["step_id"] == "operator_verify_then_commit"
    )
    operations = verifier_step["operations"]
    build = next(row for row in operations if row["kind"] == "build_transcript")
    compare = next(row for row in operations if row["kind"] == "compare_bound_field")
    verify = next(row for row in operations if row["kind"] == "verify_registered_signature")
    assert build["output_ref"] == "login_transcript_local_at_Server"
    assert compare["left_ref"] == build["output_ref"]
    assert compare["right_ref"] == "login_transcript"
    assert verify["message_ref"] == build["output_ref"]


def test_fresh_challenge_pending_state_is_deterministically_non_initial() -> None:
    environment = _environment()
    environment["states"][0]["initial"] = True
    composition = compose_signed_challenge_vertical_slice(environment)
    assert composition["supported"] is True
    pending = composition["augmented_requirement_environment"]["states"][0]
    assert pending["initial"] is False
    projection = compile_semantic_action_plan(
        composition["semantic_action_plan"],
        composition["augmented_requirement_environment"],
    )
    assert projection["typed_action_ir"]["state_lifecycle"][pending["id"]][
        "create_count"
    ] == 1


def test_confirmation_may_repeat_challenge_after_signed_response() -> None:
    environment = _environment()
    environment["messages"][-1]["fields"].append("login_challenge")
    composition = compose_signed_challenge_vertical_slice(environment)
    assert composition["supported"] is True
    assert composition["semantic_action_plan"]["steps"][0]["operations"][-1] == {
        "kind": "send_message",
        "message_id": "server_login_challenge",
    }


def test_unique_prechallenge_request_is_received_and_carried_in_state() -> None:
    environment = _environment()
    environment["messages"].insert(
        0,
        {
            "id": "client_login_request",
            "sender": "Client",
            "receiver": "Server",
            "fields": ["account"],
        },
    )
    composition = compose_signed_challenge_vertical_slice(environment)
    assert composition["supported"] is True
    steps = composition["semantic_action_plan"]["steps"]
    assert steps[0]["operations"] == [
        {"kind": "send_message", "message_id": "client_login_request"}
    ]
    issue_step = next(
        step for step in steps if step["step_id"] == "operator_issue_fresh_challenge"
    )
    assert issue_step["operations"][0] == {
        "kind": "receive_message",
        "message_id": "client_login_request",
    }
    pending = composition["augmented_requirement_environment"]["states"][0]
    assert "account" in pending["fields"]
    response = next(
        message for message in composition["augmented_requirement_environment"]["messages"]
        if message["id"] == "client_signed_login"
    )
    assert "account" not in response["fields"]
    projection = compile_semantic_action_plan(
        composition["semantic_action_plan"],
        composition["augmented_requirement_environment"],
    )
    assert projection["typed_action_ir"]["deterministic"] is True


def test_explicit_response_and_request_rebinding_stays_blocked() -> None:
    environment = _environment()
    environment["messages"].insert(0, {
        "id": "client_login_request", "sender": "Client", "receiver": "Server", "fields": ["account"],
    })
    response = next(message for message in environment["messages"] if message["id"] == "client_signed_login")
    response["fields"].append("account")
    composition = compose_signed_challenge_vertical_slice(environment)
    augmented = composition["augmented_requirement_environment"]
    assert "account" in next(message for message in augmented["messages"] if message["id"] == "client_signed_login")["fields"]
    with pytest.raises(SemanticActionError, match="capability.ambiguous_state_evidence_binding"):
        compile_semantic_action_plan(composition["semantic_action_plan"], augmented)


def test_unknown_signer_value_is_removed_from_prechallenge_state() -> None:
    environment = _environment()
    environment["states"][0]["fields"].append("account")
    composition = compose_signed_challenge_vertical_slice(environment)
    assert composition["supported"] is True
    pending = composition["augmented_requirement_environment"]["states"][0]
    assert "account" not in pending["fields"]
    projection = compile_semantic_action_plan(
        composition["semantic_action_plan"],
        composition["augmented_requirement_environment"],
    )
    assert projection["typed_action_ir"]["deterministic"] is True


def test_missing_registered_key_fails_closed() -> None:
    environment = deepcopy(_environment())
    for row in environment["keys"]:
        if row["kind"] == "verification_public":
            row["trust_source"] = "message"
    composition = compose_signed_challenge_vertical_slice(environment)
    assert composition["supported"] is False
    assert composition["diagnostics"][0]["code"] == "composition.invalid_requirement_environment"


def test_incompatible_third_party_transcript_source_requires_rollback() -> None:
    environment = _environment()
    environment["roles"].append({"id": "Witness", "initial_values": []})
    composition = compose_signed_challenge_vertical_slice(environment)
    assert composition["supported"] is False
    assert composition["diagnostics"][0]["requires_sketch_rollback"] is True


def test_repeated_diagnostic_triggers_sketch_rollback() -> None:
    decision = classify_repair_escalation(
        [
            {"code": "composition.missing_state_transport", "diagnostic_count": 1},
            {"code": "composition.missing_state_transport", "diagnostic_count": 1},
        ]
    )
    assert decision["decision"] == "sketch_rollback"
    assert decision["requires_sketch_rollback"] is True


def test_first_distinct_single_diagnostic_stays_local() -> None:
    decision = classify_repair_escalation(
        [{"code": "composition.missing_state_transport", "diagnostic_count": 1}]
    )
    assert decision["decision"] == "deterministic_local_repair"
    assert decision["requires_sketch_rollback"] is False


def test_pipeline_binds_complete_per_action_operator_provenance(
    tmp_path: Path,
) -> None:
    composition = compose_signed_challenge_vertical_slice(
        _environment(), retrieval_unit_ids=["signed-challenge-cross-family/v3"]
    )
    result = run_semantic_action_pipeline(
        run_id="operator-provenance",
        requirement_environment=composition["augmented_requirement_environment"],
        semantic_action_plan=composition["semantic_action_plan"],
        operator_composition=composition,
        config=SemanticActionPipelineConfig(
            tamarin=str(tmp_path / "missing-tamarin"),
            artifact_dir=tmp_path / "artifacts",
        ),
    )
    assert result["status"] == "tool_unavailable"
    typed_ir = result["typed_action_ir"]
    operation_count = sum(
        len(step["operations"])
        for step in composition["semantic_action_plan"]["steps"]
    )
    assert len(typed_ir["operator_action_provenance"]) == operation_count
    assert all(
        row["origin"]["generated_by"]
        == "deterministic_executable_operator_elaborator"
        for row in typed_ir["operator_action_provenance"]
    )
    assert typed_ir["operator_composition_sha256"] == composition["composition_sha256"]


def test_pipeline_rejects_incomplete_operator_provenance(tmp_path: Path) -> None:
    composition = compose_signed_challenge_vertical_slice(_environment())
    composition["action_origins"] = composition["action_origins"][:-1]
    result = run_semantic_action_pipeline(
        run_id="operator-provenance-missing",
        requirement_environment=composition["augmented_requirement_environment"],
        semantic_action_plan=composition["semantic_action_plan"],
        operator_composition=composition,
        config=SemanticActionPipelineConfig(
            tamarin=str(tmp_path / "missing-tamarin"),
            artifact_dir=tmp_path / "artifacts",
        ),
    )
    assert result["status"] == "semantic_action_rejected"
    assert result["diagnostic"]["code"] == "operator.provenance_incomplete"
