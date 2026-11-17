from __future__ import annotations

from sylph_tr.generation.requirement_semantic_plan import (
    elaborate_requirement_semantic_plan,
)
from sylph_tr.generation.signature_operator_search import (
    SIGNATURE_OPERATOR_SEARCH_VERSION,
    signature_atomic_operator_catalog,
    synthesize_signature_operator_graph,
)


def _renamed_signature_environment() -> dict:
    plan = {
        "schema_version": "sylph-tr.requirement-semantic-plan/1.0",
        "protocol_id": "RenamedProofExchange",
        "roles": [{"role_id": "Applicant"}, {"role_id": "Authority"}],
        "base_values": [
            {
                "value_id": "applicant_name",
                "kind": "agent",
                "source": "public",
                "source_role": None,
            },
            {
                "value_id": "authority_name",
                "kind": "agent",
                "source": "public",
                "source_role": None,
            },
            {
                "value_id": "request_scope",
                "kind": "request",
                "source": "initial",
                "source_role": "Applicant",
            },
            {
                "value_id": "exchange_id",
                "kind": "session_id",
                "source": "initial",
                "source_role": "Authority",
            },
            {
                "value_id": "authority_nonce",
                "kind": "challenge",
                "source": "fresh",
                "source_role": "Authority",
            },
        ],
        "transcripts": [
            {
                "transcript_id": "proof_payload",
                "components": [
                    "applicant_name",
                    "authority_name",
                    "request_scope",
                    "exchange_id",
                    "authority_nonce",
                ],
            }
        ],
        "hash_bindings": [],
        "authentications": [
            {"key_initialization": "repeatable", 
                "authentication_id": "applicant_proof",
                "kind": "signature",
                "producer_role": "Applicant",
                "verifier_role": "Authority",
                "message_ref": "proof_payload",
                "evidence_ref": "applicant_signature",
                "verified_ref": "applicant_signature_valid",
                "verification_trust_source": "registered",
            }
        ],
        "dh_exchanges": [],
        "messages": [
            {
                "message_id": "proof_request",
                "sender": "Applicant",
                "receiver": "Authority",
                "fields": ["request_scope"],
            },
            {
                "message_id": "freshness_offer",
                "sender": "Authority",
                "receiver": "Applicant",
                "fields": ["exchange_id", "authority_nonce"],
            },
            {
                "message_id": "signed_proof",
                "sender": "Applicant",
                "receiver": "Authority",
                "fields": ["proof_payload", "applicant_signature"],
            },
        ],
        "states": [],
        "security_intents": [
            {"goal_id": "proof_executes", "kind": "exists_trace"},
            {
                "goal_id": "authority_agrees_with_applicant",
                "kind": "injective_agreement",
                "agreement_fields": ["proof_payload"],
                "verified_ref": "applicant_signature_valid",
            },
        ],
        "threat_assumptions": ["The adversary controls the network."],
        "modeling_abstractions": [
            "The Authority challenge is fresh in each symbolic run."
        ],
    }
    return elaborate_requirement_semantic_plan(
        plan,
        source_text=(
            "An Applicant signs an Authority challenge bound to both identities, "
            "the request scope, and the exchange identifier."
        ),
    )["requirement_environment"]


def test_search_synthesizes_renamed_signature_protocol_without_vertical_slice(
    monkeypatch,
) -> None:
    import sylph_tr.generation.executable_protocol_operator as legacy

    def forbidden(*args, **kwargs):
        raise AssertionError("the protocol-specific vertical slice was called")

    monkeypatch.setattr(legacy, "compose_signed_challenge_vertical_slice", forbidden)
    result = synthesize_signature_operator_graph(_renamed_signature_environment())

    assert result["schema_version"] == SIGNATURE_OPERATOR_SEARCH_VERSION
    assert result["supported"] is True
    assert result["search"]["algorithm"] == "deterministic_best_first"
    assert result["search"]["expanded_nodes"] >= 2
    assert result["search"]["accepted_candidate_id"]
    assert result["semantic_action_plan"]["protocol_id"] == "RenamedProofExchange"
    assert {
        node["operator"] for node in result["operator_graph"]["nodes"]
    } >= {
        "fresh",
        "construct_transcript",
        "sign",
        "reconstruct_transcript",
        "verify_signature",
        "create_state",
        "consume_state",
        "emit_running",
        "emit_commit",
    }
    assert result["proof_authority"] == "none"


def test_atomic_catalog_declares_closed_semantic_contracts() -> None:
    catalog = signature_atomic_operator_catalog()
    assert {row["operator_id"] for row in catalog["operators"]} == {
        "fresh",
        "send",
        "receive",
        "construct_transcript",
        "sign",
        "reconstruct_transcript",
        "verify_signature",
        "create_state",
        "load_state",
        "consume_state",
        "emit_running",
        "emit_commit",
        "emit_secret",
        "check_equality",
        "derive_public_key",
        "bind_identity",
        "bind_context",
        "terminate",
    }
    required_contract_fields = {
        "inputs",
        "outputs",
        "type_constraints",
        "owner_constraints",
        "allowed_sources",
        "preconditions",
        "state_effect",
        "knowledge_effect",
        "failure_conditions",
        "ir_operation",
        "network_or_event_effect",
    }
    assert all(
        set(row["contract"]) == required_contract_fields
        for row in catalog["operators"]
    )
    assert all(row["proof_authority"] == "none" for row in catalog["operators"])


def test_accepted_search_state_records_all_required_constraint_domains() -> None:
    result = synthesize_signature_operator_graph(_renamed_signature_environment())
    state = result["search"]["accepted_state"]
    assert set(state) == {
        "role_knowledge",
        "network_sent_fields",
        "network_receivable_fields",
        "fresh_values",
        "long_term_key_ownership",
        "message_edges",
        "active_states",
        "consumed_states",
        "constructed_transcripts",
        "verified_evidence",
        "emitted_events",
        "unsatisfied_requirements",
        "unsatisfied_property_evidence",
        "cost",
        "history",
        "value_sources",
    }
    allowed_sources = {
        "initial_knowledge",
        "freshly_generated",
        "received_from_network",
        "loaded_from_state",
        "deterministically_derived",
        "cryptographically_derived",
    }
    assert state["unsatisfied_requirements"] == []
    assert state["unsatisfied_property_evidence"] == []
    assert set(state["value_sources"].values()) <= allowed_sources
    assert state["value_sources"]["applicant_signature"] == "cryptographically_derived"
    assert "proof_payload" not in state["role_knowledge"]["Authority"] or (
        state["value_sources"]["proof_payload"] != "cryptographically_derived"
    )


def test_initial_challenge_cannot_be_relabelled_as_freshness() -> None:
    environment = _renamed_signature_environment()
    authority = next(row for row in environment["roles"] if row["id"] == "Authority")
    authority["initial_values"].append("authority_nonce")

    result = synthesize_signature_operator_graph(environment)

    assert result["supported"] is False
    assert result["diagnostics"][0]["code"] == "search.injective_freshness_unsatisfied"


def test_commit_before_verification_requirement_is_unsatisfiable() -> None:
    result = synthesize_signature_operator_graph(
        _renamed_signature_environment(),
        synthesis_constraints={"commit_must_precede_verification": True},
    )

    assert result["supported"] is False
    assert result["diagnostics"][0]["code"] == "search.unsatisfiable_event_order"


def test_blocking_a_counterexample_candidate_searches_a_different_graph() -> None:
    environment = _renamed_signature_environment()
    environment["states"].append(
        {
            "id": "declaredProofPending",
            "owner": "Authority",
            "access_roles": ["Authority"],
            "persistent": False,
            "initial": False,
            "fields": ["authority_nonce"],
        }
    )
    first = synthesize_signature_operator_graph(environment)

    second = synthesize_signature_operator_graph(
        environment,
        synthesis_constraints={
            "blocked_candidate_ids": [first["search"]["accepted_candidate_id"]],
            "counterexample_constraints": [
                {
                    "kind": "exclude_candidate_graph",
                    "source": "tamarin_counterexample",
                }
            ],
        },
    )

    assert second["supported"] is True
    assert second["search"]["accepted_candidate_id"] != first["search"]["accepted_candidate_id"]
    assert second["search"]["blocked_candidate_ids"] == [
        first["search"]["accepted_candidate_id"]
    ]
    assert any(
        row["reason"] == "search.blocked_by_counterexample"
        for row in second["search"]["pruned_candidates"]
    )


def test_blocking_the_only_candidate_fails_closed_without_inventing_a_graph() -> None:
    environment = _renamed_signature_environment()
    first = synthesize_signature_operator_graph(environment)
    exhausted = synthesize_signature_operator_graph(
        environment,
        synthesis_constraints={
            "blocked_candidate_ids": [first["search"]["accepted_candidate_id"]]
        },
    )
    assert exhausted["supported"] is False
    assert exhausted["diagnostics"][0]["code"] == "search.no_valid_candidate"


def test_three_message_confirmation_is_scheduled_after_verified_commit() -> None:
    environment = _renamed_signature_environment()
    environment["messages"].append(
        {
            "id": "authority_confirmation",
            "sender": "Authority",
            "receiver": "Applicant",
            "fields": ["exchange_id"],
        }
    )

    result = synthesize_signature_operator_graph(environment)

    assert result["supported"] is True
    operations = [
        operation
        for step in result["semantic_action_plan"]["steps"]
        for operation in step["operations"]
    ]
    send_index = operations.index(
        {"kind": "send_message", "message_id": "authority_confirmation"}
    )
    commit_index = next(
        index for index, row in enumerate(operations) if row["kind"] == "emit_commit"
    )
    assert send_index > commit_index
    assert {"kind": "receive_message", "message_id": "authority_confirmation"} in operations


def test_graph_exposes_identity_and_context_binding_decisions() -> None:
    result = synthesize_signature_operator_graph(_renamed_signature_environment())
    graph_operators = {
        row["operator"] for row in result["operator_graph"]["nodes"]
    }
    assert "bind_identity" in graph_operators
    assert "bind_context" in graph_operators


def test_terminal_actions_have_their_own_atomic_provenance() -> None:
    result = synthesize_signature_operator_graph(_renamed_signature_environment())
    terminal_origins = [
        row["origin"]["operator_id"]
        for row in result["action_origins"]
        if row["operation_kind"] == "terminate"
    ]

    assert terminal_origins
    assert set(terminal_origins) == {"terminate"}


def test_undefined_anonymous_identity_binding_is_unsupported() -> None:
    result = synthesize_signature_operator_graph(
        _renamed_signature_environment(),
        synthesis_constraints={
            "anonymous_signer": True,
            "require_explicit_identity_binding": True,
            "anonymous_identity_mechanism": None,
        },
    )

    assert result["supported"] is False
    assert result["diagnostics"][0]["code"] == (
        "search.unsupported_identity_semantics"
    )


def test_search_synthesizes_message_topology_when_requirement_has_no_messages() -> None:
    environment = _renamed_signature_environment()
    environment["messages"] = []

    result = synthesize_signature_operator_graph(environment)

    assert result["supported"] is True
    assert result["search"]["topology_mode"] == (
        "synthesized_from_semantic_obligations"
    )
    assert result["search"]["declared_message_count"] == 0
    generated_messages = result["augmented_requirement_environment"]["messages"]
    assert [
        (row["sender"], row["receiver"], row["fields"])
        for row in generated_messages
    ] == [
        ("Applicant", "Authority", ["request_scope"]),
        ("Authority", "Applicant", ["exchange_id", "authority_nonce"]),
        ("Applicant", "Authority", ["proof_payload", "applicant_signature"]),
    ]
    assert result["search"]["accepted_state"]["unsatisfied_requirements"] == []


def test_confirmation_semantics_adds_a_post_commit_message_without_topology_hint() -> None:
    environment = _renamed_signature_environment()
    environment["messages"] = []

    result = synthesize_signature_operator_graph(
        environment,
        synthesis_constraints={
            "require_post_verification_confirmation": True,
            "confirmation_fields": ["exchange_id"],
        },
    )

    assert result["supported"] is True
    generated_messages = result["augmented_requirement_environment"]["messages"]
    assert [
        (row["sender"], row["receiver"], row["fields"])
        for row in generated_messages
    ][-1] == ("Authority", "Applicant", ["exchange_id"])
    operations = [
        operation
        for step in result["semantic_action_plan"]["steps"]
        for operation in step["operations"]
    ]
    commit_index = next(
        index for index, row in enumerate(operations) if row["kind"] == "emit_commit"
    )
    confirmation_id = generated_messages[-1]["id"]
    confirmation_send_index = operations.index(
        {"kind": "send_message", "message_id": confirmation_id}
    )
    assert confirmation_send_index > commit_index


def test_search_schedules_every_declared_prerequisite_message() -> None:
    environment = _renamed_signature_environment()
    environment["values"].append(
        {
            "id": "second_request_field",
            "type": {"kind": "Request"},
            "creator": "Applicant",
            "public": False,
        }
    )
    applicant = next(
        row for row in environment["roles"] if row["id"] == "Applicant"
    )
    applicant["initial_values"].append("second_request_field")
    environment["semantic_relations"]["transcripts"]["proof_payload"].append(
        "second_request_field"
    )
    environment["messages"].insert(
        1,
        {
            "id": "second_prerequisite",
            "sender": "Applicant",
            "receiver": "Authority",
            "fields": ["second_request_field"],
        },
    )

    result = synthesize_signature_operator_graph(environment)

    assert result["supported"] is True
    operations = [
        operation
        for step in result["semantic_action_plan"]["steps"]
        for operation in step["operations"]
    ]
    assert {
        row["message_id"]
        for row in operations
        if row["kind"] == "send_message"
    } == {row["id"] for row in environment["messages"]}
    assert {
        row["message_id"]
        for row in operations
        if row["kind"] == "receive_message"
    } == {row["id"] for row in environment["messages"]}


def test_search_reports_real_best_first_atomic_operator_schedule() -> None:
    environment = _renamed_signature_environment()
    environment["messages"] = []

    result = synthesize_signature_operator_graph(environment)

    scheduler = result["search"]["operator_scheduler"]
    assert scheduler["algorithm"] == "deterministic_best_first_operator_scheduler"
    assert scheduler["expanded_states"] >= len(
        result["semantic_action_plan"]["steps"]
    )
    assert scheduler["scheduled_action_ids"]
    assert scheduler["goal_satisfied"] is True


def test_counterexample_blocking_switches_persistent_state_to_linear_state() -> None:
    environment = _renamed_signature_environment()

    first = synthesize_signature_operator_graph(
        environment,
        synthesis_constraints={"explore_state_reuse_first": True},
    )

    assert first["supported"] is True
    first_operations = [
        operation
        for step in first["semantic_action_plan"]["steps"]
        for operation in step["operations"]
    ]
    assert any(
        row["kind"] == "read_persistent_state" for row in first_operations
    )
    first_candidate = first["search"]["accepted_candidate_id"]

    second = synthesize_signature_operator_graph(
        environment,
        synthesis_constraints={
            "explore_state_reuse_first": True,
            "blocked_candidate_ids": [first_candidate],
        },
    )

    assert second["supported"] is True
    assert second["search"]["accepted_candidate_id"] != first_candidate
    second_operations = [
        operation
        for step in second["semantic_action_plan"]["steps"]
        for operation in step["operations"]
    ]
    assert any(row["kind"] == "consume_state" for row in second_operations)
    selected_state = next(
        row
        for row in second["augmented_requirement_environment"]["states"]
        if row["id"].endswith("Pending")
    )
    assert selected_state["persistent"] is False
