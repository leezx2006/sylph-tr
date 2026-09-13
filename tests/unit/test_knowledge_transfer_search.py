"""Literal planning tasks: no signature protocol topology in the planner input."""

from sylph_tr.generation.knowledge_transfer_search import (
    DeliveryRequirement,
    KnowledgeDerivation,
    search_knowledge_transfers,
)


def test_interleaved_derivations_can_reverse_independent_local_actions():
    kwargs = dict(
        initial_knowledge={"A": set(), "B": set()},
        derivations=[KnowledgeDerivation("x", "A", (), ("x",)), KnowledgeDerivation("y", "B", (), ("y",))],
        required_knowledge={"A": {"x"}, "B": {"y"}}, transferable_values=set(), max_messages=0,
        derivation_policy="interleaved",
    )
    first = search_knowledge_transfers(**kwargs)
    second = search_knowledge_transfers(**kwargs, excluded_witness_sha256=[first["witness_sha256"]])
    assert first["found"] and second["found"]
    assert [op["derivation_id"] for op in first["actions"]] == ["x", "y"]
    assert [op["derivation_id"] for op in second["actions"]] == ["y", "x"]
    assert first["messages"] == second["messages"] == []
    exhausted = search_knowledge_transfers(**kwargs, excluded_witness_sha256=[first["witness_sha256"], second["witness_sha256"]])
    assert exhausted["status"] == "exhausted_finite_space"


def test_interleaved_derivation_can_run_after_last_allowed_message():
    result = search_knowledge_transfers(
        initial_knowledge={"A": {"evidence"}, "B": set()},
        derivations=[KnowledgeDerivation("verify", "B", ("evidence",), ("accepted",))],
        required_knowledge={"B": {"accepted"}}, transferable_values={"evidence"},
        max_messages=1, derivation_policy="interleaved",
    )
    assert result["found"] is True
    assert [op["kind"] for op in result["actions"]] == ["transfer", "derive"]
    assert result["cost"] == {"messages": 1, "fields": 1}


def test_interleaved_derivation_cannot_bypass_missing_inputs():
    result = search_knowledge_transfers(
        initial_knowledge={"A": set()},
        derivations=[KnowledgeDerivation("sign", "A", ("key",), ("signature",))],
        required_knowledge={"A": {"signature"}}, transferable_values=set(),
        max_messages=0, derivation_policy="interleaved",
    )
    assert result["found"] is False
    assert result["status"] == "exhausted_finite_space"


def test_excluding_one_history_does_not_exclude_other_paths_to_same_knowledge():
    kwargs = dict(initial_knowledge={"A": {"x", "y"}, "B": set()}, derivations=[],
                  required_knowledge={"B": {"x", "y"}}, transferable_values={"x", "y"}, max_messages=2)
    first = search_knowledge_transfers(**kwargs)
    second = search_knowledge_transfers(**kwargs, excluded_witness_sha256=[first["witness_sha256"]])
    assert second["found"] is True
    assert first["messages"] == [{"sender": "A", "receiver": "B", "fields": ["x", "y"]}]
    assert second["messages"] == [
        {"sender": "A", "receiver": "B", "fields": ["x"]},
        {"sender": "A", "receiver": "B", "fields": ["y"]},
    ]
    third = search_knowledge_transfers(**kwargs, excluded_witness_sha256=[first["witness_sha256"], second["witness_sha256"]])
    assert third["found"] is True
    assert third["messages"] == [
        {"sender": "A", "receiver": "B", "fields": ["y"]},
        {"sender": "A", "receiver": "B", "fields": ["x"]},
    ]
    assert first["final_knowledge"] == second["final_knowledge"] == third["final_knowledge"]
    exhausted = search_knowledge_transfers(**kwargs, excluded_witness_sha256=[
        row["witness_sha256"] for row in (first, second, third)
    ])
    assert exhausted["found"] is False
    assert exhausted["status"] == "exhausted_finite_space"


def test_required_delivery_waits_for_local_evidence_even_if_receiver_knows_field():
    result = search_knowledge_transfers(
        initial_knowledge={"A": {"x", "evidence"}, "B": {"x"}},
        derivations=[KnowledgeDerivation("approve", "B", ("evidence",), ("approval",))],
        required_knowledge={}, transferable_values={"x", "evidence"}, max_messages=2,
        required_deliveries=[DeliveryRequirement("notify", "B", "A", ("x",), ("approve",))],
    )
    assert result["found"] is True
    assert result["messages"] == [
        {"sender": "A", "receiver": "B", "fields": ["evidence"]},
        {"sender": "B", "receiver": "A", "fields": ["x"]},
    ]
    assert result["actions"][-1]["satisfies_delivery"] == "notify"


def test_search_transfers_only_values_with_a_sender_source():
    result = search_knowledge_transfers(
        initial_knowledge={"Sender": {"payload"}, "Receiver": set()},
        derivations=[], required_knowledge={"Receiver": {"payload"}},
        transferable_values={"payload"}, max_messages=1,
    )
    assert result["found"] is True
    assert result["messages"] == [{"sender": "Sender", "receiver": "Receiver", "fields": ["payload"]}]
    assert result["proof_authority"] == "none"


def test_opaque_signature_cannot_supply_its_plaintext():
    result = search_knowledge_transfers(
        initial_knowledge={"Signer": {"signature"}, "Verifier": set()},
        derivations=[], required_knowledge={"Verifier": {"message"}},
        transferable_values={"signature", "message"}, max_messages=3,
    )
    assert result["found"] is False
    assert result["status"] == "exhausted_finite_space"


def test_generic_three_role_relay_is_not_a_challenge_response_template():
    result = search_knowledge_transfers(
        initial_knowledge={"Origin": {"record"}, "Relay": set(), "Sink": set()},
        derivations=[], required_knowledge={"Sink": {"record"}},
        transferable_values={"record"}, allowed_edges={("Origin", "Relay"), ("Relay", "Sink")},
        max_messages=2,
    )
    assert result["found"] is True
    assert result["messages"] == [
        {"sender": "Origin", "receiver": "Relay", "fields": ["record"]},
        {"sender": "Relay", "receiver": "Sink", "fields": ["record"]},
    ]


def test_local_derivations_and_business_order_drive_network_structure():
    result = search_knowledge_transfers(
        initial_knowledge={"Applicant": {"request", "privateKey"}, "Authority": {"publicKey"}},
        derivations=[
            KnowledgeDerivation("fresh", "Authority", ("request",), ("challenge",)),
            KnowledgeDerivation("sign", "Applicant", ("challenge", "request", "privateKey"), ("signature",)),
            KnowledgeDerivation("verify", "Authority", ("challenge", "request", "signature", "publicKey"), ("accepted",)),
        ],
        required_knowledge={"Authority": {"accepted"}},
        transferable_values={"request", "challenge", "signature"}, max_messages=3,
    )
    assert result["found"] is True
    assert result["messages"] == [
        {"sender": "Applicant", "receiver": "Authority", "fields": ["request"]},
        {"sender": "Authority", "receiver": "Applicant", "fields": ["challenge"]},
        {"sender": "Applicant", "receiver": "Authority", "fields": ["signature"]},
    ]
    assert [row["derivation_id"] for row in result["actions"] if row["kind"] == "derive"] == ["fresh", "sign", "verify"]


def test_budget_exhaustion_is_not_infeasibility():
    result = search_knowledge_transfers(
        initial_knowledge={"A": {"x"}, "B": set()}, derivations=[],
        required_knowledge={"B": {"x"}}, transferable_values={"x"},
        max_messages=1, max_nodes=1,
    )
    assert result["found"] is False
    assert result["status"] == "budget_exhausted"


def test_same_requirements_have_deterministic_candidate_order():
    kwargs = dict(
        initial_knowledge={"A": {"x", "y"}, "B": set()}, derivations=[],
        required_knowledge={"B": {"x", "y"}}, transferable_values={"x", "y"}, max_messages=2,
    )
    first = search_knowledge_transfers(**kwargs)
    assert first == search_knowledge_transfers(**kwargs)
    assert first["messages"] == [{"sender": "A", "receiver": "B", "fields": ["x", "y"]}]
