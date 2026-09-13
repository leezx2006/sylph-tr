"""Typed, role-local provenance must be enforced by the actual search."""

from copy import deepcopy

import pytest

from sylph_tr.generation.knowledge_transfer_search import KnowledgeDerivation, search_knowledge_transfers
from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph
from unit.test_signature_goal_negative_contract import explicit_goal


def planning_task():
    return dict(
        initial_knowledge={"A": {"message", "sk"}, "B": {"message", "pk"}},
        derivations=[
            KnowledgeDerivation("sign", "A", ("message", "sk"), ("signature",), "sign"),
            KnowledgeDerivation("running", "A", ("signature", "message"), ("running",), "emit_running"),
            KnowledgeDerivation("verify", "B", ("message", "message", "signature", "pk"), ("verified",), "verify_signature"),
            KnowledgeDerivation("commit", "B", ("verified", "message"), ("commit",), "emit_commit"),
        ],
        required_knowledge={"A": {"running"}, "B": {"commit"}},
        transferable_values={"signature"}, max_messages=1,
        value_types={"message": "Transcript", "sk": "SigningKey", "pk": "VerificationKey",
                     "signature": "Signature", "verified": "Verified", "running": "RunningEvent", "commit": "CommitEvent"},
        value_owners={"sk": "A", "pk": "A", "signature": "A", "verified": "B", "running": "A", "commit": "B"},
    )


@pytest.mark.parametrize("policy", ["eager_closure", "interleaved"])
def test_live_frontier_separates_data_verified_evidence_and_events(policy):
    result = search_knowledge_transfers(**planning_task(), derivation_policy=policy)
    assert result["found"] is True
    state = result["typed_frontier"]
    assert state["role_knowledge"] == {"A": ["message", "signature", "sk"], "B": ["message", "pk", "signature"]}
    assert state["verified_evidence"] == {"A": [], "B": ["verified"]}
    assert state["emitted_events"] == {"A": ["running"], "B": ["commit"]}
    assert state["value_sources"]["A"]["signature"]["source"] == "cryptographically_derived"
    assert state["value_sources"]["B"]["signature"]["source"] == "received_from_network"
    assert state["value_sources"]["B"]["signature"]["sender"] == "A"
    assert "commit" not in state["value_sources"]["B"]
    assert state["proof_authority"] == "none"


@pytest.mark.parametrize("fault", ["private_key_on_wire", "verified_on_wire", "event_on_wire",
    "foreign_key", "wrong_sign_input", "undeclared_value", "preexisting_verification", "preexisting_event"])
def test_search_rejects_invalid_typed_domain_before_any_expansion(fault):
    task = planning_task()
    if fault == "private_key_on_wire": task["transferable_values"].add("sk")
    elif fault == "verified_on_wire": task["transferable_values"].add("verified")
    elif fault == "event_on_wire": task["transferable_values"].add("commit")
    elif fault == "foreign_key": task["value_owners"]["sk"] = "B"
    elif fault == "wrong_sign_input": task["value_types"]["message"] = "Signature"
    elif fault == "undeclared_value": del task["value_types"]["signature"]
    elif fault == "preexisting_verification": task["initial_knowledge"]["B"].add("verified")
    else: task["initial_knowledge"]["B"].add("commit")
    with pytest.raises(ValueError, match="planning"):
        search_knowledge_transfers(**task, max_nodes=1)


def test_signature_goal_path_enables_typed_frontier_without_caller_opt_in():
    result = synthesize_signature_operator_graph(explicit_goal())
    assert result["supported"] is True
    state = result["goal_search"]["knowledge_plan"].get("typed_frontier")
    assert state is not None, "production Goal path still uses untyped search"
    assert "HostSignatureVerified" not in state["role_knowledge"]["Authority"]
    assert state["verified_evidence"]["Authority"] == ["HostSignatureVerified"]
    assert state["value_types"]["HostSignatureChallenge"] == "Challenge"
    assert state["value_sources"]["Authority"]["HostSignatureChallenge"]["source"] == "freshly_generated"
    assert state["value_sources"]["Applicant"]["HostSignatureChallenge"]["source"] == "received_from_network"


def test_frontier_branches_do_not_mutate_the_input_or_previous_result():
    task = planning_task()
    task["derivation_policy"] = "interleaved"
    before = deepcopy(task)
    first = search_knowledge_transfers(**task)
    frozen_first = deepcopy(first)
    second = search_knowledge_transfers(**task, excluded_witness_sha256=[first["witness_sha256"]])
    assert second["found"] is True
    assert first == frozen_first and task == before
    assert second["typed_frontier"]["role_knowledge"] == first["typed_frontier"]["role_knowledge"]


@pytest.mark.parametrize("fault", ["verified_as_data", "forged_source", "wrong_type", "wrong_owner",
                                  "missing_events", "missing_frontier", "invented_state", "boolean_action_index"])
def test_independent_reviewer_does_not_trust_self_reported_frontier(fault):
    from sylph_tr.benchmark.signature_knowledge_review import review_signature_knowledge_witness
    from sylph_tr.generation.semantic_action_plan import SemanticActionError
    goal = explicit_goal()
    result = synthesize_signature_operator_graph(goal)
    witness = deepcopy(result["goal_search"]["knowledge_plan"])
    frontier = witness["typed_frontier"]
    if fault == "verified_as_data": frontier["role_knowledge"]["Authority"].append("HostSignatureVerified")
    elif fault == "forged_source": frontier["value_sources"]["Applicant"]["HostSignatureChallenge"]["source"] = "initial_knowledge"
    elif fault == "wrong_type": frontier["value_types"]["HostSignatureEvidence"] = "Transcript"
    elif fault == "wrong_owner": frontier["value_owners"]["HostSignatureAuthenticationSigningPrivateKey"] = "Authority"
    elif fault == "missing_events": frontier["emitted_events"]["Authority"] = []
    elif fault == "missing_frontier": del witness["typed_frontier"]
    elif fault == "invented_state": frontier["active_states"] = [{"state_id": "InventedVerifiedSession"}]
    else:
        source = next(source for role in frontier["value_sources"].values() for source in role.values()
                      if type(source["action_index"]) is int and source["action_index"] in (0, 1))
        source["action_index"] = bool(source["action_index"])
    with pytest.raises(SemanticActionError, match="frontier"):
        review_signature_knowledge_witness(goal, result["augmented_requirement_environment"],
            result["semantic_action_plan"], witness)


@pytest.mark.parametrize("policy", ["eager_closure", "interleaved"])
@pytest.mark.parametrize("construction", ["flat", "staged"])
@pytest.mark.parametrize("key_mode", ["registered", "derived_pinned"])
def test_independent_frontier_replay_accepts_genuine_search_variants(policy, construction, key_mode):
    from sylph_tr.benchmark.signature_knowledge_review import review_signature_knowledge_witness
    goal = explicit_goal()
    result = synthesize_signature_operator_graph(goal, synthesis_constraints={
        "derivation_policy": policy, "transcript_construction_order": [construction], "public_key_mode": key_mode})
    assert result["supported"] is True, result.get("diagnostics")
    review = review_signature_knowledge_witness(goal, result["augmented_requirement_environment"],
        result["semantic_action_plan"], result["goal_search"]["knowledge_plan"])
    assert review["typed_frontier_replayed"] is True
