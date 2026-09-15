"""Authentication events must be searched actions, not hidden lowering effects."""

from copy import deepcopy

import pytest

from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph
from sylph_tr.benchmark.signature_knowledge_review import review_signature_knowledge_witness
from sylph_tr.generation.semantic_action_plan import SemanticActionError
from unit.test_signature_goal_negative_contract import explicit_goal


def small_goal():
    goal = explicit_goal()
    goal.update(inputs=[], agreement_fields=[], injective=False,
                freshness_allowed=False, max_messages=1)
    return goal


def test_interleaved_search_can_move_running_across_a_network_transfer():
    # A fixed append-after-sign lowering cannot realize both event schedules.
    goal, blocked, placements = small_goal(), [], set()
    for _ in range(12):
        result = synthesize_signature_operator_graph(goal, synthesis_constraints={
            "derivation_policy": "interleaved", "blocked_candidate_ids": blocked,
        })
        assert result["supported"] is True, result.get("diagnostics")
        actions = result["goal_search"]["knowledge_plan"]["actions"]
        running = next(i for i,a in enumerate(actions) if a.get("operator") == "emit_running")
        transfer = next(i for i,a in enumerate(actions) if a["kind"] == "transfer")
        placements.add(running < transfer)
        assert result["signature_goal"] == goal
        blocked.append(result["search"]["accepted_candidate_id"])
        if placements == {False, True}:
            break
    assert placements == {False, True}


@pytest.mark.parametrize("policy", ["eager_closure", "interleaved"])
def test_authentication_events_have_explicit_search_preconditions(policy):
    goal = small_goal()
    result = synthesize_signature_operator_graph(goal, synthesis_constraints={"derivation_policy": policy})
    assert result["supported"] is True, result.get("diagnostics")
    actions = result["goal_search"]["knowledge_plan"]["actions"]
    events = [a for a in actions if a.get("operator") in {"emit_running", "emit_commit"}]
    assert len(events) == 2  # catches the old sign/verify implicit expansion
    running = next(a for a in events if a["operator"] == "emit_running")
    commit = next(a for a in events if a["operator"] == "emit_commit")
    assert running["role"] == goal["signer"]
    assert running["requires"] == ["HostSignatureEvidence", "HostSignerIdentity", "HostVerifierIdentity"]
    assert commit["role"] == goal["verifier"]
    assert commit["requires"] == ["HostSignatureVerified", "HostSignerIdentity", "HostVerifierIdentity"]
    assert actions.index(running) > next(i for i,a in enumerate(actions) if a.get("operator") == "sign")
    assert actions.index(commit) > next(i for i,a in enumerate(actions) if a.get("operator") == "verify_signature")
    assert review_signature_knowledge_witness(goal, result["augmented_requirement_environment"],
        result["semantic_action_plan"], result["goal_search"]["knowledge_plan"])["replayed"] is True


@pytest.mark.parametrize("fault", ["missing_running", "missing_commit", "early_commit", "unverified_commit"])
def test_independent_witness_replay_rejects_event_tampering(fault):
    goal = small_goal()
    result = synthesize_signature_operator_graph(goal)
    witness = deepcopy(result["goal_search"]["knowledge_plan"])
    events = {a.get("operator"): a for a in witness["actions"] if a.get("operator") in {"emit_running", "emit_commit"}}
    assert set(events) == {"emit_running", "emit_commit"}
    if fault.startswith("missing_"):
        witness["actions"].remove(events["emit_" + fault.removeprefix("missing_")])
    elif fault == "early_commit":
        witness["actions"].remove(events["emit_commit"])
        witness["actions"].insert(0, events["emit_commit"])
    else:
        events["emit_commit"]["requires"].remove("HostSignatureVerified")
    from sylph_tr.hashing import canonical_sha256
    witness["witness_sha256"] = canonical_sha256(witness["actions"])
    with pytest.raises(SemanticActionError):
        review_signature_knowledge_witness(goal, result["augmented_requirement_environment"],
            result["semantic_action_plan"], witness)
