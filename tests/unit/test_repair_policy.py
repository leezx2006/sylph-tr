"""Host-only policy tests. No protocol catalog, model call or prover is used."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import importlib
import importlib.util
import math

import pytest


def implementation():
    name = "sylph_tr.generation.repair_policy"
    assert importlib.util.find_spec(name), "host-bounded repair policy has not been implemented"
    return importlib.import_module(name)


def context(**changes):
    return {"workflow_id": "task", "candidate_sha256": "a" * 64,
            "failure_code": "scope.missing_value", "failure_stage": "semantic_action_rejected",
            "local_allowed": True, "retrieval_allowed": True, "checkpoint_allowed": False,
            "cancelled": False, "budget_remaining": 2, "tool_error": False,
            "needs_clarification": False, "operator_owned": False,
            "step_count": 3, "affected_steps": 1, "attempt_count": 0, **changes}


def ledger(tmp_path, **config):
    api = implementation()
    return api.PolicyLedger(tmp_path / "policy.sqlite3", binding={"source_version": "test-v1"},
                            config=api.normalize_config({"mode": "linucb", **config}))


@pytest.mark.parametrize("raw", [
    {"mode": "invented"}, {"mode": "linucb", "alpha": float("nan")},
    {"mode": "linucb", "alpha": True}, {"mode": "linucb", "epsilon": 1.1},
    {"mode": "linucb", "seed": -1}, {"mode": "linucb", "allow_weaken_goal": True}, [],
])
def test_invalid_configuration_is_rejected_before_selection(raw):
    with pytest.raises(ValueError):
        implementation().normalize_config(raw)


@pytest.mark.parametrize("flag,value", [("cancelled", True), ("tool_error", True),
    ("needs_clarification", True), ("budget_remaining", 0), ("operator_owned", True)])
def test_mandatory_stop_masks_all_learned_actions(flag, value):
    assert implementation().eligible_actions(context(**{flag: value}))["allowed"] == []


def test_only_capable_actions_are_offered():
    api = implementation()
    assert api.eligible_actions(context(retrieval_allowed=False))["allowed"] == ["local"]
    assert api.eligible_actions(context(local_allowed=False, checkpoint_allowed=True))["allowed"] == ["checkpoint"]
    assert api.eligible_actions(context(local_allowed=False))["allowed"] == []


def test_linear_confidence_score_matches_hand_computed_diagonal_case():
    api = implementation()
    # A=diag(2,1), b=(2,0), x=(1,0): prediction=1, uncertainty=sqrt(1/2).
    result = api.linucb_score([[2., 0.], [0., 1.]], [2., 0.], [1., 0.], 2.)
    assert result["prediction"] == pytest.approx(1.)
    assert result["uncertainty"] == pytest.approx(math.sqrt(.5))
    assert result["score"] == pytest.approx(1 + 2 * math.sqrt(.5))


def test_shadow_executes_baseline_and_does_not_claim_random_exposure(tmp_path):
    store = ledger(tmp_path, mode="shadow")
    decision = store.begin("one", context=context(), baseline="retrieve_local")
    assert decision["executed"] == "retrieve_local"
    assert decision["propensities"]["retrieve_local"] == 1
    assert decision["propensities"]["local"] == 0
    assert decision["authority"] == "strategy_selection_not_candidate_acceptance"


def test_feedback_updates_exactly_once_and_conflicting_replay_is_rejected(tmp_path):
    store = ledger(tmp_path)
    decision = store.begin("one", context=context(retrieval_allowed=False), baseline="local")
    before = store.summary()["update_count"]
    result = store.finish(decision["id"], label="progress", cost=.1, evidence={"candidate": "b" * 64})
    same = store.finish(decision["id"], label="progress", cost=.1, evidence={"candidate": "b" * 64})
    assert same == result
    assert store.summary()["update_count"] == before + 1
    with pytest.raises(ValueError, match="conflict"):
        store.finish(decision["id"], label="regression", cost=.1, evidence={"candidate": "c" * 64})


def test_restart_does_not_reexecute_reserved_or_completed_decision(tmp_path):
    store = ledger(tmp_path)
    decision = store.begin("one", context=context(), baseline="local")
    restarted = ledger(tmp_path)
    with pytest.raises(ValueError, match="already|interrupted"):
        restarted.begin("one", context=context(), baseline="local")
    restarted.finish(decision["id"], label="interrupted", cost=0, evidence={})
    assert restarted.summary()["update_count"] == 0
    with pytest.raises(ValueError, match="already|interrupted"):
        restarted.begin("one", context=context(), baseline="local")


def test_changed_policy_identity_cannot_reuse_database(tmp_path):
    store = ledger(tmp_path)
    with pytest.raises(ValueError, match="identity"):
        implementation().PolicyLedger(store.path, binding={"source_version": "changed"},
                                      config=implementation().normalize_config({"mode": "linucb"}))


@pytest.mark.parametrize("label", ["tool_error", "interrupted", "missing_evidence"])
def test_infrastructure_failure_is_not_a_negative_training_example(tmp_path, label):
    store = ledger(tmp_path)
    decision = store.begin("one", context=context(), baseline="local")
    row = store.finish(decision["id"], label=label, cost=.3, evidence={})
    assert row["reward"] is None
    assert store.summary()["update_count"] == 0


def test_timeout_has_no_positive_reward_and_remains_distinguishable(tmp_path):
    store = ledger(tmp_path)
    decision = store.begin("one", context=context(), baseline="local")
    row = store.finish(decision["id"], label="timeout", cost=.2, evidence={})
    assert row["reward"] <= 0
    assert row["label"] == "timeout"


def test_concurrent_reservation_has_one_winner(tmp_path):
    store = ledger(tmp_path)
    def reserve(_):
        try:
            return store.begin("same", context=context(), baseline="local")["id"]
        except ValueError:
            return None
    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(reserve, range(4)))
    assert sum(value is not None for value in outcomes) == 1
    assert len(store.summary()["decisions"]) == 1


def test_linucb_learns_from_chosen_rewards_without_training_other_arms(tmp_path):
    store = ledger(tmp_path, alpha=0., epsilon=0.)
    # First train only local with negative outcomes, then only retrieve with positive outcomes.
    for index in range(3):
        d = store.begin(str(index), context=context(retrieval_allowed=False), baseline="local")
        store.finish(d["id"], label="regression", cost=0, evidence={})
    d = store.begin("choice", context=context(), baseline="local")
    assert d["executed"] == "retrieve_local"
    store.finish(d["id"], label="progress", cost=0, evidence={})
    another = store.begin("choice2", context=context(), baseline="local")
    assert another["scores"]["retrieve_local"]["prediction"] > another["scores"]["local"]["prediction"]
    assert store.summary()["update_count"] == 4


def test_random_policy_logs_normalized_probabilities_only_for_eligible_actions(tmp_path):
    store = ledger(tmp_path, mode="random")
    d = store.begin("one", context=context(), baseline="local")
    assert d["propensities"] == {"local": .5, "retrieve_local": .5}
    assert d["executed"] in d["eligible"]


def test_begin_captures_decision_time_features_not_mutated_context(tmp_path):
    store = ledger(tmp_path)
    ctx = context()
    d = store.begin("one", context=ctx, baseline="local")
    ctx["attempt_count"] = 999
    assert store.summary()["decisions"][0]["context"]["attempt_count"] == 0
    assert d["features"] == store.summary()["decisions"][0]["features"]


def test_concurrent_feedback_updates_selected_arm_once(tmp_path):
    store = ledger(tmp_path)
    d = store.begin("one", context=context(), baseline="local")
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: store.finish(d["id"], label="progress", cost=0, evidence={}), range(4)))
    assert all(row == results[0] for row in results)
    assert store.summary()["update_count"] == 1
