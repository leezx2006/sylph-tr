"""Fixture safety of the real integration runner; no prover or LLM is called."""
import importlib.util
from pathlib import Path


def runner():
    path = Path(__file__).resolve().parents[2] / "tools/evaluation/verify_canonical_trust_tamarin.py"
    assert path.exists(), "the real canonical trust integration runner must exist"
    spec = importlib.util.spec_from_file_location("canonical_trust_runner", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_frozen_attack_pair_keeps_the_same_nonempty_security_contract():
    fixtures, registry = runner().prepare_fixtures(60)
    assert set(fixtures) == {"positive", "replay_negative"}
    positive = registry["tasks"]["positive"]["property_ast"]
    negative = registry["tasks"]["replay_negative"]["property_ast"]
    assert positive == negative
    assert [(row["id"], row["kind"]) for row in positive["properties"]] == [
        ("HostDerivedExecutability", "exists_trace"), ("InjectiveAgreement", "injective_agreement")]
    assert fixtures["positive"]["requirement_environment"]["states"][0]["persistent"] is False
    assert fixtures["replay_negative"]["requirement_environment"]["states"][0]["persistent"] is True
    assert fixtures["replay_negative"]["fixed_semantic_action_plan"]["steps"][2]["operations"][0] == {
        "kind": "read_persistent_state", "state_id": "PendingChallenge"}


def test_real_runner_fixtures_disable_every_generation_path_and_bind_both_roots():
    fixtures, _ = runner().prepare_fixtures(60)
    for name, payload in fixtures.items():
        assert payload["host_task_id"] == name
        assert payload["task_mode"] == "model_existing"
        assert payload["executable_operator_mode"] is False
        assert payload["text_rag_enabled"] is False
        assert payload["operator_cegis_enabled"] is False
        assert payload["proof_timeout_seconds"] == 60
        obligations = payload["document_contract"]["obligations"]
        assert {row["target"]["artifact"] for row in obligations} == {
            "requirement_environment", "semantic_action_plan"}
        assert all(row["target"]["pointer"] == "" for row in obligations)


def test_runner_rejects_unbounded_or_invalid_time_budgets():
    import pytest
    for budget in (0, -1, True, 1.5, 86401):
        with pytest.raises(ValueError):
            runner().prepare_fixtures(budget)
