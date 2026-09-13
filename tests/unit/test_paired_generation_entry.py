"""Behavioral tests for a common, LLM-owned plan boundary; no model calls."""
from copy import deepcopy
import json

import pytest

from sylph_tr.hashing import canonical_sha256
from unit.test_semantic_action_plan import base_environment, base_plan


def public_task():
    env = base_environment()
    return {
        "schema_version": "sylph-tr.public-paired-task/1.0",
        "task_id": "signature_fixture",
        "protocol_id": "SignedChallenge",
        "task_mode": "model_existing",
        "natural_language": "Bob sends a fresh challenge. Alice signs identities and challenge. Bob verifies and consumes the challenge once.",
        "interface_notes": "AliceRunning records signing; BobCommit records acceptance. Signing keys are uncompromised.",
        "identifiers": {section: [row["id"] for row in env[section]]
                        for section in ("roles", "values", "keys", "messages", "states", "events")},
        "state_kinds": {row["id"]: "persistent" if row["persistent"] else "linear" for row in env["states"]},
    }


def entry_api():
    from sylph_tr.benchmark import paired_generation_entry as entry
    return entry


def test_entry_is_implemented_without_using_host_search():
    # Missing experiment boundary, not an absent dependency, is the initial RED.
    import importlib.util
    assert importlib.util.find_spec("sylph_tr.benchmark.paired_generation_entry") is not None, "common paired entry is missing"


def test_packets_only_differ_in_atomic_guidance_and_hide_host_security_goals():
    task = public_task()
    packets = entry_api().build_pair_packets(task, approved_public_sha256=canonical_sha256(task),
                                            environment=base_environment())
    a, b = packets["A"], packets["B"]
    assert a["response_schema"] == b["response_schema"]
    assert a["payload"]["atomic_guidance"] == []
    assert len(b["payload"]["atomic_guidance"]) > 0
    stripped = deepcopy(b["payload"])
    stripped["atomic_guidance"] = []
    assert stripped == a["payload"]
    text = json.dumps(packets)
    for hidden in ("InjectiveAgreement", "property_ast", "security_goals", "formula_ast", "semantic_relations"):
        assert hidden not in text
    assert "steps" not in b["payload"]
    assert packets == entry_api().build_pair_packets(task, approved_public_sha256=canonical_sha256(task), environment=base_environment())


@pytest.mark.parametrize("mutation", ["digest", "extra", "wrong_ids", "state_kind"])
def test_public_allowlist_and_host_interface_are_bound(mutation):
    task = public_task()
    approved = canonical_sha256(task)
    if mutation == "digest":
        task["natural_language"] += " changed"
    elif mutation == "extra":
        task["property_ast"] = {"hidden": True}
        approved = canonical_sha256(task)
    elif mutation == "wrong_ids":
        task["identifiers"]["events"] = ["WrongEvent"]
        approved = canonical_sha256(task)
    else:
        task["state_kinds"]["PendingChallenge"] = "persistent"
        approved = canonical_sha256(task)
    with pytest.raises(ValueError):
        entry_api().build_pair_packets(task, approved_public_sha256=approved, environment=base_environment())


def test_atomic_guidance_cannot_be_replaced_by_task_template():
    task = public_task()
    with pytest.raises(TypeError):
        entry_api().build_pair_packets(task, approved_public_sha256=canonical_sha256(task),
            environment=base_environment(), catalog=[{"steps": base_plan()["steps"]}])


def test_unknown_adapter_capabilities_block_formal_run_before_call(tmp_path):
    from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider
    provider = CodexCliProvider(cli_path=__import__("pathlib").Path(__file__), artifacts_root=tmp_path)
    gate = entry_api().formal_readiness(provider)
    assert gate["ready"] is False
    assert "hard_token_limits_unavailable" in gate["blockers"]
    assert "execution_model_identity_unavailable" in gate["blockers"]
    assert provider._model_ledger_snapshot("unbound")["model_calls"] == 0


def test_journal_reserves_before_dispatch_and_restart_does_not_refund(tmp_path):
    api = entry_api()
    limits = api.GenerationLimits(max_calls=2, max_input_tokens=100, max_output_tokens=20, max_total_tokens=240)
    store = api.PairedAttemptJournal(tmp_path / "ledger.sqlite", binding={"task": "fixed"}, limits=limits)
    first = store.reserve("A")
    restarted = api.PairedAttemptJournal(tmp_path / "ledger.sqlite", binding={"task": "fixed"}, limits=limits)
    with pytest.raises(ValueError, match="in.flight"):
        restarted.reserve("A")
    with restarted.exclusive():
        restarted.mark_interrupted("A")
    second = restarted.reserve("A")
    assert (first, second) == (1, 2)
    restarted.complete("A", second, status="tool_error", usage=None, evidence={"failure": "transport"})
    with pytest.raises(ValueError, match="budget"):
        restarted.reserve("A")
    assert restarted.snapshot("A")["charged_tokens"] == 240
    assert restarted.reserve("B") == 1


def test_journal_rejects_changed_budget_and_terminal_replay(tmp_path):
    api = entry_api()
    path = tmp_path / "ledger.sqlite"
    store = api.PairedAttemptJournal(path, binding={"task": "fixed"}, limits=api.GenerationLimits())
    n = store.reserve("A")
    store.complete("A", n, status="generated", usage={"input_tokens": 10, "output_tokens": 5}, evidence={"response_sha256": "x"})
    store.finish("A", "awaiting_fidelity")
    with pytest.raises(ValueError, match="terminal"):
        store.reserve("A")
    with pytest.raises(ValueError, match="immutable"):
        api.PairedAttemptJournal(path, binding={"task": "changed"}, limits=api.GenerationLimits())
    with pytest.raises(ValueError, match="immutable"):
        api.PairedAttemptJournal(path, binding={"task": "fixed"}, limits=api.GenerationLimits(max_calls=3))


def test_journal_rejects_inconsistent_or_over_budget_usage(tmp_path):
    api = entry_api()
    store = api.PairedAttemptJournal(tmp_path / "ledger.sqlite", binding={},
        limits=api.GenerationLimits(max_input_tokens=100, max_output_tokens=20, max_total_tokens=500))
    n = store.reserve("A")
    with pytest.raises(ValueError):
        store.complete("A", n, status="generated", usage={"input_tokens": -1, "output_tokens": 5}, evidence={})
    row = store.complete("A", n, status="generated", usage={"input_tokens": 101, "output_tokens": 5}, evidence={})
    assert row["status"] == "budget_exceeded"
    assert row["charged_tokens"] == 106


def test_both_arms_preserve_provider_plan_and_never_synthesize(tmp_path):
    api = entry_api()
    task = public_task()
    packets = api.build_pair_packets(task, approved_public_sha256=canonical_sha256(task), environment=base_environment())
    class FixtureProvider:
        def __init__(self):
            self.received = []
        def call_once(self, *, messages, response_schema, timeout_seconds):
            self.received.append(json.loads(messages[-1]["content"]))
            return {"schema_version": "sylph-tr.semantic-action-plan/1.0", "protocol_id": "SignedChallenge", "steps": []}
    provider = FixtureProvider()
    for arm in ("A", "B"):
        result = api.generate_plan_once(provider, packets[arm], timeout_seconds=5)
        assert result["plan"]["steps"] == []  # invalid plan is retained, not replaced
        assert result["candidate_origin"] == "provider_response"
    assert len(provider.received) == 2
    assert provider.received[0]["atomic_guidance"] == []
    assert provider.received[1]["atomic_guidance"]


def test_formal_dispatch_is_fail_closed_and_does_not_reserve_unavailable_calls(tmp_path):
    from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider
    api = entry_api()
    task = public_task()
    packets = api.build_pair_packets(task, approved_public_sha256=canonical_sha256(task), environment=base_environment())
    journal = api.PairedAttemptJournal(tmp_path / "ledger.sqlite", binding={"packets": canonical_sha256(packets)}, limits=api.GenerationLimits())
    provider = CodexCliProvider(__import__("pathlib").Path(__file__), tmp_path / "provider", isolated_generation=True)
    with pytest.raises(ValueError, match="readiness"):
        api.dispatch_formal_attempt(provider, packets, "A", journal=journal, timeout_seconds=10)
    assert journal.snapshot("A")["attempts"] == []


def test_mutated_packet_is_rejected_before_generation():
    api = entry_api()
    task = public_task()
    packet = api.build_pair_packets(task, approved_public_sha256=canonical_sha256(task), environment=base_environment())["A"]
    packet["payload"]["hidden_properties"] = {"bad": True}
    with pytest.raises(ValueError, match="packet"):
        api.generate_plan_once(None, packet, timeout_seconds=5)


def test_recovery_without_exclusive_lease_is_rejected(tmp_path):
    api = entry_api()
    store = api.PairedAttemptJournal(tmp_path / "journal.sqlite", binding={}, limits=api.GenerationLimits())
    store.reserve("A")
    with pytest.raises(ValueError, match="exclusive"):
        store.mark_interrupted("A")
    with store.exclusive():
        competitor = api.PairedAttemptJournal(tmp_path / "journal.sqlite", binding={}, limits=api.GenerationLimits())
        with pytest.raises(OSError):
            with competitor.exclusive():
                pytest.fail("another worker acquired the active experiment lease")


def test_evaluation_requires_frozen_host_contract_before_candidate_execution(tmp_path):
    api = entry_api()
    from sylph_tr.benchmark.host_contracts import HostContractStore
    from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig
    store = HostContractStore(tmp_path / "host", {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}})
    with pytest.raises(ValueError, match="frozen"):
        api.evaluate_plan(base_plan(), run_id="candidate", workflow_id="missing", store=store,
                          config=SemanticActionPipelineConfig(tamarin="not-launched", artifact_dir=tmp_path / "models"))
    assert not (tmp_path / "models").exists()


def test_scoring_queue_preserves_execution_proof_parameters(tmp_path):
    from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig
    config = SemanticActionPipelineConfig(tamarin="existing-tool", artifact_dir=tmp_path,
        proof_store_dir=tmp_path / "queue", max_attempts_per_lemma=1, max_output_chars=12345,
        proof_timeout_seconds=60, rule_seal_timeout_seconds=40, static_timeout_seconds=50,
        derivation_check_timeout_seconds=30)
    bound = entry_api().scoring_queue_config(config)
    assert bound.max_attempts_per_lemma == 1
    assert bound.max_output_chars == 12345
    assert bound.timeout_seconds == 60
    assert bound.extra_args == ("--derivcheck-timeout=30",)
    assert bound.store_dir == tmp_path / "queue"
