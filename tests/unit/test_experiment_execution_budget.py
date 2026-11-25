"""No model or prover calls: total caps cover nested stages and actual retries."""
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
import importlib.util
from pathlib import Path
import subprocess
import sys
import json
from types import SimpleNamespace

import pytest

from sylph_tr.evaluation.execution_budget import (
    ExecutionBudget, ExecutionBudgetExceeded, check_execution_deadline,
    execution_budget_scope, experiment_budgets, reserve_execution_call,
)
from sylph_tr.verification.bounded_process import BoundedResult


def test_workflow_and_global_deadlines_share_one_monotonic_clock():
    now = [10.0]
    parent = ExecutionBudget("experiment", 9, 10, 10, clock=lambda: now[0])
    child = ExecutionBudget("workflow", 5, 4, 3, clock=lambda: now[0])
    with pytest.raises(ExecutionBudgetExceeded, match="wall deadline"), execution_budget_scope(parent), execution_budget_scope(child):
        assert reserve_execution_call("model", 100) == 5
        now[0] += 4
        assert reserve_execution_call("tamarin", 100) == 1
        now[0] += 1
        with pytest.raises(ExecutionBudgetExceeded, match="wall deadline"):
            reserve_execution_call("model", 100)
    assert child.model_calls == parent.model_calls == 1
    assert child.tamarin_calls == parent.tamarin_calls == 1


def test_retry_and_final_security_share_counters_without_partial_parent_reservation():
    parent = ExecutionBudget("global", 10, 2, 2)
    child = ExecutionBudget("workflow", 10, 1, 1)
    with execution_budget_scope(parent), execution_budget_scope(child):
        reserve_execution_call("model", 10)
        with pytest.raises(ExecutionBudgetExceeded):
            reserve_execution_call("model", 10)
        reserve_execution_call("tamarin", 10)
        with pytest.raises(ExecutionBudgetExceeded):
            reserve_execution_call("tamarin", 10)
    assert (parent.model_calls, parent.tamarin_calls) == (1, 1)
    with execution_budget_scope(parent), execution_budget_scope(ExecutionBudget("next", 10, 2, 2)):
        reserve_execution_call("model", 10)
        with pytest.raises(ExecutionBudgetExceeded):
            reserve_execution_call("model", 10)


def test_parallel_checker_propagates_and_atomically_enforces_context(tmp_path, monkeypatch):
    from sylph_tr.verification import checker
    files = [tmp_path / f"{index}.spthy" for index in range(3)]
    for path in files:
        path.write_text("theory Test\nbegin\nend\n")
    calls = []
    def bounded(*args, **kwargs):
        calls.append(kwargs["timeout_seconds"])
        return BoundedResult(0, "", "", None, .01)
    monkeypatch.setattr(checker, "run_bounded", bounded)
    with execution_budget_scope(ExecutionBudget("shared", 10, 0, 1)):
        with pytest.raises(ExecutionBudgetExceeded):
            checker.evaluate(files, checker.CheckConfig("fake"), jobs=3)
    assert len(calls) == 1


def test_final_security_endpoint_is_budgeted_even_after_static_check(tmp_path, monkeypatch):
    from sylph_tr.acceptance import paper_b_security_endpoint as endpoint
    from sylph_tr.verification import checker, proofs
    monkeypatch.setattr(endpoint, "paper_b_property_bundle", lambda _: {
        "passed": True, "security_interface_version": "legacy-test",
        "compiled": {"rendered_lemmas": [], "lemma_units": [
            {"name": "Reach", "trace_quantifier": "exists-trace"},
            {"name": "Goal", "trace_quantifier": "all-traces"}]},
        "property_ast": {"properties": [{"lemma_name": "Reach", "kind": "reachability"},
            {"lemma_name": "Goal", "kind": "secrecy"}]}})
    monkeypatch.setattr(endpoint, "inject_paper_b_lemmas", lambda source, _: source)
    calls = []
    def bounded(command, **kwargs):
        calls.append(command)
        lemma = next((value[8:] for value in command if value.startswith("--prove=")), None)
        return BoundedResult(0, f"{lemma} (exists-trace): verified (1 steps)" if lemma else "", "", None, .01)
    monkeypatch.setattr(proofs, "run_bounded", bounded)
    monkeypatch.setattr(checker, "run_bounded", bounded)
    model = tmp_path / "model.spthy"
    model.write_text("theory Test\nbegin\nend\n")
    with execution_budget_scope(ExecutionBudget("workflow", 10, 0, 2)):
        checker.check_file(model, checker.CheckConfig("fake"))
        with pytest.raises(ExecutionBudgetExceeded, match="tamarin"):
            endpoint.evaluate_paper_b_security_endpoint(model.read_text(), {},
                output_path=tmp_path / "proof.spthy", tamarin="fake", timeout_seconds=10)
    assert len(calls) == 2


def test_security_endpoint_cancel_does_not_dispatch_more_proofs(tmp_path, monkeypatch):
    from sylph_tr.acceptance import paper_b_security_endpoint as endpoint
    task = {"task_id": "test", "security_interface_version": "2.0",
            "security_properties": ["executability", "authentication"]}
    task["required_actions"] = endpoint.paper_b_required_actions_v2(task)
    monkeypatch.setattr(endpoint, "run_proof", lambda *a, **k: pytest.fail("cancelled endpoint must not execute"))
    result = endpoint.evaluate_paper_b_security_endpoint("theory Test\nbegin\nend\n", task,
        output_path=tmp_path / "proof.spthy", tamarin="fake", timeout_seconds=10, cancelled=lambda: True)
    assert result["status"] == "cancelled"
    assert result["primary_endpoint_passed"] is False
    assert result["proofs"] == []


@pytest.mark.parametrize("field,value", [("max_model_calls_per_workflow", True),
    ("max_tamarin_calls_per_workflow", -1), ("max_wall_seconds_per_workflow", float("inf")),
    ("global_budget", {"unknown": 1})])
def test_invalid_manifest_budgets_fail_before_execution(field, value):
    budget = {"max_model_calls_per_workflow": 3, "max_tamarin_calls_per_workflow": 4,
              "max_wall_seconds_per_workflow": 10, field: value}
    with pytest.raises(ValueError):
        experiment_budgets(budget, 5)


def test_resume_does_not_replenish_global_allowance():
    now = [100.0]
    budget = ExecutionBudget("global", 20, 4, 5, clock=lambda: now[0])
    budget.restore(model_calls=4, tamarin_calls=3, elapsed_seconds=18)
    with execution_budget_scope(budget):
        assert check_execution_deadline(30) == 2
        with pytest.raises(ExecutionBudgetExceeded, match="model"):
            reserve_execution_call("model", 10)
    now[0] += 2
    assert budget.report()["elapsed_seconds"] == 20
    with pytest.raises(ExecutionBudgetExceeded):
        budget.remaining()


def test_codex_format_retry_cannot_spend_second_host_call(tmp_path, monkeypatch):
    from sylph_tr.runtime.providers import codex_cli_provider as provider_module
    provider = provider_module.CodexCliProvider(Path(sys.executable), tmp_path)
    calls = []
    def cli(command, **kwargs):
        calls.append(kwargs["timeout"])
        Path(command[command.index("--output-last-message") + 1]).write_text("not json")
        return subprocess.CompletedProcess(command, 0,
            '{"type":"turn.completed","usage":{"input_tokens":2,"output_tokens":3}}\n', "")
    monkeypatch.setattr(provider_module, "_run_cancellable_cli", cli)
    budget = ExecutionBudget("workflow", 10, 1, 0)
    with execution_budget_scope(budget), pytest.raises(ExecutionBudgetExceeded, match="model"):
        provider.call_json(messages=[{"role": "user", "content": "test"}],
            response_schema={"type": "object", "additionalProperties": False,
                "properties": {"x": {"type": "string"}}, "required": ["x"]}, timeout_seconds=30)
    assert len(calls) == 1
    assert 0 < calls[0] <= 10
    assert budget.model_calls == 1
    assert budget.observed_tokens == 5
    assert budget.report()["provider_internal_retries_hard_bounded"] is False


def test_deepseek_schema_fallback_counts_against_shared_host_budget(monkeypatch):
    import io
    from urllib.error import HTTPError
    from urllib.request import Request
    from sylph_tr.runtime.providers import runtime_provider as module
    ports = SimpleNamespace(MAX_DEEPSEEK_TOKENS=4096, DeepSeekIntegrationError=RuntimeError,
        derive_prompt_context=lambda _: {}, derive_source_text=lambda _: "test",
        build_model_call_record=lambda **kwargs: kwargs, _canonical_hash=lambda _: "hash",
        Request=Request, _utc_now=lambda: "now", urlopen=lambda *a, **k: None)
    runtime = SimpleNamespace(deepseek_api_key="synthetic-key", deepseek_base_url="https://invalid.example",
        strict_json_schema_decoding=True, _model_call_context=SimpleNamespace(workflow_id="test", model_call_budget=5),
        _model_call_ledgers={}, security=SimpleNamespace(max_model_calls_per_workflow=5),
        _task_executor=SimpleNamespace(raise_if_cancelled=lambda _: None, current_cancel_event=lambda: None))
    calls = []
    def transport(request, **kwargs):
        calls.append(kwargs["timeout_seconds"])
        raise HTTPError(request.full_url, 400, "schema rejected", {}, io.BytesIO(b"unsupported"))
    monkeypatch.setattr(module, "_read_provider_response", transport)
    budget = ExecutionBudget("workflow", 10, 1, 0)
    with execution_budget_scope(budget), pytest.raises(ExecutionBudgetExceeded):
        module._call_deepseek_chat(runtime, messages=[{"role": "user", "content": "test"}],
            model="synthetic", temperature=0, max_tokens=20, timeout_seconds=30,
            response_schema={"type": "object"}, _ports=ports)
    assert len(calls) == 1
    assert 0 < calls[0] <= 10
    assert budget.usage_missing_calls == 1


def test_observed_token_overrun_keeps_usage_and_is_not_a_billing_cap():
    from sylph_tr.evaluation.execution_budget import observe_execution_tokens
    budget = ExecutionBudget("workflow", 10, 3, 0, max_observed_tokens=5)
    with execution_budget_scope(budget):
        reserve_execution_call("model", 10)
        with pytest.raises(ExecutionBudgetExceeded, match="atomic call"):
            observe_execution_tokens(6)
        with pytest.raises(ExecutionBudgetExceeded, match="token"):
            reserve_execution_call("model", 10)
    assert budget.observed_tokens == 6
    assert budget.model_calls == 1


@pytest.mark.parametrize("stop", ["proof_call_cap", "final_wall_deadline"])
def test_paper_b_cli_raw_branch_cannot_bypass_final_proof_cap(tmp_path, monkeypatch, stop):
    """Exercises argparse, matrix scheduling, real checker and final endpoint."""
    path = Path(__file__).resolve().parents[2] / "tools/evaluation/run_paper_b_full_experiment.py"
    spec = importlib.util.spec_from_file_location("paper_b_budget_cli_test", path)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    from sylph_tr.verification import checker, proofs
    source = "theory Test\nbegin\nrule Start: [] --[ Started('a') ]-> []\nend\n"
    class Provider:
        def __init__(self, **kwargs):
            self._model_call_ledgers = {}
            self._model_call_context = SimpleNamespace()
        def call_json(self, **kwargs):
            reserve_execution_call("model", kwargs["timeout_seconds"])
            self._model_call_ledgers[self._model_call_context.workflow_id].append({})
            return {"model_spthy": source}
        def _model_ledger_snapshot(self, run_id):
            return {"model_usage_summary": {"total_tokens": 0, "call_count": len(self._model_call_ledgers[run_id])}}
    monkeypatch.setattr(runner, "CodexCliProvider", Provider)
    monkeypatch.setattr(runner.HybridTamarinRetriever, "from_repository", lambda _: object())
    monkeypatch.setattr(runner.LeanKernelClient, "discover", lambda **kwargs: object())
    calls = []
    def bounded(command, **kwargs):
        calls.append(command)
        return BoundedResult(0, "", "", None, .01)
    monkeypatch.setattr(checker, "run_bounded", bounded)
    monkeypatch.setattr(proofs, "run_bounded", bounded)
    if stop == "final_wall_deadline":
        def overrun(*args, **kwargs):
            from sylph_tr.evaluation.execution_budget import _ACTIVE
            for active in _ACTIVE.get():
                active.deadline = active.clock() - 1
            return {"executability_proved": True, "security_goal_proved": True,
                "semantic_fidelity_passed": True, "primary_endpoint_passed": True}
        monkeypatch.setattr(runner, "evaluate_paper_b_security_endpoint", overrun)
    experiment = {"experiment_sha256": "synthetic-offline", "workflow_count": 1,
        "methods": ["raw_text"], "seeds": [1], "security_endpoint": {},
        "budget": {"max_model_calls_per_workflow": 2, "max_tamarin_calls_per_workflow": 1,
            "max_wall_seconds_per_workflow": 10, "max_total_tokens_per_workflow": 100,
            "per_tamarin_timeout_seconds": 10, "temperature": 0},
        "tasks": [{"task_id": "synthetic", "protocol_family": "synthetic", "natural_language": "Synthetic offline fixture",
            "security_interface_version": "2.0", "security_properties": ["executability", "authentication"]}]}
    from sylph_tr.acceptance.paper_b_security_endpoint import paper_b_required_actions_v2
    experiment["tasks"][0]["required_actions"] = paper_b_required_actions_v2(experiment["tasks"][0])
    manifest = tmp_path / "experiment.json"
    manifest.write_text(json.dumps(experiment))
    output = tmp_path / "output"
    monkeypatch.setattr(sys, "argv", [str(path), "--experiment", str(manifest), "--output-dir", str(output),
        "--provider", "codex_app_cli", "--max-workflows", "1"])
    assert runner.main() == 2
    record = json.loads(next((output / "records").glob("*.json")).read_text())
    assert record["status"] == "budget_exhausted"
    assert record["primary_endpoint_passed"] is False
    assert record["execution_budget"]["tamarin_calls"] == 1
    assert len(calls) == 1


def test_archived_infrastructure_attempts_still_consume_global_budget(tmp_path):
    path = Path(__file__).resolve().parents[2] / "tools/evaluation/run_paper_b_full_experiment.py"
    spec = importlib.util.spec_from_file_location("paper_b_budget_restore_test", path)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    records = []
    for index, location in enumerate((tmp_path / "records", tmp_path / "excluded-infrastructure-attempts" / "prior" / "records")):
        location.mkdir(parents=True)
        body = {"experiment_sha256": "test", "run_id": f"run-{index}",
            "execution_budget": {"host_model_calls": 1, "tamarin_calls": 1,
                "observed_provider_tokens": 5, "usage_missing_host_calls": 0},
            "experiment_budget": {"elapsed_seconds": 2 + index}}
        body["record_sha256"] = runner.canonical_sha256(body)
        record = location / "run.json"
        record.write_text(json.dumps(body))
        records.append(record)
    budget = ExecutionBudget("experiment", 20, 2, 2, max_observed_tokens=20)
    runner.restore_experiment_budget(budget, {"experiment_sha256": "test"}, records)
    assert budget.model_calls == budget.tamarin_calls == 2
    assert budget.observed_tokens == 10
    assert budget.previous_elapsed_seconds == 3
    with execution_budget_scope(budget), pytest.raises(ExecutionBudgetExceeded):
        reserve_execution_call("model", 10)


def test_record_checksum_cannot_replenish_resume_counters(tmp_path):
    path = Path(__file__).resolve().parents[2] / "tools/evaluation/run_paper_b_full_experiment.py"
    spec = importlib.util.spec_from_file_location("paper_b_budget_reject_test", path)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    record = tmp_path / "record.json"
    record.write_text(json.dumps({"experiment_sha256": "test", "record_sha256": "forged"}))
    with pytest.raises(ValueError, match="unsealed or altered"):
        runner.restore_experiment_budget(ExecutionBudget("global", 10, 2, 2),
            {"experiment_sha256": "test"}, [record])


def test_resource_identity_probe_cannot_start_prover_after_deadline(tmp_path, monkeypatch):
    from sylph_tr.verification import bounded_process
    now = [0.0]
    def identity(_):
        now[0] = 2.0
        return {"backend": "native", "memory_limit_enforced": False}
    monkeypatch.setattr(bounded_process, "execution_runtime_identity", identity)
    monkeypatch.setattr(bounded_process.subprocess, "Popen", lambda *a, **k: pytest.fail("expired workflow must not start a prover"))
    with pytest.raises(ExecutionBudgetExceeded), execution_budget_scope(ExecutionBudget("workflow", 1, 0, 1, clock=lambda: now[0])):
        with pytest.raises(ExecutionBudgetExceeded):
            bounded_process.run_bounded(["fake"], cwd=tmp_path, timeout_seconds=5,
                max_output_bytes=1000)


def test_successful_scope_exit_cannot_hide_final_local_overrun():
    now = [0.0]
    with pytest.raises(ExecutionBudgetExceeded, match="wall deadline"):
        with execution_budget_scope(ExecutionBudget("workflow", 1, 0, 0, clock=lambda: now[0])):
            now[0] = 2


def test_scope_exit_preserves_original_body_exception_on_overrun():
    now = [0.0]
    with pytest.raises(ValueError, match="original body error"):
        with execution_budget_scope(ExecutionBudget("workflow", 1, 0, 0, clock=lambda: now[0])):
            now[0] = 2
            raise ValueError("original body error")


def test_durable_checkpoint_is_written_before_host_invocation_and_blocks_unrecorded_resume(tmp_path):
    path = Path(__file__).resolve().parents[2] / "tools/evaluation/run_paper_b_full_experiment.py"
    spec = importlib.util.spec_from_file_location("paper_b_budget_durable_test", path)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    experiment = {"experiment_sha256": "test"}
    checkpoint = tmp_path / "execution-budget.json"
    global_budget = ExecutionBudget("experiment", 30, 3, 3)
    global_budget.checkpoint = lambda: runner.write_budget_checkpoint(checkpoint, experiment, global_budget)
    with execution_budget_scope(global_budget), execution_budget_scope(ExecutionBudget("active", 10, 2, 2)):
        reserve_execution_call("model", 10)
        saved = json.loads(checkpoint.read_text())
        assert saved["budget"]["host_model_calls"] == 1
        assert saved["active_workflow"] == "active"
    restored = ExecutionBudget("experiment", 30, 3, 3)
    with pytest.raises(ValueError, match="no terminal record"):
        runner.restore_budget_checkpoint(checkpoint, experiment, restored, [])
    (tmp_path / "records").mkdir()
    (tmp_path / "records/active.json").write_text("{}")
    runner.restore_budget_checkpoint(checkpoint, experiment, restored, [])
    assert restored.model_calls == 1


def test_workflow_infrastructure_retry_preserves_per_cell_budget(tmp_path):
    path = Path(__file__).resolve().parents[2] / "tools/evaluation/run_paper_b_full_experiment.py"
    spec = importlib.util.spec_from_file_location("paper_b_budget_cell_test", path)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    budget = ExecutionBudget("cell", 10, 2, 2)
    record = tmp_path / "cell.json"
    record.write_text(json.dumps({"execution_budget": {"host_model_calls": 2, "tamarin_calls": 1,
        "observed_provider_tokens": 5, "usage_missing_host_calls": 1, "elapsed_seconds": 3}}))
    runner.restore_workflow_budget(budget, "cell", [record])
    with execution_budget_scope(budget), pytest.raises(ExecutionBudgetExceeded):
        reserve_execution_call("model", 10)
    assert budget.report()["invocation_host_model_calls"] == 0
