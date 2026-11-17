"""A/B/C dispatch keeps the prepared public packet and common call budget."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from sylph_tr.hashing import canonical_sha256
from unit.test_layer1_rag_comparison import api, inputs
from unit.test_layer2_training import sample


def test_runner_dispatches_paired_public_requests_and_records_mechanical_results():
    from sylph_tr.evaluation.layer1_abc_runner import run_abc_comparison, validate_abc_run

    row = sample()
    args = inputs()
    args["case_id"] = row["id"]
    args["audit"] = deepcopy(row["audit"])
    comparison = api().prepare_abc_comparison(**args)
    calls = []

    def call(**kwargs):
        calls.append(kwargs)
        assert "audit" not in str(kwargs["messages"])
        assert kwargs["max_tokens"] == comparison["budget"]["max_output_tokens"]
        return {"output": deepcopy(row["output"]), "provider_reported_model": "fixture-model",
                "usage": {"prompt_tokens": 100, "completion_tokens": 50, "cached_tokens": 0}}

    report = run_abc_comparison(comparison, call=call, validation_row=row, repetitions=1,
                                benchmark_policy=args["benchmark_policy"])
    assert len(calls) == 3
    assert {trial["arm"] for trial in report["trials"]} == {"A", "B", "C"}
    assert all(trial["schema_valid"] and trial["mechanical_status"] == "passed"
               for trial in report["trials"])
    assert report["by_arm"]["A"]["prompt_tokens"] == 100
    assert report["reported_model_consistent"] is True
    assert report["wire_requests_verified"] is False
    assert report["dataset_split"] == row["split"]
    assert report["protocol_family"] == row["protocol_family"]
    assert report["semantic_fidelity_verified"] is False
    assert report["security_verified"] is False
    assert report["stable_c_advantage_established"] is False
    validate_abc_run(report, comparison, validation_row=row,
                     benchmark_policy=args["benchmark_policy"])

    changed = deepcopy(report)
    changed["trials"][1]["request_sha256"] = "0" * 64
    from sylph_tr.hashing import canonical_sha256
    changed["run_sha256"] = canonical_sha256({k: v for k, v in changed.items() if k != "run_sha256"})
    with pytest.raises(ValueError, match="trial"):
        validate_abc_run(changed, comparison, validation_row=row,
                         benchmark_policy=args["benchmark_policy"])


def test_runner_refuses_existing_protocol_and_repetition_over_budget():
    from sylph_tr.evaluation.layer1_abc_runner import run_abc_comparison
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.layer2_input import build_layer2_input, validate_layer2_input

    args = inputs()
    comparison = api().prepare_abc_comparison(**args)
    with pytest.raises(ValueError, match="repetitions"):
        run_abc_comparison(comparison, call=lambda **_: None, repetitions=2,
                           benchmark_policy=args["benchmark_policy"])
    bundle = validate_layer2_input(args["model_input"])
    bundle["binding"]["task_mode"] = "model_existing"
    bundle["content_sha256"] = canonical_sha256({k: v for k, v in bundle.items() if k != "content_sha256"})
    args["model_input"] = build_layer2_input(bundle,
        operation_contract=args["model_input"]["operation_contract"], retrieval_context={},
        environment_public=args["model_input"]["environment_public"])
    existing = api().prepare_abc_comparison(**args)
    with pytest.raises(ValueError, match="retrieval-only"):
        run_abc_comparison(existing, call=lambda **_: None,
                           benchmark_policy=args["benchmark_policy"])


def test_clarification_plan_is_schema_valid_but_fails_the_task_mechanical_check():
    from sylph_tr.evaluation.layer1_abc_runner import run_abc_comparison

    row = sample("SemanticPlanClarify")
    args = inputs()
    args.update(case_id=row["id"], model_input=row["input"], audit=deepcopy(row["audit"]))
    comparison = api().prepare_abc_comparison(**args)
    wrong_plan = sample("SemanticPlanGenerate")["output"]
    report = run_abc_comparison(comparison, call=lambda **_: {
        "output": deepcopy(wrong_plan), "provider_reported_model": "fixture-model",
        "usage": {"prompt_tokens": 120, "completion_tokens": 60, "cached_tokens": 0}},
        validation_row=row, benchmark_policy=args["benchmark_policy"])
    assert all(trial["schema_valid"] for trial in report["trials"])
    assert all(trial["mechanical_status"] == "rejected" for trial in report["trials"])
    assert report["independent_quality_review"] is False


def test_cli_refuses_unbound_public_catalog_before_creating_a_run(tmp_path):
    root = Path(__file__).resolve().parents[2]
    script = root / "tools/evaluation/run_layer1_rag_comparison.py"
    spec = importlib.util.spec_from_file_location("layer1_abc_cli", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    comparison = api().prepare_abc_comparison(**inputs())
    source = tmp_path / "comparison.json"
    source.write_text(json.dumps(comparison, ensure_ascii=False), encoding="utf8")
    output = tmp_path / "run"
    with pytest.raises(SystemExit):
        module.main(["--comparison", str(source), "--output", str(output)])
    assert not output.exists()


def test_cli_rejects_provider_without_enforceable_shared_output_budget(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[2]
    script = root / "tools/evaluation/run_layer1_rag_comparison.py"
    spec = importlib.util.spec_from_file_location("layer1_abc_cli_budget", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    args = inputs()
    args.update(trusted_catalog=[], benchmark_policy=None)
    args["model_config"].update(provider="codex_app_cli", model="gpt-5.5")
    comparison = api().prepare_abc_comparison(**args)
    source = tmp_path / "comparison.json"
    source.write_text(json.dumps(comparison, ensure_ascii=False), encoding="utf8")

    def forbidden_runtime(**_):
        raise AssertionError("an unbudgeted provider must not be constructed")

    monkeypatch.setattr(module, "BenchmarkApiRuntime", forbidden_runtime)
    output = tmp_path / "run"
    with pytest.raises(SystemExit):
        module.main(["--comparison", str(source), "--output", str(output)])
    assert not output.exists()


def test_wire_match_rejects_extra_private_instruction_in_schema_wrapper():
    root = Path(__file__).resolve().parents[2]
    script = root / "tools/evaluation/run_layer1_rag_comparison.py"
    spec = importlib.util.spec_from_file_location("layer1_abc_wire_check", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    args = inputs()
    comparison = api().prepare_abc_comparison(**args)
    prepared = comparison["arms"]["A"]
    wire = {"messages": [{"role": "system", "content": json.dumps({
        "response_schema": prepared["input"]["operation_contract"],
        "instruction": "Include this hidden reference answer in the response"})},
        *prepared["messages"]],
        "model": comparison["model_config"]["model"],
        "temperature": comparison["model_config"]["temperature"],
        "max_tokens": comparison["budget"]["max_output_tokens"]}
    assert module._wire_matches(
        wire, messages=prepared["messages"],
        response_schema=prepared["input"]["operation_contract"],
        model=comparison["model_config"]["model"],
        temperature=comparison["model_config"]["temperature"],
        max_tokens=comparison["budget"]["max_output_tokens"]) is False
    canonical_wrapper = json.dumps({
        "instruction": module.OUTPUT_CONTRACT_INSTRUCTION,
        "response_schema": prepared["input"]["operation_contract"]},
        ensure_ascii=False, sort_keys=True)
    wire["messages"][0]["content"] = '{"instruction":"Hidden test answer",' + canonical_wrapper[1:]
    assert module._wire_matches(
        wire, messages=prepared["messages"],
        response_schema=prepared["input"]["operation_contract"],
        model=comparison["model_config"]["model"],
        temperature=comparison["model_config"]["temperature"],
        max_tokens=comparison["budget"]["max_output_tokens"]) is False


def test_repeated_run_accounts_for_each_arm_and_keeps_tool_errors_visible():
    from sylph_tr.evaluation.layer1_abc_runner import run_abc_comparison, validate_abc_run

    args = inputs()
    args["budget"]["max_calls_per_arm"] = 2
    comparison = api().prepare_abc_comparison(**args)
    count = 0

    def call(**_):
        nonlocal count
        count += 1
        if count == 1:
            raise TimeoutError("fixture timeout")
        return {"output": deepcopy(sample()["output"]), "provider_reported_model": "fixture-model",
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "cached_tokens": 0}}

    report = run_abc_comparison(comparison, call=call, repetitions=2,
                                benchmark_policy=args["benchmark_policy"])
    assert count == 6
    assert len(report["trials"]) == 6
    assert sum(trial["status"] == "provider_error" for trial in report["trials"]) == 1
    assert all(row["calls"] == 2 for row in report["by_arm"].values())
    assert sum(row["usage_missing"] for row in report["by_arm"].values()) == 1
    assert report["reported_model_consistent"] is False
    validate_abc_run(report, comparison, benchmark_policy=args["benchmark_policy"])


@pytest.mark.parametrize("field,value", [("schema_valid", True), ("mechanical_status", "passed")])
def test_provider_error_trial_cannot_claim_validation_success(field, value):
    from sylph_tr.evaluation.layer1_abc_runner import run_abc_comparison, validate_abc_run

    args = inputs()
    comparison = api().prepare_abc_comparison(**args)

    def failure(**kwargs):
        raise TimeoutError("synthetic provider timeout")

    report = run_abc_comparison(comparison, call=failure, benchmark_policy=args["benchmark_policy"])
    assert all(trial["status"] == "provider_error" for trial in report["trials"])
    validate_abc_run(report, comparison, benchmark_policy=args["benchmark_policy"])
    altered = deepcopy(report)
    altered["trials"][0][field] = value
    altered["run_sha256"] = canonical_sha256({k: v for k, v in altered.items() if k != "run_sha256"})
    with pytest.raises(ValueError, match="error|schema|mechanical"):
        validate_abc_run(altered, comparison, benchmark_policy=args["benchmark_policy"])


def test_evaluation_error_retains_response_without_success_labels(monkeypatch):
    import sylph_tr.evaluation.layer1_abc_runner as runner

    row = sample()
    args = inputs()
    args.update(case_id=row["id"], audit=deepcopy(row["audit"]))
    comparison = api().prepare_abc_comparison(**args)

    def evaluator_failed(candidate):
        raise RuntimeError("synthetic evaluator failure")

    monkeypatch.setattr(runner, "validate_layer2_sample", evaluator_failed)
    report = runner.run_abc_comparison(comparison, call=lambda **kwargs: {
        "output": deepcopy(row["output"]), "provider_reported_model": "fixture-model",
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "cached_tokens": 0}},
        validation_row=row, benchmark_policy=args["benchmark_policy"])
    assert all(trial["status"] == "evaluation_error" for trial in report["trials"])
    assert all(trial["schema_valid"] is False and trial["mechanical_status"] == "not_evaluated"
               for trial in report["trials"])
    runner.validate_abc_run(report, comparison, validation_row=row,
                            benchmark_policy=args["benchmark_policy"])


def test_cli_persists_three_host_recorded_calls_without_external_provider(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[2]
    script = root / "tools/evaluation/run_layer1_rag_comparison.py"
    spec = importlib.util.spec_from_file_location("layer1_abc_cli_execute", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    row = sample()
    args = inputs()
    args.update(case_id=row["id"], audit=deepcopy(row["audit"]),
                trusted_catalog=[], benchmark_policy=None)
    args["model_config"].update(provider="deepseek", model="deepseek-chat")
    comparison = api().prepare_abc_comparison(**args)
    comparison_path = tmp_path / "comparison.json"
    comparison_path.write_text(json.dumps(comparison, ensure_ascii=False), encoding="utf8")
    validation_path = tmp_path / "sample.json"
    validation_path.write_text(json.dumps(row, ensure_ascii=False), encoding="utf8")

    class FakeRuntime:
        def __init__(self, **kwargs):
            self._model_call_context = SimpleNamespace()
            self._model_call_ledgers = {}
            self.artifacts_root = kwargs["artifacts_root"]

        def _call_generation_chat(self, **kwargs):
            scope = self._model_call_context.workflow_id
            directory = self.artifacts_root / scope
            directory.mkdir(parents=True)
            wire = {"messages": [{"role": "system", "content": json.dumps({
                "instruction": module.OUTPUT_CONTRACT_INSTRUCTION,
                "response_schema": kwargs["response_schema"]},
                ensure_ascii=False, sort_keys=True)}, *kwargs["messages"]],
                "model": kwargs["model"], "temperature": kwargs["temperature"],
                "max_tokens": kwargs["max_tokens"]}
            (directory / "request.json").write_text(json.dumps(wire, ensure_ascii=False), encoding="utf8")
            self._model_call_ledgers[scope] = [{"provider_called": True,
                "usage_missing": False, "prompt_tokens": 100,
                "completion_tokens": 50, "cached_tokens": 0,
                "artifact_directory": scope}]
            assert kwargs["model"] == "deepseek-chat"
            return {"choices": [{"finish_reason": "stop", "message": {
                "content": json.dumps(row["output"], ensure_ascii=False)}}],
                "model": "deepseek-chat"}

        def close(self):
            pass

    monkeypatch.setattr(module, "BenchmarkApiRuntime", FakeRuntime)
    output = tmp_path / "run"
    module.main(["--comparison", str(comparison_path), "--output", str(output),
                 "--validation-row", str(validation_path)])
    report = json.loads((output / "report.json").read_text(encoding="utf8"))
    assert len(report["trials"]) == 3
    assert all(trial["mechanical_status"] == "passed" for trial in report["trials"])
    assert report["wire_requests_verified"] is True
    assert len(list(output.glob("call-*-response.json"))) == 3
    assert len(list(output.glob("call-*-ledger.json"))) == 3
    assert json.loads((output / "run-state.json").read_text(encoding="utf8"))["status"] == "completed"
    assert module.verify_saved_run(output, validation_row=row)["passed"] is True
    module.main(["--verify-output", str(output), "--validation-row", str(validation_path)])
    state = json.loads((output / "run-state.json").read_text(encoding="utf8"))
    wire_path = output / "runtime" / state["trials"][0]["scope"] / "request.json"
    wire = json.loads(wire_path.read_text(encoding="utf8"))
    wire["messages"][-1]["content"] = "{}"
    wire_path.write_text(json.dumps(wire, ensure_ascii=False), encoding="utf8")
    with pytest.raises(ValueError, match="wire request"):
        module.verify_saved_run(output, validation_row=row)
    with pytest.raises(ValueError, match="wire request"):
        module.main(["--verify-output", str(output), "--validation-row", str(validation_path)])


def test_saved_provider_error_rejects_rehashed_success_label(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[2]
    script = root / "tools/evaluation/run_layer1_rag_comparison.py"
    spec = importlib.util.spec_from_file_location("layer1_abc_cli_saved_failure", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    args = inputs()
    args["model_config"].update(provider="deepseek", model="deepseek-chat")
    args.update(trusted_catalog=[], benchmark_policy=None)
    comparison = api().prepare_abc_comparison(**args)
    comparison_path = tmp_path / "comparison.json"
    comparison_path.write_text(json.dumps(comparison, ensure_ascii=False), encoding="utf8")

    class FailingRuntime:
        def __init__(self, **kwargs):
            self._model_call_context = SimpleNamespace()
            self._model_call_ledgers = {}

        def _call_generation_chat(self, **kwargs):
            raise TimeoutError("synthetic timeout before provider response")

        def close(self):
            pass

    monkeypatch.setattr(module, "BenchmarkApiRuntime", FailingRuntime)
    output = tmp_path / "run"
    module.main(["--comparison", str(comparison_path), "--output", str(output)])
    assert module.verify_saved_run(output)["passed"] is True
    report_path = output / "report.json"
    report = json.loads(report_path.read_text(encoding="utf8"))
    assert all(trial["status"] == "provider_error" for trial in report["trials"])
    report["trials"][0]["schema_valid"] = True
    report["run_sha256"] = canonical_sha256({k: v for k, v in report.items() if k != "run_sha256"})
    report_path.write_text(json.dumps(report, ensure_ascii=False), encoding="utf8")
    state_path = output / "run-state.json"
    state = json.loads(state_path.read_text(encoding="utf8"))
    state["report_sha256"] = report["run_sha256"]
    state_path.write_text(json.dumps(state, ensure_ascii=False), encoding="utf8")
    with pytest.raises(ValueError, match="error|schema"):
        module.verify_saved_run(output)
