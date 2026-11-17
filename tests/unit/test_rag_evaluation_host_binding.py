"""Pre-acceptance evaluation is tied to a frozen spec, not formal activation."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import threading
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from unit.test_rag_actual_end_to_end_preparation import _inputs, _prepare


def _prepared(tmp_path: Path):
    paths, hashes, host_root, _ = _inputs(tmp_path)
    key_path = host_root / "host-trust-v1" / ".host-evidence-key"
    key_path.write_bytes(b"k" * 32)
    output = tmp_path / "prepared"
    _prepare(paths, hashes, host_root, output)
    spec_path = output / "run-spec.json"
    return paths, hashes, host_root, spec_path, hashlib.sha256(spec_path.read_bytes()).hexdigest()


def _binding(tmp_path: Path, **changes):
    from sylph_tr.rag.actual_end_to_end_evaluation_host import validate_evaluation_host_binding

    paths, hashes, host_root, spec_path, spec_sha = _prepared(tmp_path)
    values = dict(
        run_spec_path=spec_path,
        expected_run_spec_sha256=spec_sha,
        selected_config_path=paths[1],
        expected_selected_config_sha256=hashes[1],
        bm25_config_path=paths[2],
        expected_bm25_config_sha256=hashes[2],
        host_artifacts_root=host_root,
        arm="selected",
        bind_host="127.0.0.1",
        console_token="e" * 32,
    )
    values.update(changes)
    return validate_evaluation_host_binding(**values), values


def test_evaluation_host_binds_real_runtime_inputs_without_claiming_activation(tmp_path: Path):
    binding, values = _binding(tmp_path)
    assert binding.arm == "selected"
    assert binding.config_path == values["selected_config_path"]
    assert binding.run_spec_sha256 == values["expected_run_spec_sha256"]
    assert binding.formal_release_activated is False
    binding.revalidate()


@pytest.mark.parametrize("mutation", [
    "spec_drift", "key_drift", "config_drift", "wrong_arm", "wrong_host",
    "missing_auth", "bad_config_pair",
])
def test_evaluation_host_rejects_unbound_or_unsafe_inputs(tmp_path: Path, mutation: str):
    paths, hashes, host_root, spec_path, spec_sha = _prepared(tmp_path)
    from sylph_tr.rag.actual_end_to_end_evaluation_host import validate_evaluation_host_binding

    values = dict(
        run_spec_path=spec_path,
        expected_run_spec_sha256=spec_sha,
        selected_config_path=paths[1],
        expected_selected_config_sha256=hashes[1],
        bm25_config_path=paths[2],
        expected_bm25_config_sha256=hashes[2],
        host_artifacts_root=host_root,
        arm="bm25",
        bind_host="localhost",
        console_token="e" * 32,
    )
    if mutation == "spec_drift":
        spec_path.write_bytes(spec_path.read_bytes() + b" ")
    elif mutation == "key_drift":
        (host_root / "host-trust-v1" / ".host-evidence-key").write_bytes(b"z" * 32)
    elif mutation == "config_drift":
        paths[2].write_bytes(paths[2].read_bytes() + b" ")
    elif mutation == "wrong_arm":
        values["arm"] = "dense"
    elif mutation == "wrong_host":
        values["bind_host"] = "0.0.0.0"
    elif mutation == "missing_auth":
        values["console_token"] = ""
    else:
        config = json.loads(paths[2].read_text(encoding="utf-8"))
        config["candidate_limit"] = 9
        values["expected_bm25_config_sha256"] = hashlib.sha256(
            (json.dumps(config, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        ).hexdigest()
        paths[2].write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(ValueError):
        validate_evaluation_host_binding(**values)


def test_evaluation_host_rechecks_spec_after_start(tmp_path: Path):
    binding, values = _binding(tmp_path)
    values["run_spec_path"].write_bytes(values["run_spec_path"].read_bytes() + b" ")
    with pytest.raises(ValueError, match="run spec"):
        binding.revalidate()


def test_evaluation_runtime_loads_reviewed_card_without_formal_activation(
    tmp_path: Path, monkeypatch,
):
    from sylph_tr.rag.actual_end_to_end_evaluation_host import open_evaluation_runtime
    from sylph_tr.benchmark import server as api

    binding, _ = _binding(tmp_path)
    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", raising=False)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", raising=False)
    runtime = open_evaluation_runtime(binding, tamarin=sys.executable)
    try:
        assert runtime._reviewed_card_runtime.backend == "bm25"
        assert runtime._reviewed_card_runtime.acceptance_path is None
        assert runtime.trusted_public_rag_catalog
        with pytest.raises(ValueError, match="evaluation arm"):
            runtime.start_semantic_action_workflow({"text_rag_enabled": False})
        binding.run_spec_path.write_bytes(binding.run_spec_path.read_bytes() + b" ")
        with pytest.raises(ValueError, match="run spec"):
            runtime._reviewed_card_runtime.revalidate()
    finally:
        runtime.close()


def test_no_rag_evaluation_runtime_cannot_enable_public_cards(
    tmp_path: Path, monkeypatch,
):
    from sylph_tr.rag.actual_end_to_end_evaluation_host import (
        open_evaluation_runtime, validate_evaluation_host_binding,
    )
    from sylph_tr.benchmark import server as api

    _, values = _binding(tmp_path)
    values["arm"] = "no_rag"
    binding = validate_evaluation_host_binding(**values)
    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", raising=False)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", raising=False)
    runtime = open_evaluation_runtime(binding, tamarin=sys.executable)
    try:
        assert runtime._reviewed_card_runtime is None
        assert runtime.public_rag_manifest == {}
        assert runtime.trusted_public_rag_catalog == []
        with pytest.raises(ValueError, match="evaluation arm"):
            runtime.start_semantic_action_workflow({"text_rag_enabled": True})
    finally:
        runtime.close()


def test_evaluation_runtime_refuses_normal_service_activation_environment(
    tmp_path: Path, monkeypatch,
):
    from sylph_tr.rag.actual_end_to_end_evaluation_host import open_evaluation_runtime

    binding, _ = _binding(tmp_path)
    monkeypatch.setenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", str(binding.selected_config_path))
    with pytest.raises(ValueError, match="formal service"):
        open_evaluation_runtime(binding, tamarin=sys.executable)


def test_evaluation_runtime_refuses_layer1_request_outside_frozen_tasks(
    tmp_path: Path, monkeypatch,
):
    from sylph_tr.rag.actual_end_to_end_evaluation_host import open_evaluation_runtime
    from sylph_tr.benchmark import server as api

    binding, _ = _binding(tmp_path)
    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", raising=False)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", raising=False)
    runtime = open_evaluation_runtime(binding, tamarin=sys.executable)
    try:
        with pytest.raises(ValueError, match="frozen Layer1"):
            runtime.prepare_requirement_clarification({
                "execution_mode": "async", "submission_id": "a" * 24,
                "natural_language": "An experiment task that was never frozen.",
            })
        assert runtime._contract_store.load_clarification("a" * 24, "async-submission") is None
    finally:
        runtime.close()


def test_evaluation_runtime_accepts_only_a_frozen_layer1_submission(
    tmp_path: Path, monkeypatch,
):
    from sylph_tr.rag.actual_end_to_end_evaluation_host import open_evaluation_runtime
    from sylph_tr.benchmark import server as api
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.rag.evaluation_layer1_slot import (
        STAGE as EVALUATION_LAYER1_STAGE,
        evaluation_layer1_slot_identity, verify_evaluation_layer1_slot,
    )
    from sylph_tr.rag import actual_end_to_end_evaluation_host as evaluation_host

    paths, hashes, host_root, spec_path, spec_sha = _prepared(tmp_path)
    report = json.loads((tmp_path / "prepared" / "run-spec.json").read_text(encoding="utf-8"))
    from sylph_tr.rag.actual_end_to_end_evaluation_host import validate_evaluation_host_binding
    binding = validate_evaluation_host_binding(
        run_spec_path=spec_path,
        expected_run_spec_sha256=spec_sha,
        selected_config_path=paths[1],
        expected_selected_config_sha256=hashes[1],
        bm25_config_path=paths[2],
        expected_bm25_config_sha256=hashes[2],
        host_artifacts_root=host_root, arm="selected", bind_host="127.0.0.1",
        console_token="e" * 32)
    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", raising=False)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", raising=False)
    runtime = open_evaluation_runtime(binding, tamarin=sys.executable)
    monkeypatch.setattr(runtime._task_executor, "submit", lambda *_: None)
    try:
        plan = json.loads(paths[0].read_text(encoding="utf-8"))
        request = plan["tasks"][0]["source_request"]
        assert canonical_sha256(request) == report["tasks"][0]["source_request_sha256"]
        identity = "a" * 24
        with pytest.raises(ValueError, match="Layer1 slot"):
            runtime.prepare_requirement_clarification({
                **request, "execution_mode": "async", "submission_id": identity})
        with pytest.raises(ValueError, match="Layer1 slot"):
            runtime.prepare_requirement_clarification({
                **request, "execution_mode": "async", "submission_id": identity,
                "evaluation_task_id": "task-01"})
        assert runtime._contract_store.load_clarification(identity, "async-submission") is None
        result = runtime.prepare_requirement_clarification({
            **request, "execution_mode": "async", "submission_id": identity,
            "evaluation_task_id": "task-00"})
        assert result["clarification_id"] == identity
        submitted = runtime._contract_store.load_clarification(identity, "async-submission")
        assert submitted["request_sha256"] == report["tasks"][0]["source_request_sha256"]
        verified = verify_evaluation_layer1_slot(
            host_root / "host-trust-v1", report, spec_sha,
            task_id="task-00", clarification_id=identity)
        assert verified["record"]["source_request_sha256"] == submitted["request_sha256"]
        repeated = runtime.prepare_requirement_clarification({
            **request, "execution_mode": "async", "submission_id": identity,
            "evaluation_task_id": "task-00"})
        assert repeated["clarification_id"] == identity
        with pytest.raises(ValueError, match="Layer1 slot"):
            runtime.prepare_requirement_clarification({
                **request, "execution_mode": "async", "submission_id": "b" * 24,
                "evaluation_task_id": "task-00"})
        assert runtime._contract_store.load_clarification("b" * 24, "async-submission") is None
        monkeypatch.setattr(evaluation_host, "verify_layer1_submission",
                            lambda *args, **kwargs: {
                                "outcome": "ready", "request_sha256": submitted["request_sha256"]})
        assert runtime._frozen_clarification(identity, report)["outcome"] == "ready"
        monkeypatch.setattr(api.BenchmarkApiRuntime,
                            "resolve_requirement_clarification",
                            lambda self, identity, payload: {"clarification_id": identity})
        assert runtime.resolve_requirement_clarification(identity, {})[
            "clarification_id"] == identity
        slot_id = evaluation_layer1_slot_identity(spec_sha, "task-00")
        (host_root / "host-trust-v1" / "clarifications" / slot_id /
         f"{EVALUATION_LAYER1_STAGE}.json").unlink()
        with pytest.raises(ValueError, match="Layer1 slot"):
            runtime._frozen_clarification(identity, report)
        with pytest.raises(ValueError, match="Layer1 slot"):
            runtime.resolve_requirement_clarification(identity, {})
    finally:
        runtime.close()


def test_evaluation_runtime_refuses_unbound_workflow_or_changed_provider(
    tmp_path: Path, monkeypatch,
):
    from sylph_tr.rag.actual_end_to_end_evaluation_host import open_evaluation_runtime
    from sylph_tr.benchmark import server as api

    binding, _ = _binding(tmp_path)
    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", raising=False)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", raising=False)
    runtime = open_evaluation_runtime(binding, tamarin=sys.executable)
    try:
        with pytest.raises(ValueError, match="frozen clarification"):
            runtime.start_semantic_action_workflow({
                "text_rag_enabled": True, "provider": "deepseek",
                "model": "synthetic-model", "task_mode": "synthesize_new"})
        with pytest.raises(ValueError, match="frozen workflow options"):
            runtime.start_semantic_action_workflow({
                "text_rag_enabled": True, "provider": "codex_app_cli",
                "model": "synthetic-model", "clarification_id": "a" * 24,
                "task_mode": "synthesize_new"})
    finally:
        runtime.close()


def test_evaluation_runtime_persists_native_arm_receipt_for_started_workflow(
    tmp_path: Path, monkeypatch,
):
    from sylph_tr.rag.actual_end_to_end_evaluation_host import open_evaluation_runtime
    from sylph_tr.rag.evaluation_arm_receipt import (
        SLOT_STAGE, evaluation_slot_identity, verify_evaluation_arm_receipt,
    )
    from sylph_tr.benchmark import server as api

    binding, _ = _binding(tmp_path)
    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", raising=False)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", raising=False)
    runtime = open_evaluation_runtime(binding, tamarin=sys.executable)
    try:
        spec = json.loads(binding.run_spec_path.read_text(encoding="utf-8"))
        task_sha = spec["tasks"][0]["source_request_sha256"]
        identity, clarification_id = "1" * 24, "2" * 24
        monkeypatch.setattr(runtime, "_frozen_clarification",
                            lambda identity, spec: {"request_sha256": task_sha})
        submitted_payloads = []
        workflow_ids = iter((identity, "3" * 24))
        def start_workflow(self, payload, **kwargs):
            submitted_payloads.append(dict(payload))
            return SimpleNamespace(workflow_id=next(workflow_ids))
        monkeypatch.setattr(api.BenchmarkApiRuntime,
                            "start_semantic_action_workflow", start_workflow)
        request = {
            **{key: value for key, value in spec["common_workflow_options"].items()
               if key not in {"model_call_budget", "tamarin_call_budget"}},
            "text_rag_enabled": True, "clarification_id": clarification_id}
        with pytest.raises(ValueError, match="evaluation.*slot"):
            runtime.start_semantic_action_workflow(request)
        assert submitted_payloads == []
        for invalid in (
            {"evaluation_task_id": "task-01", "evaluation_repetition": 1},
            {"evaluation_task_id": "task-00", "evaluation_repetition": True},
            {"evaluation_task_id": "task-00", "evaluation_repetition": 99},
        ):
            with pytest.raises(ValueError, match="evaluation.*slot"):
                runtime.start_semantic_action_workflow({**request, **invalid})
        assert submitted_payloads == []
        request.update(evaluation_task_id="task-00", evaluation_repetition=1)
        job = runtime.start_semantic_action_workflow(request)
        assert job.workflow_id == identity
        assert len(submitted_payloads) == 1
        assert "evaluation_repetition" not in submitted_payloads[0]
        assert "evaluation_task_id" not in submitted_payloads[0]
        verified = verify_evaluation_arm_receipt(
            binding.host_artifacts_root / "host-trust-v1", identity, spec,
            binding.run_spec_sha256, arm="selected",
            clarification_id=clarification_id, source_request_sha256=task_sha,
            task_id="task-00", repetition=1)
        assert verified["record"]["host_config_sha256"] == spec["host_config_sha256"]
        slot_id = evaluation_slot_identity(
            binding.run_spec_sha256, "task-00", 1, "selected")
        assert runtime._contract_store.load_clarification(slot_id, SLOT_STAGE)[
            "workflow_id"] == identity
        with pytest.raises(ValueError, match="evaluation.*slot"):
            runtime.start_semantic_action_workflow(request)
        assert len(submitted_payloads) == 1
    finally:
        runtime.close()


def test_evaluation_workflow_claims_cell_before_scheduling_concurrent_request(
    tmp_path: Path, monkeypatch,
):
    from sylph_tr.rag.actual_end_to_end_evaluation_host import open_evaluation_runtime
    from sylph_tr.benchmark import server as api

    binding, _ = _binding(tmp_path)
    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", raising=False)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", raising=False)
    runtime = open_evaluation_runtime(binding, tamarin=sys.executable)
    entered, release = threading.Event(), threading.Event()
    first_result: dict[str, object] = {}
    submitted_payloads: list[dict] = []
    try:
        spec = json.loads(binding.run_spec_path.read_text(encoding="utf-8"))
        task_sha = spec["tasks"][0]["source_request_sha256"]
        monkeypatch.setattr(runtime, "_frozen_clarification",
                            lambda identity, spec: {"request_sha256": task_sha})

        def start_workflow(self, payload, **kwargs):
            submitted_payloads.append(dict(payload))
            if len(submitted_payloads) == 1:
                entered.set()
                if not release.wait(5):
                    raise TimeoutError("test did not release first workflow")
            return SimpleNamespace(workflow_id=str(len(submitted_payloads)) * 24)

        monkeypatch.setattr(api.BenchmarkApiRuntime,
                            "start_semantic_action_workflow", start_workflow)
        request = {
            **{key: value for key, value in spec["common_workflow_options"].items()
               if key not in {"model_call_budget", "tamarin_call_budget"}},
            "text_rag_enabled": True, "clarification_id": "2" * 24,
            "evaluation_task_id": "task-00", "evaluation_repetition": 1,
        }

        def first_request():
            try:
                first_result["job"] = runtime.start_semantic_action_workflow(request)
            except Exception as exc:  # record the worker outcome without losing it
                first_result["error"] = exc

        worker = threading.Thread(target=first_request)
        worker.start()
        try:
            assert entered.wait(5), "first request did not reach scheduling"
            with pytest.raises(ValueError, match="already claimed"):
                runtime.start_semantic_action_workflow(request)
            assert len(submitted_payloads) == 1
        finally:
            release.set()
            worker.join(timeout=5)
        assert not worker.is_alive()
        assert "error" not in first_result
        assert first_result["job"].workflow_id == "1" * 24
    finally:
        release.set()
        runtime.close()


def test_evaluation_api_denies_unrelated_post_routes_and_workflow_kinds(
    tmp_path: Path, monkeypatch,
):
    from sylph_tr.rag.actual_end_to_end_evaluation_host import (
        EvaluationApiServer, open_evaluation_runtime,
    )
    from sylph_tr.benchmark import server as api

    binding, _ = _binding(tmp_path)
    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", raising=False)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", raising=False)
    runtime = open_evaluation_runtime(binding, tamarin=sys.executable)
    server = EvaluationApiServer(("127.0.0.1", 0), runtime)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        request = Request(
            f"http://127.0.0.1:{server.server_address[1]}/api/rag/retrieve",
            data=b"{}", method="POST",
            headers={"Authorization": f"Bearer {binding.console_token}",
                     "X-Sylph-TR-Client": "benchmark-console",
                     "Content-Type": "application/json"},
        )
        with pytest.raises(HTTPError) as error:
            urlopen(request, timeout=5)
        assert error.value.code in {403, 404}
        with pytest.raises(ValueError, match="evaluation.*semantic_action"):
            runtime.start_generation_workflow({})
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_evaluation_service_cli_preflight_reports_only_prepared_mode(tmp_path: Path):
    paths, hashes, host_root, spec_path, spec_sha = _prepared(tmp_path)
    token_path = tmp_path / "console-token.txt"
    token_path.write_text("e" * 32, encoding="utf-8")
    script = Path(__file__).resolve().parents[2] / "tools/rag/serve_actual_end_to_end_evaluation.py"
    result = subprocess.run([
        sys.executable, str(script), "--run-spec", str(spec_path),
        "--expected-run-spec-sha256", spec_sha,
        "--selected-config", str(paths[1]),
        "--expected-selected-config-sha256", hashes[1],
        "--bm25-config", str(paths[2]),
        "--expected-bm25-config-sha256", hashes[2],
        "--host-artifacts-root", str(host_root),
        "--arm", "bm25", "--console-token-file", str(token_path),
        "--preflight-only",
    ], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["status"] == "preflight_only_not_running"
    assert report["arm"] == "bm25"
    assert report["formal_release_activated"] is False
