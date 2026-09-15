"""Real runtime/store/queue interleavings; no LLM or external prover calls."""
import threading
from copy import deepcopy

import pytest

from integration.test_canonical_server_boundary import runtime_factory
from unit.test_resumable_proofs import _external_tool_identity


@pytest.fixture
def proof_job(runtime_factory):
    runtime, request = runtime_factory()
    job = runtime.start_semantic_action_workflow(request)
    queue = runtime._queue_for_job(job)
    manifest = queue.create_or_load(run_id="pause-test", model_source="theory Test begin end",
                                    properties=runtime._frozen_properties(job))
    runtime._update_workflow_job(job.workflow_id, state="running", result={
        "run_id": "pause-test", "proof_resume_run_id": "pause-test",
        "proof_progress": manifest, "semantic_action_plan": request["fixed_semantic_action_plan"],
        "accepted": False})
    return runtime, job, queue


@pytest.mark.parametrize("worker_state", ["paused", "cancelled", "awaiting_fidelity"])
def test_worker_ack_before_pause_request_returns_cannot_be_overwritten(proof_job, monkeypatch, worker_state):
    runtime, job, queue = proof_job
    original = queue.pause
    def pause(run_id):
        result = original(run_id)
        # The worker finishes while the request is still in queue.pause.
        worker = threading.Thread(target=lambda: runtime._update_workflow_job(job.workflow_id, state=worker_state))
        worker.start()
        worker.join(5)
        assert not worker.is_alive(), "control call must not hold the worker's persistence lock"
        return result
    monkeypatch.setattr(queue, "pause", pause)
    returned = runtime.pause_semantic_action_workflow(job.workflow_id)
    assert returned.state == worker_state
    assert runtime.get_generation_workflow(job.workflow_id).state == worker_state


@pytest.mark.parametrize("late_state", ["running", "pausing", "paused", "cancelling", "succeeded", "failed"])
def test_cancelled_state_and_evidence_survive_late_worker_updates(proof_job, late_state):
    runtime, job, _queue = proof_job
    runtime._update_workflow_job(job.workflow_id, state="cancelled")
    before = deepcopy(job.result)
    runtime._update_workflow_job(job.workflow_id, state=late_state, result={"accepted": True})
    assert job.state == "cancelled"
    assert job.result == before


def test_orphan_pausing_recovers_without_starting_a_proof(proof_job):
    runtime, job, queue = proof_job
    queue.pause("pause-test")
    runtime._update_workflow_job(job.workflow_id, state="pausing")
    recovered = runtime.get_generation_workflow(job.workflow_id)
    assert recovered.state == "paused"
    assert recovered.public_dict()["accepted"] is False
    assert all(row["attempt_count"] == 0 for row in queue._read("pause-test")["lemmas"])
    cancelled, _ = runtime.cancel_generation_workflow(job.workflow_id)
    assert cancelled.state == "cancelled"


def test_running_worker_is_not_mistaken_for_orphan(proof_job, monkeypatch):
    runtime, job, queue = proof_job
    from sylph_tr.runtime.workflow.task_runtime import BoundedTaskExecutor
    monkeypatch.setattr(runtime._task_executor, "submit", BoundedTaskExecutor.submit.__get__(runtime._task_executor))
    entered, release = threading.Event(), threading.Event()
    def work(_cancel):
        entered.set()
        assert release.wait(5)
    control = runtime._task_executor.submit(f"workflow:{job.workflow_id}", work)
    try:
        assert entered.wait(5)
        runtime.pause_semantic_action_workflow(job.workflow_id)
        assert runtime.get_generation_workflow(job.workflow_id).state == "pausing"
        with pytest.raises(ValueError):
            runtime.resume_semantic_action_workflow(job.workflow_id, {})
    finally:
        release.set()
        control.future.result(5)
    assert runtime.get_generation_workflow(job.workflow_id).state == "paused"


def test_corrupt_queue_cannot_recover_as_paused_or_accepted(proof_job):
    runtime, job, queue = proof_job
    runtime._update_workflow_job(job.workflow_id, state="pausing")
    (queue._job_dir("pause-test") / "queue.json").write_text('{}', encoding="utf-8")
    recovered = runtime.get_generation_workflow(job.workflow_id)
    assert recovered.state == "interrupted"
    assert recovered.public_dict()["accepted"] is False
    assert "revalidation" in recovered.error


@pytest.mark.parametrize("state", ["paused", "awaiting_fidelity", "succeeded", "failed", "timeout"])
def test_inactive_state_cannot_be_reactivated_by_worker_update(proof_job, state):
    runtime, job, _queue = proof_job
    runtime._update_workflow_job(job.workflow_id, state=state)
    runtime._update_workflow_job(job.workflow_id, state="running")
    assert job.state == state


def test_pause_ack_cannot_erase_pending_cancel(proof_job):
    runtime, job, _queue = proof_job
    runtime._update_workflow_job(job.workflow_id, state="cancelling")
    runtime._update_workflow_job(job.workflow_id, state="paused", result={"status": "paused", "accepted": False})
    assert job.state == "cancelled"
    assert job.result["status"] == "cancelled"


def test_orphan_control_does_not_take_over_an_external_worker_lease(proof_job):
    runtime, job, queue = proof_job
    queue.pause("pause-test")
    runtime._update_workflow_job(job.workflow_id, state="pausing")
    with queue._lease("pause-test"):
        assert runtime.get_generation_workflow(job.workflow_id).state == "pausing"
    assert runtime.get_generation_workflow(job.workflow_id).state == "paused"


def test_orphan_running_lemma_becomes_interrupted_not_verified(proof_job):
    runtime, job, queue = proof_job
    manifest = queue._read("pause-test")
    manifest["state"] = "running"
    manifest["lemmas"][0]["state"] = "running"
    queue._persist(queue._job_dir("pause-test") / "queue.json", manifest)
    queue.pause("pause-test")
    runtime._update_workflow_job(job.workflow_id, state="pausing")
    assert runtime.get_generation_workflow(job.workflow_id).state == "paused"
    recovered = queue._read("pause-test")
    assert recovered["lemmas"][0]["state"] == "interrupted"
    assert all(row["attempt_count"] == 0 for row in recovered["lemmas"])


def test_wrong_bound_identity_is_not_recovered(proof_job):
    runtime, job, queue = proof_job
    queue.pause("pause-test")
    prior = deepcopy(job.result)
    prior["proof_progress"]["identity_sha256"] = "0" * 64
    runtime._update_workflow_job(job.workflow_id, state="pausing", result=prior)
    assert runtime.get_generation_workflow(job.workflow_id).state == "interrupted"
    assert "revalidation" in job.error


def test_pause_queue_write_failure_does_not_create_pausing(proof_job, monkeypatch):
    runtime, job, queue = proof_job
    def fail(_run_id):
        raise OSError("isolated injected queue write failure")
    monkeypatch.setattr(queue, "pause", fail)
    with pytest.raises(OSError):
        runtime.pause_semantic_action_workflow(job.workflow_id)
    assert job.state == "running"


def test_cancel_finishing_paused_worker_is_not_lost(proof_job, monkeypatch):
    runtime, job, queue = proof_job
    queue.pause("pause-test")
    def finish_during_cancel(_key):
        runtime._update_workflow_job(job.workflow_id, state="paused")
        return "finished"
    monkeypatch.setattr(runtime._task_executor, "cancel", finish_during_cancel)
    cancelled, _ = runtime.cancel_generation_workflow(job.workflow_id)
    assert cancelled.state == "cancelled"
    assert queue._read("pause-test")["cancel_requested"] is True


def test_authenticated_http_pause_returns_worker_ack_not_stale_pausing(proof_job, monkeypatch):
    import json
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen
    from sylph_tr.runtime.api.server import BenchmarkApiServer
    runtime, job, queue = proof_job
    monkeypatch.setattr(runtime.security, "console_token", "isolated-pause-test-token")
    original = queue.pause
    def pause(run_id):
        result = original(run_id)
        worker = threading.Thread(target=lambda: runtime._update_workflow_job(job.workflow_id, state="paused"))
        worker.start()
        worker.join(5)
        assert not worker.is_alive()
        return result
    monkeypatch.setattr(queue, "pause", pause)
    server = BenchmarkApiServer(("127.0.0.1", 0), runtime)
    http = threading.Thread(target=server.serve_forever, daemon=True)
    http.start()
    url = f"http://127.0.0.1:{server.server_port}/api/generation-workflows/{job.workflow_id}/pause"
    try:
        with pytest.raises(HTTPError) as denied:
            urlopen(Request(url, data=b"{}", headers={"Content-Type": "application/json"}), timeout=5)
        assert denied.value.code == 401
        request = Request(url, data=b"{}", headers={"Content-Type": "application/json",
            "X-Sylph-TR-Client": "benchmark-console",
            "Authorization": "Bearer isolated-pause-test-token"})
        with urlopen(request, timeout=5) as response:
            assert response.status == 202
            payload = json.load(response)
        assert payload["state"] == "paused"
        assert payload["accepted"] is False
    finally:
        server.shutdown()
        server.server_close()
        http.join(5)


def test_resume_is_serialized_and_does_not_duplicate_worker(proof_job, monkeypatch):
    from sylph_tr.runtime.workflow.task_runtime import BoundedTaskExecutor
    runtime, job, queue = proof_job
    queue.pause("pause-test")
    runtime._update_workflow_job(job.workflow_id, state="paused")
    monkeypatch.setattr(runtime._task_executor, "submit", BoundedTaskExecutor.submit.__get__(runtime._task_executor))
    entered, release = threading.Event(), threading.Event()
    calls = []
    def pipeline(*_args, **kwargs):
        calls.append(kwargs["run_id"])
        entered.set()
        assert release.wait(5)
        return {"status": "paused", "accepted": False}
    monkeypatch.setattr(runtime, "_run_bound_semantic_pipeline", pipeline)
    try:
        runtime.resume_semantic_action_workflow(job.workflow_id, {})
        assert entered.wait(5)
        with pytest.raises(ValueError):
            runtime.resume_semantic_action_workflow(job.workflow_id, {})
        assert job.state == "running"
        assert calls == ["pause-test"]
    finally:
        release.set()
        runtime._task_executor.close()
    assert job.state == "paused"
