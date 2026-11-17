from __future__ import annotations

from dataclasses import replace
import sys
import pytest

from sylph_tr.verification.proofs import ProofResult
from sylph_tr.verification.bounded_process import execution_runtime_identity
from sylph_tr.verification.resumable_proofs import (
    ResumableProofConfig,
    ResumableProofQueue,
    proof_endpoint_from_queue,
)


PROPERTIES = [
    {"id": "executability", "kind": "exists_trace", "tamarin_lemma": "executability"},
    {"id": "agreement", "kind": "all_traces", "tamarin_lemma": "agreement"},
]


@pytest.fixture(autouse=True)
def _external_tool_identity(monkeypatch):
    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint",
                        lambda _: {"verified_identity": True, "runtime": {"tamarin_version": "1.12.0", "maude_version": "3.2.1"}})


def _result(lemma: str, quantifier: str, status: str, path, config) -> ProofResult:
    return ProofResult(
        lemma=lemma,
        trace_quantifier=quantifier,
        status=status,
        return_code=0 if status in {"verified", "falsified"} else None,
        duration_seconds=0.1,
        steps=1 if status == "verified" else None,
        command=[config.tamarin, path.name, f"--prove={lemma}", "--quit-on-warning", *config.extra_args],
        diagnostic=f"{lemma}: {status}",
        stdout=f"{lemma} ({quantifier}): {status} (1 steps)\n" if status in {"verified", "falsified"} else "",
        stderr="",
        output_truncated=False,
        runtime_identity=execution_runtime_identity(config.tamarin),
        execution_command=[config.tamarin, path.name, f"--prove={lemma}", "--quit-on-warning", *config.extra_args],
    )


def test_active_queue_cancellation_is_terminal_and_not_retried(tmp_path, monkeypatch):
    import threading
    import time
    cancel = threading.Event()
    def prover(path, lemma, quantifier, config):
        cancel.set()
        if getattr(config, "cancelled", None) is None:
            return _result(lemma, quantifier, "verified", path, config)
        assert config.cancelled()
        return _result(lemma, quantifier, "cancelled", path, config)
    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.run_proof", prover)
    queue = ResumableProofQueue(ResumableProofConfig(tamarin=sys.executable, store_dir=tmp_path))
    queue.create_or_load(run_id="cancel", model_source="theory X begin end", properties=PROPERTIES)
    stopped = queue.resume("cancel", cancelled=cancel.is_set)
    assert stopped["state"] == "cancelled"
    assert stopped["lemmas"][0]["state"] == "cancelled"
    assert proof_endpoint_from_queue(stopped, queue=queue)["proof_endpoint_passed"] is False
    resumed = queue.resume("cancel")
    assert resumed["state"] == "cancelled"
    assert resumed["lemmas"][0]["attempt_count"] == 1


def test_unknown_retry_is_bounded_across_repeated_resume(tmp_path, monkeypatch):
    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.run_proof",
        lambda path, lemma, quantifier, config: _result(lemma, quantifier, "unknown", path, config))
    queue = ResumableProofQueue(ResumableProofConfig(tamarin=sys.executable, store_dir=tmp_path))
    queue.create_or_load(run_id="bounded", model_source="theory X begin end", properties=PROPERTIES)
    for _ in range(6):
        manifest = queue.resume("bounded")
    assert max(row["attempt_count"] for row in manifest["lemmas"]) <= 2


def test_proof_attempt_budget_is_shared_across_candidate_queues(tmp_path, monkeypatch):
    calls: list[str] = []

    def prover(path, lemma, quantifier, config):
        calls.append(lemma)
        return _result(lemma, quantifier, "verified", path, config)

    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.run_proof", prover)
    queue = ResumableProofQueue(ResumableProofConfig(
        tamarin=sys.executable, store_dir=tmp_path))
    queue.create_or_load(run_id="task-evaluation-001", model_source="theory A begin end",
                         properties=PROPERTIES, attempt_budget_group="task",
                         max_group_attempts=1)
    first = queue.resume("task-evaluation-001", attempt_budget_group="task",
                         max_group_attempts=1)
    assert first["state"] == "budget_exhausted"
    assert calls == ["executability"]
    assert [row["attempt_count"] for row in first["lemmas"]] == [1, 0]

    queue.create_or_load(run_id="task-evaluation-002", model_source="theory B begin end",
                         properties=PROPERTIES, attempt_budget_group="task",
                         max_group_attempts=1)
    second = queue.resume("task-evaluation-002", attempt_budget_group="task",
                          max_group_attempts=1)
    assert second["state"] == "budget_exhausted"
    assert [row["attempt_count"] for row in second["lemmas"]] == [0, 0]
    assert calls == ["executability"]


def test_proof_attempt_budget_is_pinned_in_authenticated_queue(tmp_path):
    queue = ResumableProofQueue(ResumableProofConfig(
        tamarin=sys.executable, store_dir=tmp_path))
    manifest = queue.create_or_load(
        run_id="task-evaluation-001", model_source="theory A begin end",
        properties=PROPERTIES, attempt_budget_group="task", max_group_attempts=1)
    assert manifest["attempt_budget"] == {
        "policy": "workflow_proof_attempts/1", "group": "task", "limit": 1}
    with pytest.raises(ValueError, match="proof attempt budget"):
        queue.resume("task-evaluation-001", attempt_budget_group="task",
                     max_group_attempts=2)


def test_authenticated_queue_rejects_negative_attempt_count(tmp_path):
    queue = ResumableProofQueue(ResumableProofConfig(
        tamarin=sys.executable, store_dir=tmp_path))
    manifest = queue.create_or_load(
        run_id="task-evaluation-001", model_source="theory A begin end",
        properties=PROPERTIES, attempt_budget_group="task", max_group_attempts=1)
    manifest["lemmas"][0]["attempt_count"] = -1
    queue._persist(queue._job_dir("task-evaluation-001") / "queue.json", manifest)
    with pytest.raises(ValueError, match="proof attempt count"):
        queue._read("task-evaluation-001")


def test_queue_persists_each_lemma_and_reuses_only_verified_cache(tmp_path, monkeypatch) -> None:
    calls: list[str] = []

    def fake_run(_path, lemma, quantifier, _config):
        calls.append(lemma)
        return _result(lemma, quantifier, "verified", _path, _config)

    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.get_tamarin_version", lambda _value: "Tamarin 1.12.0")
    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.run_proof", fake_run)
    queue = ResumableProofQueue(ResumableProofConfig(
        tamarin=sys.executable,
        store_dir=tmp_path,
        timeout_seconds=10,
    ))
    queue.create_or_load(run_id="first", model_source="theory X\nbegin\nend\n", properties=PROPERTIES)
    first = queue.resume("first")
    assert first["state"] == "verified"
    assert calls == ["executability", "agreement"]
    assert proof_endpoint_from_queue(first, queue=queue)["proof_endpoint_passed"] is True

    queue.create_or_load(run_id="second", model_source="theory X\nbegin\nend\n", properties=PROPERTIES)
    second = queue.resume("second")
    assert calls == ["executability", "agreement"]
    assert all(row["cache_hit"] for row in second["lemmas"])


def test_timeout_remains_timeout_until_resumed_with_a_larger_limit(tmp_path, monkeypatch) -> None:
    timeouts: list[float] = []

    def fake_run(_path, lemma, quantifier, config):
        timeouts.append(config.timeout_seconds)
        status = "timeout" if config.timeout_seconds <= 10 else "verified"
        return _result(lemma, quantifier, status, _path, config)

    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.get_tamarin_version", lambda _value: "Tamarin 1.12.0")
    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.run_proof", fake_run)
    queue = ResumableProofQueue(ResumableProofConfig(
        tamarin=sys.executable,
        store_dir=tmp_path,
        timeout_seconds=10,
    ))
    queue.create_or_load(run_id="long", model_source="theory X\nbegin\nend\n", properties=PROPERTIES[:1])
    timed_out = queue.resume("long", timeout_seconds=10)
    assert timed_out["state"] == "timeout"
    assert proof_endpoint_from_queue(timed_out, queue=queue)["executability_proved"] is False
    unchanged = queue.resume("long", timeout_seconds=10)
    assert unchanged["state"] == "timeout"
    assert timeouts == [10.0]
    verified = queue.resume("long", timeout_seconds=20)
    assert verified["state"] == "verified"
    assert timeouts == [10.0, 20.0]


def test_pause_is_durable_between_lemmas(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.get_tamarin_version", lambda _value: "Tamarin 1.12.0")
    monkeypatch.setattr(
        "sylph_tr.verification.resumable_proofs.run_proof",
        lambda _path, lemma, quantifier, _config: _result(lemma, quantifier, "verified", _path, _config),
    )
    queue = ResumableProofQueue(ResumableProofConfig(tamarin=sys.executable, store_dir=tmp_path))
    queue.create_or_load(run_id="paused", model_source="theory X\nbegin\nend\n", properties=PROPERTIES)
    snapshot = queue.resume("paused", on_progress=lambda row: queue.pause("paused") if row["state"] == "verified" else None)
    assert snapshot["state"] == "paused"
    assert [row["state"] for row in snapshot["lemmas"]] == ["verified", "pending"]
    assert queue.resume("paused")["state"] == "verified"
