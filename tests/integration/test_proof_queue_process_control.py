"""OS-process tests: no Tamarin or model provider is invoked."""
import multiprocessing
import sys
from unittest.mock import patch

import pytest
from sylph_tr.verification.resumable_proofs import ResumableProofQueue, ResumableProofConfig
from unit.test_resumable_proofs import PROPERTIES

IDENTITY = {"verified_identity": True, "runtime": {"tamarin_version": "1.12.0", "maude_version": "3.2.1"}}


def make_queue(path):
    with patch("sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint", return_value=IDENTITY):
        return ResumableProofQueue(ResumableProofConfig(tamarin=sys.executable, store_dir=path))


def hold_lease(path, ready, stop):
    queue = make_queue(path)
    with queue._lease("process"):
        manifest = queue._read("process")
        manifest["state"] = "running"
        manifest["lemmas"][0]["state"] = "running"
        queue._persist(queue._job_dir("process") / "queue.json", manifest)
        ready.set()
        stop.wait(20)


def test_process_lease_excludes_resume_and_crash_recovers_without_losing_pause(tmp_path):
    queue = make_queue(tmp_path)
    with patch("sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint", return_value=IDENTITY):
        queue.create_or_load(run_id="process", model_source="theory X begin end", properties=PROPERTIES)
    context = multiprocessing.get_context("spawn")
    ready, stop = context.Event(), context.Event()
    worker = context.Process(target=hold_lease, args=(tmp_path, ready, stop))
    worker.start()
    try:
        assert ready.wait(15), "owned test worker failed to start"
        with pytest.raises(ValueError, match="busy"):
            queue.resume("process")
        pause = queue.pause("process")
        assert pause["state"] == "pausing"
        worker.terminate()  # only the process created by this test
        worker.join(10)
        assert not worker.is_alive()
        with patch("sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint", return_value=IDENTITY):
            recovered = queue.create_or_load(run_id="process", model_source="theory X begin end", properties=PROPERTIES)
        assert recovered["lemmas"][0]["state"] == "interrupted"
        assert recovered["pause_requested"] is True
    finally:
        # A killed process can leave multiprocessing.Event's internal lock
        # owned. Never signal that object after termination.
        if worker.is_alive():
            worker.terminate()
            worker.join(3)
