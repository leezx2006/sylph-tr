"""Deterministic control interleavings, not cryptographic proof experiments."""
import sys
from copy import deepcopy
from unittest.mock import patch

import pytest

from sylph_tr.verification.resumable_proofs import ResumableProofConfig, ResumableProofQueue
from unit.test_resumable_proofs import PROPERTIES, _external_tool_identity, _result


@pytest.fixture
def queue(tmp_path):
    queue = ResumableProofQueue(ResumableProofConfig(tamarin=sys.executable, store_dir=tmp_path))
    queue.create_or_load(run_id="race", model_source="theory X begin end", properties=PROPERTIES)
    return queue


@pytest.mark.parametrize("control", ["pause", "cancel"])
def test_stale_worker_cannot_erase_control_or_start_proof(queue, control):
    persist = queue._persist
    injected = False
    def interleave(path, body, **kwargs):
        nonlocal injected
        if not injected and any(row["state"] == "running" for row in body["lemmas"]):
            injected = True
            getattr(queue, control)("race")
        return persist(path, body, **kwargs)
    with patch.object(queue, "_persist", side_effect=interleave), patch(
        "sylph_tr.verification.resumable_proofs.run_proof", side_effect=AssertionError("must not launch after control accepted")
    ):
        stopped = queue.resume("race")
    assert stopped[control + "_requested"] is True
    assert stopped["state"] == ("paused" if control == "pause" else "cancelled")
    assert stopped["lemmas"][1]["attempt_count"] == 0


def test_cancelled_cannot_be_resurrected_by_stale_resume(queue):
    old = queue._read("race")
    queue.cancel("race")
    old["state"] = "running"
    queue._persist(queue._job_dir("race") / "queue.json", old)
    assert queue.resume("race")["state"] == "cancelled"


def test_cancel_request_after_worker_crash_reaches_terminal_state(queue):
    old = queue._read("race")
    old["state"] = "running"
    old["lemmas"][0]["state"] = "running"
    queue._persist(queue._job_dir("race") / "queue.json", old)
    queue.cancel("race")
    with patch("sylph_tr.verification.resumable_proofs.run_proof", side_effect=AssertionError("cancelled work cannot start")):
        result = queue.resume("race")
    assert result["state"] == "cancelled"
    assert result["lemmas"][0]["state"] == "interrupted"


def test_control_update_does_not_erase_finished_lemma(queue):
    old = queue._read("race")
    # A conclusive result must retain its full authenticated identity, not be forged.
    with patch("sylph_tr.verification.resumable_proofs.run_proof",
               side_effect=lambda p,l,q,c: _result(l,q,"verified",p,c)):
        done = queue.resume("race")
    with patch.object(queue, "_read", return_value=old):
        paused = queue.pause("race")
    assert all(row["state"] == "verified" for row in paused["lemmas"])
