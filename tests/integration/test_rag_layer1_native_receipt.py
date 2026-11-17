"""Bind a pre-handoff task to the host's authenticated Layer1 submission."""
from __future__ import annotations

import json
import time
from unittest.mock import patch

import pytest

from integration.test_layer1_runtime import proposal
from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.layer1_native_receipt import verify_layer1_submission
from unit.test_layer1_outline import payload, response


def _request(identity: str) -> dict:
    return {**payload(), "execution_mode": "async", "submission_id": identity}


def _await_terminal(store, identity: str) -> None:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if store.load_clarification(identity, "async-result") is not None:
            return
        time.sleep(0.02)
    raise AssertionError("Layer1 async result was not persisted")


def test_failed_native_layer1_submission_is_retained_before_handoff(tmp_path):
    identity = "a" * 24
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_call_generation_chat",
                          side_effect=RuntimeError("synthetic provider unavailable")):
            runtime.prepare_requirement_clarification(_request(identity))
            _await_terminal(runtime._contract_store, identity)
            runtime._task_executor.close()
        raw = payload()
        evidence = verify_layer1_submission(
            runtime._contract_store.root, identity,
            expected_request_sha256=canonical_sha256(raw))
        assert evidence["outcome"] == "failed"
        assert evidence["request_sha256"] == canonical_sha256(raw)
        assert evidence["handoff"] is None
        assert "synthetic provider unavailable" in evidence["error"]
    finally:
        runtime.close()


def test_ready_native_layer1_submission_binds_reviewed_handoff(tmp_path):
    identity = "b" * 24
    runtime = _runtime(tmp_path)
    try:
        completion = {"choices": [{"message": {"content": json.dumps(proposal())},
                                   "finish_reason": "stop"}]}
        with patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), \
                patch.object(runtime, "_call_generation_chat", return_value=completion):
            runtime.prepare_requirement_clarification(_request(identity))
            _await_terminal(runtime._contract_store, identity)
            runtime._task_executor.close()
        draft = runtime.get_requirement_clarification(identity)
        resolved = runtime.resolve_requirement_clarification(identity, response(draft))
        evidence = verify_layer1_submission(
            runtime._contract_store.root, identity,
            expected_request_sha256=canonical_sha256(payload()))
        assert evidence["outcome"] == "ready"
        assert evidence["handoff"] == resolved["generation_input"]["layer1_output"]
    finally:
        runtime.close()


def test_completed_native_layer1_without_review_is_not_ready(tmp_path):
    identity = "d" * 24
    runtime = _runtime(tmp_path)
    try:
        completion = {"choices": [{"message": {"content": json.dumps(proposal())},
                                   "finish_reason": "stop"}]}
        with patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), \
                patch.object(runtime, "_call_generation_chat", return_value=completion):
            runtime.prepare_requirement_clarification(_request(identity))
            _await_terminal(runtime._contract_store, identity)
            runtime._task_executor.close()
        assert runtime.get_requirement_clarification(identity)["clarification_id"] == identity
        evidence = verify_layer1_submission(
            runtime._contract_store.root, identity,
            expected_request_sha256=canonical_sha256(payload()))
        assert evidence["outcome"] == "not_ready"
        assert evidence["handoff"] is None
        assert evidence["generation_input"] is None
    finally:
        runtime.close()


def test_layer1_native_receipt_rejects_changed_request_and_host_record(tmp_path):
    identity = "c" * 24
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_call_generation_chat",
                          side_effect=RuntimeError("synthetic provider unavailable")):
            runtime.prepare_requirement_clarification(_request(identity))
            _await_terminal(runtime._contract_store, identity)
            runtime._task_executor.close()
        with pytest.raises(ValueError, match="request"):
            verify_layer1_submission(runtime._contract_store.root, identity,
                                     expected_request_sha256="0" * 64)
        result_path = (runtime._contract_store.root / "clarifications" / identity /
                       "async-result.json")
        result = json.loads(result_path.read_text(encoding="utf-8"))
        result["record"]["status"] = "complete"
        result_path.write_text(json.dumps(result), encoding="utf-8")
        with pytest.raises(ValueError, match="authentication|host record"):
            verify_layer1_submission(runtime._contract_store.root, identity,
                                     expected_request_sha256=canonical_sha256(payload()))
    finally:
        runtime.close()
