"""Signature routes must not load family sketches or composite templates.

The catalog tripwire represents an unavailable/forbidden answer-bearing data
source. Search and compilation remain real; API tests double only model and
prover transport and make no claim of a new security proof.
"""

from copy import deepcopy
import json
from pathlib import Path
import threading
from unittest.mock import patch

import pytest

from sylph_tr.generation import semantic_action_rag as rag
from sylph_tr.hashing import canonical_sha256
from integration.test_semantic_action_server_adapter import _runtime


def forbid_full_catalog(*args, **kwargs):
    raise AssertionError("signature route loaded a forbidden full-family/composite catalog")


def test_atomic_retrieval_works_without_reading_full_catalogs(monkeypatch):
    monkeypatch.setattr(rag, "semantic_rag_catalog", forbid_full_catalog)
    monkeypatch.setattr(rag, "executable_operator_catalog", forbid_full_catalog)
    kwargs = dict(natural_language="Authenticate with a signature and a fresh challenge.", atomic_only=True)
    first = rag.build_semantic_action_retrieval(**kwargs)
    assert first == rag.build_semantic_action_retrieval(**kwargs)
    assert first["retrieval_scope"] == "atomic_only"
    assert first["retrieved_units"] == first["retrieved_family_ids"] == []
    assert first["retrieved_executable_operators"] == first["retrieved_operator_ids"] == []
    assert {"fresh", "sign", "verify_signature"} <= set(first["retrieved_atomic_operator_ids"])
    assert first["proof_authority"] == "none"
    assert first["retrieval_sha256"] == canonical_sha256({k: v for k, v in first.items() if k != "retrieval_sha256"})


@pytest.mark.parametrize("invalid", ["false", 0, None])
def test_atomic_retrieval_rejects_nonboolean_scope(invalid):
    with pytest.raises(ValueError, match="atomic_only"):
        rag.build_semantic_action_retrieval(natural_language="Authenticate.", atomic_only=invalid)


@pytest.mark.parametrize("extract_goal", [False, True])
@pytest.mark.parametrize("text_rag", [False, True])
def test_canonical_signature_route_never_loads_full_catalogs(tmp_path, extract_goal, text_rag):
    root = Path(__file__).resolve().parents[2]
    goal = json.loads((root / "configs/signature-goal-v3-positive-20260904.json").read_text(encoding="utf-8"))["cases"][0]["signature_goal"]
    # This current run supplies an explicit policy; leave the historical
    # experiment file unchanged rather than inventing a production default.
    goal["key_initialization"] = "repeatable"
    runtime = _runtime(tmp_path)
    calls = []

    def model(**kwargs):
        context = runtime._model_call_context.retrieval_payload
        # Closed Goal extraction receives the source only, with no retrieval
        # suggestions. Atomic guidance is for the subsequent search stages.
        assert context == {}
        assert kwargs["schema_name"] == "signature_goal"
        calls.append(kwargs["schema_name"])
        return deepcopy(goal)

    try:
        payload = {"natural_language": "Reader authenticates Badge with injective agreement, registered uncompromised keys and freshness. Signing keys may be registered repeatedly.",
                   "executable_operator_mode": True, "text_rag_enabled": text_rag,
                   "retrieval_scope": "atomic_only"}
        payload.update({"signature_goal_mode": True, "protocol_id": goal["protocol_id"]} if extract_goal else {"signature_goal": goal})
        with patch.object(runtime, "_require_capability"), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(payload)
        with patch.object(rag, "semantic_rag_catalog", side_effect=forbid_full_catalog), patch.object(
            rag, "executable_operator_catalog", side_effect=forbid_full_catalog
        ), patch.object(runtime, "_call_generation_chat", side_effect=model), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            return_value={"status": "semantic_fidelity_required", "accepted": False,
                          "semantic_fidelity_passed": False, "executability_proved": True,
                          "security_goal_proved": True, "proofs": []},
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        done = runtime.get_generation_workflow(job.workflow_id)
        assert done.state == "awaiting_fidelity", done.error
        assert calls == (["signature_goal"] if extract_goal else [])
        assert done.result["rag_isolation"]["retrieval_scope"] == "atomic_only"
        assert done.result["rag_isolation"]["retrieved_family_ids"] == []
        assert done.result["rag_isolation"]["retrieved_operator_ids"] == []
        assert bool(done.result["rag_isolation"]["retrieved_atomic_operator_ids"]) is text_rag
    finally:
        runtime.close()
