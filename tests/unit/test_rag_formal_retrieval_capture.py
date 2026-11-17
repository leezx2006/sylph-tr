"""Offline capture must use the host entry and retain six-module handoff errors."""

from __future__ import annotations

import importlib
from types import SimpleNamespace

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.formal_receipt_projection import project_frozen_retrieval_results
from sylph_tr.rag.formal_retrieval_eval import evaluate_frozen_retrieval
from unit.test_layer1_retrieval import bundle
from unit.test_rag_dense_integration import FakeReviewedEngine
from unit.test_rag_formal_receipt_projection import _frozen_fixture


def _capture(**kwargs):
    return importlib.import_module(
        "sylph_tr.rag.formal_retrieval_capture").capture_frozen_channel(**kwargs)


class _Runtime:
    def __init__(self, release, backend, engine=None):
        self.backend = backend
        self.snapshot = SimpleNamespace(release=release, documents=release.documents)
        self.query_engine = engine
        self.index = engine.index if engine is not None else None
        self.config = {
            "backend": backend,
            "expected_release_sha256": release.release_sha256,
            "expected_index_manifest_sha256": (canonical_sha256(engine.index.manifest)
                                               if engine is not None else None),
            "candidate_limit": 20, "delivery_token_budget": 16000,
            "min_dense_score": 0.4, "fallback": "error",
            "layer1_query_revision": "1.5", "query_analysis_revision": "1.0",
            "document_analysis_revision": "1.0"}
        self.config_sha256 = canonical_sha256(self.config)
        self.fail_revalidation = False

    def revalidate(self):
        if self.fail_revalidation:
            raise ValueError("host release revoked during capture")


def _setup():
    spec, gold, release, _old_contexts = _frozen_fixture(handoff=True)
    handoff = bundle()
    assert handoff["content_sha256"] == spec["queries"][0]["layer1_output_sha256"]
    target = release.documents[0]["document_id"]
    runtimes = {
        "bm25": _Runtime(release, "bm25"),
        "dense": _Runtime(release, "dense", FakeReviewedEngine(target)),
        "bm25_dense_rrf": _Runtime(release, "bm25_dense_rrf", FakeReviewedEngine(target))}
    spec["host_config_sha256"] = {name: runtime.config_sha256
                                   for name, runtime in runtimes.items()}
    return spec, gold, release, {"q1": handoff}, runtimes


def test_capture_four_channels_from_one_frozen_six_module_handoff():
    spec, gold, release, handoffs, runtimes = _setup()
    captured = {}
    for channel in ("no_rag", "bm25", "dense", "bm25_dense_rrf"):
        runtime = runtimes["bm25" if channel == "no_rag" else channel]
        captured[channel] = _capture(
            spec=spec, handoffs=handoffs, channel=channel, runtime=runtime)["q1"]
    assert captured["no_rag"]["context"]["binding"]["rag_enabled"] is False
    assert captured["bm25"]["context"]["ranking"]["mode"] == "bm25_rrf"
    assert captured["dense"]["context"]["binding"]["layer1_output_sha256"] == (
        spec["queries"][0]["layer1_output_sha256"])
    assert all(row["latency_ms"] >= 0 for row in captured.values())
    results = project_frozen_retrieval_results(
        spec=spec, reviewed_release=release,
        index_manifest_sha256=spec["index_manifest_sha256"],
        contexts={"q1": captured})
    assert evaluate_frozen_retrieval(spec, gold, results)["query_count"] == 1


@pytest.mark.parametrize("mutation,match", [
    ("stale_config", "host config"),
    ("stale_handoff", "Layer1"),
    ("wrong_backend", "backend"),
    ("revoked_runtime", "revoked"),
])
def test_capture_rejects_changed_host_or_input_before_reporting_results(mutation, match):
    spec, _gold, _release, handoffs, runtimes = _setup()
    runtime = runtimes["dense"]
    if mutation == "stale_config":
        spec["host_config_sha256"]["dense"] = "0" * 64
    elif mutation == "stale_handoff":
        spec["queries"][0]["layer1_output_sha256"] = "0" * 64
    elif mutation == "wrong_backend":
        runtime.backend = "bm25"
    else:
        runtime.fail_revalidation = True
    with pytest.raises(ValueError, match=match):
        _capture(
            spec=spec, handoffs=handoffs, channel="dense", runtime=runtime)


def test_capture_records_dense_query_failure_instead_of_dropping_query():
    spec, gold, release, handoffs, runtimes = _setup()
    captured = {}
    for channel in ("no_rag", "bm25", "bm25_dense_rrf"):
        runtime = runtimes["bm25" if channel == "no_rag" else channel]
        captured[channel] = _capture(
            spec=spec, handoffs=handoffs, channel=channel, runtime=runtime)["q1"]

    class FailingEngine(FakeReviewedEngine):
        def search(self, query, *, allowed_document_ids, limit, min_score):
            raise RuntimeError("synthetic encoder failure")

    target = release.documents[0]["document_id"]
    runtimes["dense"] = _Runtime(release, "dense", FailingEngine(target))
    spec["host_config_sha256"]["dense"] = runtimes["dense"].config_sha256
    captured["dense"] = _capture(
        spec=spec, handoffs=handoffs, channel="dense", runtime=runtimes["dense"])["q1"]
    assert captured["dense"]["error_type"] == "RuntimeError"
    results = project_frozen_retrieval_results(
        spec=spec, reviewed_release=release,
        index_manifest_sha256=spec["index_manifest_sha256"],
        contexts={"q1": captured})
    report = evaluate_frozen_retrieval(spec, gold, results)
    assert report["aggregates"]["all"]["dense"]["retrieval_error_count"] == 1


@pytest.mark.parametrize("channel",["no_rag","bm25","dense","bm25_dense_rrf"])
def test_frozen_capture_forwards_same_host_hierarchy_only_to_enabled_channels(monkeypatch,channel):
    """Transfer test stops at the native boundary; not a formal capture result."""
    from unit.test_knowledge_hierarchy_routing import config as routing_config
    module=importlib.import_module("sylph_tr.rag.formal_retrieval_capture")
    spec,_,_,handoffs,runtimes=_setup()
    backend="bm25" if channel=="no_rag" else channel
    runtime=runtimes[backend]
    marker=object();runtime.knowledge_hierarchy=marker
    runtime.config["knowledge_hierarchy_routing"]=routing_config()
    runtime.config_sha256=canonical_sha256(runtime.config)
    spec["host_config_sha256"][backend]=runtime.config_sha256
    calls=[]
    def boundary(**kwargs):
        calls.append(kwargs)
        raise RuntimeError("Synthetic transfer stop; no actual capture or gold claim.")
    monkeypatch.setattr(module,"prepare_retrieval_search_context",boundary)
    result=_capture(spec=spec,handoffs=handoffs,channel=channel,runtime=runtime)
    assert result["q1"]["error_type"]=="RuntimeError" and len(calls)==1
    assert calls[0].get("knowledge_hierarchy") is (None if channel=="no_rag" else marker)
    assert calls[0].get("hierarchy_routing")== (None if channel=="no_rag" else routing_config())
