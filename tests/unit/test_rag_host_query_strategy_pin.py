"""Formal six-module query organization must come from a host pin."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag import reviewed_card_runtime as runtime_module
from sylph_tr.rag.formal_retrieval_capture import capture_frozen_channel
from sylph_tr.runtime.workflow.runtime_retrieval import _build_workflow_retrieval
from unit.test_layer1_retrieval import bundle
from unit.test_rag_formal_retrieval_capture import _setup
from unit.test_reviewed_card_runtime_config import _config


def test_runtime_accepts_pinned_query_strategy_in_new_host_config(tmp_path: Path, monkeypatch) -> None:
    config = _config(tmp_path)
    config["schema_version"] = "sylph-tr.reviewed-card-runtime/1.1"
    config["layer1_query_strategy"] = "B"
    path = tmp_path / "host.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    monkeypatch.setattr(runtime_module, "load_card_snapshot",
                        lambda **kwargs: SimpleNamespace(catalog={"documents": []}))
    loaded = runtime_module.load_reviewed_card_runtime(path, repository_root=Path(__file__).parents[2])
    assert loaded.config["layer1_query_strategy"] == "B"


def test_legacy_host_config_keeps_fixed_a_strategy(tmp_path: Path, monkeypatch) -> None:
    config = _config(tmp_path)
    config["schema_version"] = "sylph-tr.reviewed-card-runtime/1.0"
    config.pop("layer1_query_strategy")
    path = tmp_path / "host.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    monkeypatch.setattr(runtime_module, "load_card_snapshot",
                        lambda **kwargs: SimpleNamespace(catalog={"documents": []}))
    loaded = runtime_module.load_reviewed_card_runtime(path, repository_root=Path(__file__).parents[2])
    assert loaded.config.get("layer1_query_strategy", "A") == "A"


def test_runtime_rejects_strategy_incompatible_with_query_revision(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config["schema_version"] = "sylph-tr.reviewed-card-runtime/1.1"
    config["layer1_query_strategy"] = "D"
    path = tmp_path / "host.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(ValueError, match="strategy"):
        runtime_module.load_reviewed_card_runtime(path, repository_root=Path(__file__).parents[2])


@pytest.mark.parametrize(("pinned_strategy", "expected"), [("B", "B"), (None, "A")])
def test_live_workflow_uses_host_strategy_even_when_environment_differs(
    monkeypatch, pinned_strategy: str | None, expected: str,
) -> None:
    monkeypatch.setenv("SYLPH_TR_LAYER1_QUERY_STRATEGY", "C")
    monkeypatch.setattr(
        "sylph_tr.runtime.api.runtime_clarification.validate_workflow_clarification",
        lambda host, job: None,
    )
    config = {
        "layer1_query_revision": "1.8",
        "query_analysis_revision": "1.1", "document_analysis_revision": "1.2",
        "candidate_limit": 8, "delivery_token_budget": 4096,
        "min_dense_score": 0.4, "expected_release_sha256": "a" * 64,
        "expected_source_ledger_sha256": "b" * 64,
    }
    if pinned_strategy is not None:
        config["layer1_query_strategy"] = pinned_strategy
    reviewed = SimpleNamespace(backend="bm25", config=config, revalidate=lambda: None)
    host = SimpleNamespace(
        _rag_policy=lambda job: None, _reviewed_card_runtime=reviewed,
        trusted_public_rag_catalog=[], _retrieval_search_audit={},
        _retrieval_packets={}, _retrieval_search_handles={},
    )
    job = SimpleNamespace(workflow_id="pinned-strategy", benchmark_mode=False, document_contract=None,
                          text_rag_enabled=True, layer1_output=bundle())
    captured = {}

    def prepare(**kwargs):
        captured.update(kwargs)
        return {"binding": {}, "retrieval": {"fixture": True}}

    ports = SimpleNamespace(prepare_retrieval_search_context=prepare,
                            canonical_sha256=canonical_sha256)
    _build_workflow_retrieval(host, job, phase="initial", _ports=ports,
                              natural_language="nonce replay")
    assert captured["layer1_query_strategy"] == expected


def test_offline_capture_rejects_query_strategy_outside_host_pin() -> None:
    spec, _gold, _release, handoffs, runtimes = _setup()
    runtime = runtimes["bm25"]
    runtime.config["layer1_query_strategy"] = "B"
    runtime.config_sha256 = canonical_sha256(runtime.config)
    spec["host_config_sha256"]["bm25"] = runtime.config_sha256
    with pytest.raises(ValueError, match="strategy"):
        capture_frozen_channel(spec=spec, handoffs=handoffs,
                               channel="bm25", runtime=runtime)
