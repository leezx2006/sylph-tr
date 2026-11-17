"""The offline four-channel runner must honor external input and host pins."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from unit.test_rag_formal_retrieval_capture import _setup


SCRIPT = Path(__file__).resolve().parents[2] / "tools" / "rag" / "capture_frozen_retrieval.py"


def _load_cli():
    module_spec = importlib.util.spec_from_file_location("capture_frozen_retrieval_cli", SCRIPT)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    return module


def _json_file(path, payload):
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _inputs(tmp_path):
    spec, _gold, _release, handoffs, runtimes = _setup()
    release_path = tmp_path / "release.json"
    source_path = tmp_path / "sources.json"
    revocations_path = tmp_path / "revocations.json"
    for path in (release_path, source_path, revocations_path):
        _json_file(path, {})
    paths = {}
    for backend, runtime in runtimes.items():
        runtime.config.update(
            schema_version="sylph-tr.reviewed-card-runtime/1.1",
            layer1_query_strategy="A",
            release_path=str(release_path),
            source_ledger_path=str(source_path),
            expected_source_ledger_sha256="a" * 64,
            revocations_path=str(revocations_path),
            index_path=str(tmp_path / "index") if backend != "bm25" else None,
            model_cache_path=str(tmp_path / "model") if backend != "bm25" else None,
            expected_encoder_fingerprint_sha256="b" * 64 if backend != "bm25" else None)
        runtime.config_sha256 = canonical_sha256(runtime.config)
        runtime.close = lambda: None
        spec["host_config_sha256"][backend] = runtime.config_sha256
        paths[backend] = tmp_path / f"{backend}.json"
        _json_file(paths[backend], runtime.config)
    spec_path, handoffs_path = tmp_path / "spec.json", tmp_path / "handoffs.json"
    spec_sha = _json_file(spec_path, spec)
    handoffs_sha = _json_file(handoffs_path, handoffs)
    return spec_path, spec_sha, handoffs_path, handoffs_sha, paths, runtimes


def _args(tmp_path, inputs, *, handoffs_sha=None):
    spec_path, spec_sha, handoffs_path, expected_handoffs_sha, paths, _runtimes = inputs
    return [
        "--run-spec", str(spec_path), "--expected-run-spec-sha256", spec_sha,
        "--handoffs", str(handoffs_path),
        "--expected-handoffs-sha256", handoffs_sha or expected_handoffs_sha,
        "--bm25-host-config", str(paths["bm25"]),
        "--dense-host-config", str(paths["dense"]),
        "--rrf-host-config", str(paths["bm25_dense_rrf"]),
        "--repository-root", str(tmp_path),
        "--contexts", str(tmp_path / "contexts.json")]


def test_cli_collects_all_four_native_channels_without_replacing_output(tmp_path, monkeypatch):
    cli = _load_cli()
    inputs = _inputs(tmp_path)
    runtimes = inputs[-1]
    monkeypatch.setattr(cli, "load_reviewed_card_runtime",
                        lambda path, *, repository_root: runtimes[json.loads(path.read_text())["backend"]])
    args = _args(tmp_path, inputs)
    assert cli.main(args) == 0
    output = json.loads((tmp_path / "contexts.json").read_text(encoding="utf-8"))
    assert set(output) == {"q1"}
    assert set(output["q1"]) == {"no_rag", "bm25", "dense", "bm25_dense_rrf"}
    assert all("context" in row and row["latency_ms"] >= 0
               for row in output["q1"].values())
    assert cli.main(args) == 2


def test_cli_rejects_changed_handoff_file_before_loading_runtime(tmp_path, monkeypatch):
    cli = _load_cli()
    inputs = _inputs(tmp_path)
    monkeypatch.setattr(cli, "load_reviewed_card_runtime",
                        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("loaded")))
    assert cli.main(_args(tmp_path, inputs, handoffs_sha="0" * 64)) == 2
    assert not (tmp_path / "contexts.json").exists()


def test_cli_rejects_different_host_query_strategy_between_channels(tmp_path):
    cli = _load_cli()
    spec_path, _spec_sha, _handoffs, _handoffs_sha, paths, _runtimes = _inputs(tmp_path)
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    dense = json.loads(paths["dense"].read_text(encoding="utf-8"))
    dense["layer1_query_strategy"] = "B"
    _json_file(paths["dense"], dense)
    spec["host_config_sha256"]["dense"] = canonical_sha256(dense)
    with pytest.raises(ValueError, match="host task and budget"):
        cli._configs(paths, spec)


@pytest.mark.parametrize("different",[False,True])
def test_hierarchy_capture_configs_share_all_classification_and_routing_fields(tmp_path,different):
    from unit.test_knowledge_hierarchy_routing import config as routing_config
    cli=_load_cli()
    spec_path,_,_,_,paths,_=_inputs(tmp_path)
    spec=json.loads(spec_path.read_text(encoding="utf-8"))
    for backend,path in paths.items():
        value=json.loads(path.read_text(encoding="utf-8"))
        settings=routing_config()
        if different and backend=="dense":settings["per_layer_card_limit"]["K1"]=0
        value.update(schema_version="sylph-tr.reviewed-card-runtime/1.2",
            knowledge_hierarchy_path=str(tmp_path/"hierarchy.json"),expected_knowledge_hierarchy_sha256="c"*64,
            knowledge_hierarchy_revocations_path=str(tmp_path/"hierarchy-revocations.json"),
            knowledge_hierarchy_routing=settings,forbidden_source_ids=[])
        _json_file(path,value);spec["host_config_sha256"][backend]=canonical_sha256(value)
    if different:
        with pytest.raises(ValueError,match="host task and budget"):
            cli._configs(paths,spec)
    else:
        assert set(cli._configs(paths,spec))==set(paths)
