from __future__ import annotations

import json
import hashlib
from pathlib import Path

import pytest

from sylph_tr.rag.reviewed_card_runtime import CONFIG_SCHEMA, load_reviewed_card_runtime
from unit._rag_frozen_acceptance_fixture import write_frozen_retrieval_evidence


ROOT = Path(__file__).resolve().parents[2]


def _config(tmp_path: Path):
    from sylph_tr.hashing import canonical_sha256
    ledger = json.loads((ROOT / "knowledge_base/rag_sources/source_ledger.json").read_text(encoding="utf-8"))
    return {"schema_version": CONFIG_SCHEMA, "backend": "bm25",
        "release_path": str(ROOT / "knowledge_base/rag_cards/development/initial-10.json"),
        "expected_release_sha256": "a" * 64,
        "source_ledger_path": str(ROOT / "knowledge_base/rag_sources/source_ledger.json"),
        "expected_source_ledger_sha256": canonical_sha256(ledger),
        "revocations_path": str(ROOT / "knowledge_base/reviewed_cards/revocations.json"),
        "index_path": None, "expected_index_manifest_sha256": None,
        "model_cache_path": None, "expected_encoder_fingerprint_sha256": None,
        "layer1_query_strategy": "A", "layer1_query_revision": "1.8",
        "query_analysis_revision": "1.1",
        "document_analysis_revision": "1.2", "candidate_limit": 20,
        "delivery_token_budget": 2048, "min_dense_score": 0.4,
        "fallback": "error"}


def _acceptance_for_config(tmp_path: Path, config: dict) -> Path:
    ledger = json.loads(Path(config["source_ledger_path"]).read_text(encoding="utf-8"))
    gates = ("independent_claim_review", "frozen_gold_retrieval",
             "actual_end_to_end", "source_provenance", "isolation_and_revocation")
    evidence = {}
    for gate in gates:
        path = (write_frozen_retrieval_evidence(tmp_path / "frozen", config)
                if gate == "frozen_gold_retrieval" else tmp_path / f"{gate}.json")
        if gate == "source_provenance":
            content = {"schema_version": "sylph-tr.rag-source-rights-review/1.0",
                       "source_ledger_sha256": config["expected_source_ledger_sha256"],
                       "use_scope": "local_sylph_tr_rag_runtime",
                       "author_id": "synthetic-author", "reviewer_id": "synthetic-reviewer",
                       "sources": [
                           {"source_id": source["source_id"],
                            "raw_sha256": source["raw_sha256"],
                            "license": source["license"],
                            "redistribution": source["redistribution"],
                            "decision": "accepted_for_local_runtime",
                            "basis_url": source["url"],
                            "notice_locator": "Synthetic fixture",
                            "review_notes": "Synthetic fixture; no actual rights decision."}
                           for source in ledger["sources"]]}
        elif gate != "frozen_gold_retrieval":
            content = {"synthetic_test_evidence": gate}
        if gate != "frozen_gold_retrieval":
            path.write_text(json.dumps(content), encoding="utf-8")
        evidence[gate] = {"path": str(path),
                          "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    acceptance = {"schema_version": "sylph-tr.rag-release-acceptance/1.0",
                  "release_sha256": config["expected_release_sha256"],
                  "source_ledger_sha256": config["expected_source_ledger_sha256"],
                  "index_manifest_sha256": None,
                  "encoder_fingerprint_sha256": None,
                  "gates": {gate: "passed" for gate in gates}, "evidence": evidence}
    path = tmp_path / "acceptance.json"
    path.write_text(json.dumps(acceptance), encoding="utf-8")
    return path


def test_service_runtime_revalidates_pinned_acceptance_file(tmp_path: Path, monkeypatch) -> None:
    from types import SimpleNamespace
    from sylph_tr.rag import reviewed_card_runtime as module

    config = _config(tmp_path)
    config_path = tmp_path / "host.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    acceptance_path = _acceptance_for_config(tmp_path, config)
    snapshot = SimpleNamespace(catalog={"documents": []})
    monkeypatch.setattr(module, "load_card_snapshot", lambda **kwargs: snapshot)
    monkeypatch.setattr(
        "sylph_tr.rag.actual_end_to_end_acceptance.validate_actual_end_to_end",
        lambda path, config: {"synthetic_service_test_only": True},
    )
    runtime = module.load_reviewed_card_runtime(
        config_path, repository_root=ROOT, acceptance_path=acceptance_path)
    runtime.revalidate()
    acceptance = json.loads(acceptance_path.read_text(encoding="utf-8"))
    acceptance["gates"]["source_provenance"] = "pending"
    acceptance_path.write_text(json.dumps(acceptance), encoding="utf-8")
    with pytest.raises(ValueError, match="acceptance"):
        runtime.revalidate()


def test_api_host_refuses_reviewed_runtime_without_acceptance_path(tmp_path: Path, monkeypatch) -> None:
    import sys
    from sylph_tr.benchmark import server as api

    monkeypatch.setenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", str(tmp_path / "host.json"))
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", raising=False)
    monkeypatch.setenv("SYLPH_TR_ENV_FILE", "")
    monkeypatch.setattr(api, "load_reviewed_card_runtime",
                        lambda *args, **kwargs: pytest.fail("runtime loaded without acceptance"))
    with pytest.raises(ValueError, match="acceptance"):
        api.BenchmarkApiRuntime(repository_root=tmp_path,
            cases_path=tmp_path / "unused", artifacts_root=tmp_path / "artifacts",
            tamarin=sys.executable, console_token="test-only",
            host_task_registry={"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}},
            benchmark_rag_manifest={})


@pytest.mark.parametrize("config_name", ["relative-host.json", "~/relative-host.json"])
def test_api_host_refuses_relative_reviewed_config_path(
    tmp_path: Path, monkeypatch, config_name: str,
) -> None:
    import sys
    from sylph_tr.benchmark import server as api

    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    monkeypatch.setenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", config_name)
    monkeypatch.setenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", str(tmp_path / "acceptance.json"))
    monkeypatch.setenv("SYLPH_TR_ENV_FILE", "")
    monkeypatch.setattr(api, "load_reviewed_card_runtime",
                        lambda *args, **kwargs: pytest.fail("relative host config reached the loader"))
    with pytest.raises(ValueError, match="absolute"):
        api.BenchmarkApiRuntime(repository_root=tmp_path,
            cases_path=tmp_path / "unused", artifacts_root=tmp_path / "artifacts",
            tamarin=sys.executable, console_token="test-only",
            host_task_registry={"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}},
            benchmark_rag_manifest={})


def test_api_host_refuses_tilde_acceptance_path(tmp_path: Path, monkeypatch) -> None:
    import sys
    from sylph_tr.benchmark import server as api

    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    monkeypatch.setenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", str(tmp_path / "host.json"))
    monkeypatch.setenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", "~/acceptance.json")
    monkeypatch.setenv("SYLPH_TR_ENV_FILE", "")
    monkeypatch.setattr(api, "load_reviewed_card_runtime",
                        lambda *args, **kwargs: pytest.fail("tilde acceptance reached the loader"))
    with pytest.raises(ValueError, match="absolute"):
        api.BenchmarkApiRuntime(repository_root=tmp_path,
            cases_path=tmp_path / "unused", artifacts_root=tmp_path / "artifacts",
            tamarin=sys.executable, console_token="test-only",
            host_task_registry={"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}},
            benchmark_rag_manifest={})


def test_reviewed_runtime_refuses_tilde_acceptance_path(tmp_path: Path) -> None:
    config_path = tmp_path / "host.json"
    config_path.write_text(json.dumps(_config(tmp_path)), encoding="utf-8")
    with pytest.raises(ValueError, match="absolute"):
        load_reviewed_card_runtime(config_path, repository_root=ROOT,
                                   acceptance_path=Path("~/acceptance.json"))


@pytest.mark.parametrize("config_name", ["host.json", "~/host.json"])
def test_reviewed_runtime_refuses_relative_config_file(
    tmp_path: Path, monkeypatch, config_name: str,
) -> None:
    config_path = tmp_path / "host.json"
    config_path.write_text(json.dumps(_config(tmp_path)), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sylph_tr.rag.reviewed_card_runtime.load_card_snapshot",
        lambda **kwargs: pytest.fail("relative config file reached release loading"),
    )
    with pytest.raises(ValueError, match="absolute"):
        load_reviewed_card_runtime(Path(config_name), repository_root=ROOT)


@pytest.mark.parametrize("field", ["release_path", "source_ledger_path", "revocations_path"])
@pytest.mark.parametrize("path_value", ["relative-material.json", "~/relative-material.json"])
def test_reviewed_runtime_refuses_relative_material_path(
    tmp_path: Path, monkeypatch, field: str, path_value: str,
) -> None:
    config = _config(tmp_path)
    config[field] = path_value
    config_path = tmp_path / "host.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    monkeypatch.setattr(
        "sylph_tr.rag.reviewed_card_runtime.load_card_snapshot",
        lambda **kwargs: pytest.fail("relative release material reached loading"),
    )
    with pytest.raises(ValueError, match="absolute"):
        load_reviewed_card_runtime(config_path, repository_root=ROOT)


def test_runtime_rejects_development_catalog_as_formal_release(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    path.write_text(json.dumps(_config(tmp_path)), encoding="utf-8")
    with pytest.raises(ValueError, match="release.schema"):
        load_reviewed_card_runtime(path, repository_root=ROOT)


def test_new_formal_card_index_requires_per_claim_review_release_v2(tmp_path: Path) -> None:
    from unit.test_reviewed_public_release import candidate
    from sylph_tr.rag.card_index_admission import load_card_snapshot

    release = candidate()
    path = tmp_path / "legacy-reviewed-v1.json"
    path.write_text(json.dumps(release), encoding="utf-8")
    with pytest.raises(ValueError, match="claim|2.0"):
        load_card_snapshot(namespace="formal", repository_root=ROOT,
            source_ledger=ROOT / "knowledge_base/rag_sources/source_ledger.json",
            release_path=path, expected_release_sha256=release["release_sha256"],
            expected_source_ledger_sha256=_config(tmp_path)["expected_source_ledger_sha256"])


def test_bm25_config_rejects_vector_dependency_before_loading(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config["model_cache_path"] = str(tmp_path / "cache")
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(ValueError, match="BM25-only"):
        load_reviewed_card_runtime(path, repository_root=ROOT)


def test_runtime_revalidation_rejects_post_start_host_config_switch(tmp_path: Path, monkeypatch) -> None:
    from types import SimpleNamespace
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.rag import reviewed_card_runtime as module

    config = _config(tmp_path)
    path = tmp_path / "active.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    snapshot = SimpleNamespace(catalog={"documents": []})
    monkeypatch.setattr(module, "load_card_snapshot", lambda **kwargs: snapshot)
    runtime = module.ReviewedCardRuntime(config, ROOT, snapshot, None, None,
        path, canonical_sha256(config))
    runtime.revalidate()
    config["candidate_limit"] = 9
    path.write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(ValueError, match="host config changed"):
        runtime.revalidate()


@pytest.mark.parametrize("change", ["unknown", "negative_budget", "invalid_revision"])
def test_runtime_rejects_invalid_host_configuration(tmp_path: Path, change: str) -> None:
    config = _config(tmp_path)
    if change == "unknown":
        config["client_reviewed"] = True
    elif change == "negative_budget":
        config["delivery_token_budget"] = -1
    else:
        config["layer1_query_revision"] = "9.9"
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(ValueError, match="config schema|candidate|revision"):
        load_reviewed_card_runtime(path, repository_root=ROOT)


def test_api_host_loads_reviewed_release_as_its_public_catalog(tmp_path: Path, monkeypatch) -> None:
    import sys
    from sylph_tr.benchmark import server as api

    class Release:
        manifest = {"schema_version": "fixture-policy"}

    class Snapshot:
        release = Release()
        documents = [{"document_id": "reviewed-fixture"}]

    class Loaded:
        snapshot = Snapshot()
        backend = "bm25"
        config = {"layer1_query_revision": "1.8", "query_analysis_revision": "1.1",
                  "document_analysis_revision": "1.2", "candidate_limit": 8,
                  "delivery_token_budget": 4096, "min_dense_score": 0.4}
        query_engine = None
        closed = False

        def close(self):
            self.closed = True

    loaded = Loaded()
    passed = {}
    def load_runtime(path, **kwargs):
        passed.update(kwargs)
        return loaded
    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    monkeypatch.setattr(api, "load_reviewed_card_runtime", load_runtime)
    monkeypatch.setenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", str(tmp_path / "host.json"))
    monkeypatch.setenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", str(tmp_path / "acceptance.json"))
    monkeypatch.setenv("SYLPH_TR_ENV_FILE", "")
    root = tmp_path / "repo"
    root.mkdir()
    runtime = api.BenchmarkApiRuntime(repository_root=root,
        cases_path=tmp_path / "unused", artifacts_root=tmp_path / "artifacts",
        tamarin=sys.executable, console_token="test-only",
        host_task_registry={"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}},
        benchmark_rag_manifest={})
    try:
        assert runtime.trusted_public_rag_catalog == loaded.snapshot.documents
        assert runtime.public_rag_manifest == loaded.snapshot.release.manifest
        assert runtime._reviewed_card_runtime is loaded
        assert passed["acceptance_path"] == tmp_path / "acceptance.json"
    finally:
        runtime.close()
    assert loaded.closed


def test_workflow_retrieval_uses_host_reviewed_backend_and_revalidates_each_phase() -> None:
    from types import SimpleNamespace
    from sylph_tr.runtime.workflow.runtime_retrieval import _build_workflow_retrieval

    seen = []
    class Loaded:
        backend = "bm25_dense_rrf"
        query_engine = object()
        config = {"layer1_query_revision": "1.8", "query_analysis_revision": "1.1",
                  "document_analysis_revision": "1.2", "candidate_limit": 12,
                  "delivery_token_budget": 4096, "min_dense_score": 0.46,
                  "expected_release_sha256": "a" * 64,
                  "expected_source_ledger_sha256": "b" * 64}
        def revalidate(self):
            seen.append("revalidated")
    loaded = Loaded()
    host = SimpleNamespace(_rag_policy=lambda job: None,
        _reviewed_card_runtime=loaded, trusted_public_rag_catalog=[{"document_id": "x"}],
        _retrieval_search_audit={}, _retrieval_packets={}, _retrieval_search_handles={})
    job = SimpleNamespace(workflow_id="fixture", benchmark_mode=False, document_contract=None,
                          text_rag_enabled=True, layer1_output=None)
    captured = {}
    def prepare(**kwargs):
        captured.update(kwargs)
        return {"binding": {}, "retrieval": {"fixture": True}}
    from sylph_tr.hashing import canonical_sha256
    ports = SimpleNamespace(prepare_retrieval_search_context=prepare,
                            canonical_sha256=canonical_sha256)
    packet = _build_workflow_retrieval(host, job, phase="repair", _ports=ports,
                                      natural_language="nonce replay")
    assert packet == {"fixture": True}
    assert seen == ["revalidated"]
    assert captured["ranking_mode"] == "bm25_dense_rrf"
    assert captured["card_query_engine"] is loaded.query_engine
    assert captured["document_analysis_revision"] == "1.2"
    assert captured["dense_candidate_limit"] == 12
    context = host._retrieval_search_audit["fixture"][0]
    assert context["binding"]["reviewed_card_release_sha256"] == "a" * 64
    assert context["binding"]["reviewed_card_source_ledger_sha256"] == "b" * 64
    assert context["binding"]["reviewed_card_config_sha256"] == canonical_sha256(loaded.config)
    assert context["context_sha256"] == canonical_sha256({
        key: value for key, value in context.items() if key != "context_sha256"})


def test_reused_context_rechecks_reviewed_release_and_host_config() -> None:
    from types import SimpleNamespace
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.runtime.workflow.runtime_retrieval import _workflow_retrieval_context

    validations = []
    class Loaded:
        config = {"expected_release_sha256": "a" * 64,
                  "expected_source_ledger_sha256": "b" * 64}
        revoked = False
        def revalidate(self):
            validations.append("release")
            if self.revoked:
                raise ValueError("reviewed release is revoked")
    loaded = Loaded()
    packet = {"fixture": True}
    context = {"binding": {"reviewed_card_release_sha256": "a" * 64,
                           "reviewed_card_source_ledger_sha256": "b" * 64,
                           "reviewed_card_config_sha256": canonical_sha256(loaded.config)},
               "retrieval": packet}
    host = SimpleNamespace(_reviewed_card_runtime=loaded,
        _retrieval_search_handles={"fixture": {id(packet): (packet, context)}},
        _rag_policy=lambda job: None)
    job = SimpleNamespace(workflow_id="fixture", layer1_output=None,
                          text_rag_enabled=True)
    ports = SimpleNamespace(validate_retrieval_search_context=lambda *a, **k:
                            validations.append("context"), canonical_sha256=canonical_sha256)
    assert _workflow_retrieval_context(host, job, packet, _ports=ports) == context
    assert validations == ["release", "context"]
    loaded.config["expected_release_sha256"] = "c" * 64
    with pytest.raises(ValueError, match="reviewed card.*binding"):
        _workflow_retrieval_context(host, job, packet, _ports=ports)
    loaded.config["expected_release_sha256"] = "a" * 64
    loaded.revoked = True
    with pytest.raises(ValueError, match="revoked"):
        _workflow_retrieval_context(host, job, packet, _ports=ports)
    assert validations.count("context") == 1


def test_explicit_bm25_fallback_records_overlong_dense_query_failure() -> None:
    from copy import deepcopy
    from types import SimpleNamespace
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.rag.card_query import CardQueryTooLong
    from sylph_tr.runtime.workflow.runtime_retrieval import _build_workflow_retrieval

    calls = []
    class Loaded:
        backend = "dense"
        query_engine = object()
        config = {"layer1_query_revision": "1.8", "query_analysis_revision": "1.1",
                  "document_analysis_revision": "1.2", "candidate_limit": 12,
                  "delivery_token_budget": 4096, "min_dense_score": 0.46,
                  "fallback": "bm25_explicit", "expected_release_sha256": "a" * 64,
                  "expected_source_ledger_sha256": "b" * 64}
        def revalidate(self):
            pass
    host = SimpleNamespace(_rag_policy=lambda job: None,
        _reviewed_card_runtime=Loaded(), trusted_public_rag_catalog=[{"document_id": "x"}],
        _retrieval_search_audit={}, _retrieval_packets={}, _retrieval_search_handles={})
    job = SimpleNamespace(workflow_id="fixture", benchmark_mode=False, document_contract=None,
                          text_rag_enabled=True, layer1_output=None)
    def prepare(**kwargs):
        calls.append(deepcopy({k: v for k, v in kwargs.items() if k != "card_query_engine"}))
        if kwargs["ranking_mode"] == "dense":
            raise CardQueryTooLong("card query exceeds the encoder token limit")
        return {"binding": {"phase": "retry"}, "retrieval": {"fixture": True}}
    ports = SimpleNamespace(prepare_retrieval_search_context=prepare,
                            canonical_sha256=canonical_sha256)
    packet = _build_workflow_retrieval(host, job, phase="retry", _ports=ports,
                                      natural_language="very long query")
    assert packet == {"fixture": True}
    assert [call["ranking_mode"] for call in calls] == ["dense", "bm25_rrf"]
    context = host._retrieval_search_audit["fixture"][0]
    assert context["binding"]["dense_fallback"]["reason"] == "query_token_limit"
    assert context["binding"]["reviewed_card_release_sha256"] == "a" * 64
    assert context["context_sha256"] == canonical_sha256({k: v for k, v in context.items() if k != "context_sha256"})
