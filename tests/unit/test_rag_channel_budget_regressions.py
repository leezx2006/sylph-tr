"""Offline channel/resource, fusion and final GraphRAG policy regressions."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag import hybrid
from sylph_tr.rag.cross_protocol_graph import CrossProtocolGraphRag
from sylph_tr.rag.governance import KnowledgeGovernanceIndex
from sylph_tr.rag.property_templates import build_property_template_index, load_property_templates
from sylph_tr.rag.retriever import _tokens


ROOT = Path(__file__).resolve().parents[2]


def hit(identifier, text=None, *, model=None, source="test:public", context_type="code_example"):
    return {"chunk_id": identifier, "text": text or f"signature {identifier}",
            "source_path": f"public/{identifier}.spthy", "source_sha256": "a" * 64,
            "context_type": context_type, "title": identifier,
            "governance": {"document_id": f"model:{model or identifier}",
                           "source_repository": source}}


def template():
    return {"template_id": "synthetic", "name_en": "Lexical guardrail", "name_zh": "",
            "intent": "signature", "formula_shape": "", "required_actions": [],
            "parameter_contract": "", "generation_checklist": [], "anti_patterns": [],
            "fixtures": {"positive": {"path": "fixture.spthy"}}, "family": "A",
            "property_type": "authentication", "validation": {"status": "verified_pair"},
            "retrieval_tags": ["lexical_only_expansion"]}


@pytest.fixture
def retriever(monkeypatch):
    instance = hybrid.HybridTamarinRetriever.__new__(hybrid.HybridTamarinRetriever)
    instance._initialize_resource_lifecycle()
    instance.active = instance.templates = Path("synthetic-no-index")
    instance.corpus_hash = "f" * 64
    instance.vector = SimpleNamespace(search=Mock(return_value=[]))
    instance.neural = SimpleNamespace(search=Mock(return_value=[]))
    instance.governance = SimpleNamespace(corpus_hash="g" * 64, govern_hit=lambda row: dict(row))
    instance.model_level = SimpleNamespace(retrieve=Mock(return_value={"hits": []}))
    instance.obligation = SimpleNamespace(retrieve=Mock(return_value={"hits": [], "routed": []}))
    instance.graph = SimpleNamespace(expand=lambda **kwargs: {
        "hits": kwargs["hits"], "graph": {"graph_hash": "b" * 64}})
    instance._model_chunks = Mock(return_value=[])
    for name in ("retrieve_property_templates", "retrieve_chunks", "retrieve_models"):
        monkeypatch.setattr(hybrid, name, Mock(return_value=[]))
    return instance


def test_bm25_only_disables_engine_execution_and_vector_query_expansion(retriever, monkeypatch):
    for engine in (retriever.vector.search, retriever.neural.search, retriever.model_level.retrieve):
        engine.side_effect = AssertionError("disabled channel executed")
    monkeypatch.setattr(hybrid, "retrieve_property_templates", Mock(return_value=[template()]))
    monkeypatch.setattr(hybrid, "retrieve_chunks", Mock(return_value=[hit("structural")]))
    result = retriever.retrieve(query="signature", obligation_ids=[], channel_mode="bm25_only",
                                graph_enabled=False)
    assert result["hits"]
    assert "lexical_only_expansion" in result["query_expansion"]
    assert "lexical_only_expansion" in hybrid.retrieve_chunks.call_args.args[1]
    assert {name: result["channels"][name] for name in ("model_first", "semantic_vector", "neural_vector")} == {
        "model_first": 0, "semantic_vector": 0, "neural_vector": 0}
    retriever._model_chunks.assert_not_called()


def test_vector_only_does_not_execute_lexical_or_model_first_channels(retriever, monkeypatch):
    for name in ("retrieve_property_templates", "retrieve_chunks", "retrieve_models"):
        monkeypatch.setattr(hybrid, name, Mock(side_effect=AssertionError("disabled lexical channel")))
    retriever.model_level.retrieve.side_effect = AssertionError("disabled model-first channel")
    retriever.obligation.retrieve.side_effect = AssertionError("disabled obligation channel")
    result = retriever.retrieve(query="signature", obligation_ids=[], channel_mode="vector_only",
                                graph_enabled=False)
    assert result["enabled_channels"] == ["neural_vector", "semantic_vector"]
    assert result["query_expansion"] == ""
    assert retriever.vector.search.call_count == 2
    assert retriever.neural.search.call_count == 3


def test_disabled_model_first_is_absent_from_executed_channels(retriever):
    retriever.model_level.retrieve.side_effect = AssertionError("disabled model-first channel")
    result = retriever.retrieve(query="signature", obligation_ids=[], model_first_enabled=False)
    assert "model_first" not in result["enabled_channels"]
    assert result["model_first"]["enabled"] is False


def test_same_neural_candidate_from_model_and_chunk_receives_one_best_rank(retriever):
    shared, other = hit("shared"), hit("other")
    retriever.neural.search.side_effect = lambda _query, **kwargs: {
        "property_template": [], "model": [{"metadata": {"model_id": "synthetic"}}],
        "chunk": [{"metadata": shared, "vector_score": .75}],
    }[kwargs["document_types"][0]]
    retriever._model_chunks.return_value = [other, shared]
    result = retriever.retrieve(query="signature", obligation_ids=[], channel_mode="vector_only",
                                graph_enabled=False, source_diversity=False)
    selected = {row["chunk_id"]: row for row in result["hits"]}
    assert selected["shared"]["fusion"]["channels"] == {
        "neural_vector": {"rank": 1, "contribution": round(1.6 / 61, 8)}}
    assert selected["shared"]["score"] == round(1.6 / 61, 8)
    assert all(row["score"] == round(sum(c["contribution"] for c in row["fusion"]["channels"].values()), 8)
               for row in result["hits"])


def actual_graph(retriever, graph_candidates):
    """Exercise real expand, rerank, fusion and graph evidence construction."""
    graph = CrossProtocolGraphRag.__new__(CrossProtocolGraphRag)
    documents = {row["governance"]["document_id"]: row for row in graph_candidates}
    graph.governance = SimpleNamespace(
        govern_hit=lambda row: dict(row), by_id=documents,
        document_for_hit=lambda row: {"document_id": row["governance"]["document_id"]},
    )
    graph.max_expansion_hits = 8
    graph.stats = lambda: {"graph_hash": "b" * 64, "authority": "retrieval_ranking_and_context_expansion_only"}
    graph._representative_chunk = lambda document, _query_tokens: dict(document)
    paths = [{"selected_document": identifier, "score": 1.0 - i * .01,
              "path_content_sha256": str(i) * 64} for i, identifier in enumerate(documents)]
    graph.query_paths = lambda **kwargs: {"paths": paths, "traversed_path_count": len(paths),
                                        "graph_query": {"query": kwargs["query"]}, "expanded_nodes": len(paths)}
    retriever.graph = graph
    return graph


def test_actual_graph_expansion_is_followed_by_budget_dedup_and_caps(retriever):
    retriever.model_level.retrieve.return_value = {"hits": [
        hit("seed", "seed signature"),
        *[hit(f"base{i}", f"base signature {i}", source=f"base:{i}",
              model="same-base-model" if i < 2 else None) for i in range(7)],
    ]}
    actual_graph(retriever, [
        hit("oversized", "oversized " * 100, source="graph:large"),
        hit("graph-a", "shared graph content", model="graph-model", source="graph:public"),
        hit("duplicate", "shared graph content", source="graph:other"),
    ])
    result = retriever.retrieve(query="signature", obligation_ids=[], max_total_hits=6,
                                max_chunks_per_model=1, context_token_budget=11)
    assert len(result["hits"]) <= 6
    identifiers = {row["chunk_id"] for row in result["hits"]}
    assert "graph-a" in identifiers
    assert not {"oversized", "base1", "duplicate"} & identifiers
    assert result["context_policy"]["estimated_context_tokens"] == sum(
        max(1, len(_tokens(row["text"]))) for row in result["hits"])
    assert result["context_policy"]["estimated_context_tokens"] <= 11
    assert result["governance"]["context_rejections"]["token_budget"] > 0
    assert result["governance"]["context_rejections"]["model_chunk_cap"] > 0
    assert result["governance"]["context_rejections"]["semantic_duplicate"] > 0
    assert result["selected_graph_documents"] == ["model:graph-model"]
    assert result["graph"]["expansion_count"] == 1
    assert result["graph"]["candidate_expansion_count"] == 3
    assert result["graph_context_hash"] == canonical_sha256([{
        "chunk_id": row.get("chunk_id"), "source_sha256": row.get("source_sha256"),
        "graph_contribution": row.get("graph_rerank_contribution"),
        "path_hashes": [path.get("path_content_sha256") for path in row.get("graph_paths", [])],
    } for row in result["hits"]])
    assert all(row["score"] == round(sum(c["contribution"] for c in row["fusion"]["channels"].values()), 8)
               for row in result["hits"])


def test_actual_graph_expansion_obeys_source_diversity(retriever):
    retriever.model_level.retrieve.return_value = {"hits": [
        hit("seed", source="seed:repo"),
        *[hit(f"base{i}", source=f"base:{i}") for i in range(7)],
    ]}
    actual_graph(retriever, [hit(f"graph{i}", source="graph:single") for i in range(6)])
    result = retriever.retrieve(query="signature", obligation_ids=[], max_total_hits=8)
    sources = Counter(row["governance"]["source_repository"] for row in result["hits"])
    assert sources["graph:single"] == 3
    assert result["governance"]["context_rejections"]["source_diversity"] > 0


@pytest.mark.parametrize("limit,budget", [(1, 100), (0, 100), (5, 1), (5, 0)])
def test_final_policy_respects_small_limits_without_hidden_minima(retriever, limit, budget):
    retriever.model_level.retrieve.return_value = {"hits": [hit("one"), hit("two")]}
    result = retriever.retrieve(query="signature", obligation_ids=[], max_total_hits=limit,
                                context_token_budget=budget)
    assert len(result["hits"]) <= limit
    assert result["context_policy"]["estimated_context_tokens"] <= budget


def test_real_distributed_bm25_and_graph_need_no_vector_resources(retriever, monkeypatch, tmp_path):
    """Real frozen SQLite corpora + governance + graph, with no neural engine."""
    retriever.active = ROOT / "knowledge_base/active"
    retriever.templates = tmp_path
    build_property_template_index(load_property_templates(ROOT / "knowledge_base/security_property_templates/templates.jsonl"),
                                  tmp_path / "property_templates.sqlite3")
    retriever.governance = KnowledgeGovernanceIndex(ROOT / "knowledge_base/governance")
    retriever.graph = CrossProtocolGraphRag(
        ROOT / "knowledge_base/governance/cross_protocol_graph.sqlite3",
        ROOT / "knowledge_base/governance/cross_protocol_graph_manifest.json",
        retriever.active / "tamarin_rag.sqlite3", retriever.governance)
    for name, function in (("retrieve_chunks", __import__("sylph_tr.rag.paper_aligned", fromlist=["retrieve"]).retrieve),
                           ("retrieve_models", __import__("sylph_tr.rag.model_catalog", fromlist=["retrieve_models"]).retrieve_models),
                           ("retrieve_property_templates", __import__("sylph_tr.rag.property_templates", fromlist=["retrieve_property_templates"]).retrieve_property_templates)):
        monkeypatch.setattr(hybrid, name, function)
    retriever._vector_index = Mock(side_effect=AssertionError("disabled semantic resource"))
    retriever._neural_index = Mock(side_effect=AssertionError("disabled neural resource"))
    result = retriever.retrieve(query="WireGuard authenticated key exchange forward secrecy replay protection",
                                obligation_ids=[], channel_mode="bm25_only", max_total_hits=5,
                                max_chunks_per_model=1, context_token_budget=500)
    assert result["hits"]
    assert result["channels"]["structural_chunk_bm25"] > 0
    assert result["graph"]["path_count"] > 0
    assert all(row["governance"]["license_verified"] for row in result["hits"])
    assert len(result["hits"]) <= 5
    assert sum(row["estimated_tokens"] for row in result["hits"]) <= 500
    counts = Counter(row["governance"]["document_id"] for row in result["hits"] if row["context_type"] != "property_template")
    assert max(counts.values(), default=0) <= 1


def test_constructor_does_not_require_or_initialize_disabled_vector_artifacts(monkeypatch, tmp_path):
    active, templates, governance = (tmp_path / "knowledge_base" / name
                                     for name in ("active", "security_property_templates", "governance"))
    for directory in (active, templates, governance):
        directory.mkdir(parents=True)
    for path, statement in ((active / "tamarin_rag.sqlite3", "CREATE TABLE chunks(source_path TEXT)"),
                            (active / "model_catalog.sqlite3", "CREATE TABLE models(model_id TEXT)"),
                            (templates / "property_templates.sqlite3", "CREATE TABLE templates(template_id TEXT)")):
        with sqlite3.connect(path) as connection:
            connection.execute(statement)
    for name in ("manifest.json", "documents.jsonl", "model_level.sqlite3", "model_level_manifest.json",
                 "cross_protocol_graph.sqlite3", "cross_protocol_graph_manifest.json"):
        (governance / name).touch()
    monkeypatch.setattr(hybrid, "KnowledgeGovernanceIndex", lambda _path: SimpleNamespace(corpus_hash="g" * 64))
    monkeypatch.setattr(hybrid, "ModelLevelIndex", lambda _root: SimpleNamespace())
    monkeypatch.setattr(hybrid, "CrossProtocolGraphRag", lambda *args: SimpleNamespace())
    monkeypatch.setattr(hybrid, "SemanticVectorIndex", Mock(side_effect=AssertionError("semantic initialized")))
    monkeypatch.setattr(hybrid, "NeuralVectorStore", Mock(side_effect=AssertionError("neural initialized")))
    monkeypatch.setenv("SYLPH_TR_VECTOR_STORE_ROOT", "missing-local-store")
    instance = hybrid.HybridTamarinRetriever(tmp_path, SimpleNamespace(corpus_hash="o" * 64))
    assert instance.vector is None and instance.neural is None
    assert instance.neural_root == tmp_path / "missing-local-store"
    with pytest.raises(FileNotFoundError, match="semantic_vector"):
        instance._vector_index()
    with pytest.raises(FileNotFoundError, match="neural_vector"):
        instance._neural_index()
    instance.close()


@pytest.fixture
def rebuilt_store(tmp_path):
    repository, store = tmp_path / "repo", tmp_path / "local-store"
    reference_dir = repository / "knowledge_base/vector_store"
    reference_dir.mkdir(parents=True)
    store.mkdir()
    source_hashes = {}
    for field, relative in {
        "chunks_jsonl": "active/chunks.jsonl", "models_jsonl": "active/models.jsonl",
        "templates_jsonl": "security_property_templates/templates.jsonl",
    }.items():
        path = repository / "knowledge_base" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"")
        source_hashes[field] = hashlib.sha256(path.read_bytes()).hexdigest()
    manifest = {field: "same-contract" for field in (
        "schema_version", "embedding_model", "embedding_runtime_model", "embedding_model_source",
        "fastembed_version", "pooling", "model_file_sha256", "dimensions", "normalized_l2",
        "document_count", "document_types", "access_policy")}
    manifest["source_sha256"] = source_hashes
    manifest["document_count"], manifest["document_types"] = 0, {}
    manifest["artifacts_sha256"] = {}
    for name in ("vectors.faiss", "metadata.sqlite3"):
        (store / name).write_bytes(("new-local-" + name).encode())
        if name == "metadata.sqlite3":
            (store / name).unlink()
            with sqlite3.connect(store / name) as connection:
                connection.execute("CREATE TABLE documents (vector_id INTEGER, doc_id TEXT, document_type TEXT, "
                    "source_path TEXT, source_sha256 TEXT, title TEXT, kind TEXT, trusted INTEGER, "
                    "capabilities_json TEXT, property_families_json TEXT, metadata_json TEXT)")
        manifest["artifacts_sha256"][name] = hashlib.sha256((store / name).read_bytes()).hexdigest()
    (store / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    reference = {**manifest, "artifacts_sha256": {"vectors.faiss": "a" * 64, "metadata.sqlite3": "b" * 64}}
    (reference_dir / "manifest.json").write_text(json.dumps(reference), encoding="utf-8")
    return repository, store


def test_explicit_rebuild_keeps_frozen_manifest_and_checks_new_hashes(rebuilt_store):
    repository, store = rebuilt_store
    frozen = repository / "knowledge_base/vector_store/manifest.json"
    original = frozen.read_bytes()
    hybrid._validate_local_neural_store(repository, store)
    assert frozen.read_bytes() == original


@pytest.mark.parametrize("field", ["source_sha256", "document_count", "access_policy", "pooling", "model_file_sha256"])
def test_local_rebuild_rejects_changed_source_or_encoder_contract(rebuilt_store, field):
    repository, store = rebuilt_store
    path = store / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest[field] = "changed"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="contract mismatch"):
        hybrid._validate_local_neural_store(repository, store)


@pytest.mark.parametrize("relative", ["vectors.faiss", "metadata.sqlite3", "source"])
def test_local_rebuild_rejects_modified_files(rebuilt_store, relative):
    repository, store = rebuilt_store
    path = repository / "knowledge_base/active/chunks.jsonl" if relative == "source" else store / relative
    path.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="hash mismatch"):
        hybrid._validate_local_neural_store(repository, store)


def test_local_rebuild_requires_both_artifact_hashes(rebuilt_store):
    repository, store = rebuilt_store
    path = store / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    del manifest["artifacts_sha256"]["metadata.sqlite3"]
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="metadata.sqlite3"):
        hybrid._validate_local_neural_store(repository, store)


@pytest.mark.parametrize("tamper", [False, True])
def test_local_store_is_validated_before_loading_encoder(rebuilt_store, monkeypatch, tamper):
    from sylph_tr.rag import neural_vector
    # This test owns a fake encoder, so its dependency availability is fake too.
    # Real missing-dependency behavior remains a separate runtime boundary.
    monkeypatch.setattr(neural_vector, "require_neural_dependencies", lambda: None)
    repository, store = rebuilt_store
    instance = hybrid.HybridTamarinRetriever.__new__(hybrid.HybridTamarinRetriever)
    instance.root, instance.neural_root = repository, store
    instance.neural = None
    instance._resource_lock = threading.RLock()
    constructor = Mock(return_value=object())
    monkeypatch.setattr(hybrid, "NeuralVectorStore", constructor)
    if tamper:
        (store / "metadata.sqlite3").write_bytes(b"changed")
        with pytest.raises(ValueError, match="metadata.sqlite3"):
            instance._neural_index()
        constructor.assert_not_called()
        assert instance.neural is None
    else:
        assert instance._neural_index() is constructor.return_value
        assert instance._neural_index() is constructor.return_value
        constructor.assert_called_once()


@pytest.mark.parametrize("mutation", ["metadata", "source_sha256", "trust", "identity", "extra", "missing"])
def test_rehashed_local_metadata_cannot_override_fixed_source(rebuilt_store, mutation):
    from sylph_tr.rag.neural_vector import _document_rows
    repository, store = rebuilt_store
    source = repository / "knowledge_base/security_property_templates/templates.jsonl"
    template = {"template_id": "demo", "name_en": "Demo", "family": "A",
                "fixtures": {"positive": {"path": "demo.spthy"}}, "validation": {"status": "verified_pair"}}
    source.write_text(json.dumps(template) + "\n", encoding="utf-8")
    expected = next(iter(_document_rows(repository / "knowledge_base/active/chunks.jsonl",
        repository / "knowledge_base/active/models.jsonl", source)))
    row = (0, expected["doc_id"], expected["document_type"], expected["source_path"], expected["source_sha256"],
        expected["title"], expected["kind"], int(expected["trusted"]), json.dumps(expected["capabilities"]),
        json.dumps(expected["property_families"]), json.dumps(expected["metadata"]))
    with sqlite3.connect(store / "metadata.sqlite3") as connection:
        connection.execute("INSERT INTO documents VALUES (?,?,?,?,?,?,?,?,?,?,?)", row)
    for manifest_path in (store / "manifest.json", repository / "knowledge_base/vector_store/manifest.json"):
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["source_sha256"]["templates_jsonl"] = hashlib.sha256(source.read_bytes()).hexdigest()
        manifest.update(document_count=1, document_types={"property_template": 1})
        manifest["artifacts_sha256"]["metadata.sqlite3"] = hashlib.sha256((store / "metadata.sqlite3").read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    hybrid._validate_local_neural_store(repository, store)
    with sqlite3.connect(store / "metadata.sqlite3") as connection:
        if mutation == "metadata":
            connection.execute("UPDATE documents SET metadata_json=?", (json.dumps({**template, "intent": "injected"}),))
        elif mutation == "source_sha256":
            connection.execute("UPDATE documents SET source_sha256=?", ("f" * 64,))
        elif mutation == "trust":
            connection.execute("UPDATE documents SET trusted=0")
        elif mutation == "identity":
            connection.execute("UPDATE documents SET doc_id='template:other'")
        elif mutation == "extra":
            connection.execute("INSERT INTO documents SELECT 1,'template:extra',document_type,source_path,"
                "source_sha256,title,kind,trusted,capabilities_json,property_families_json,metadata_json FROM documents")
        else:
            connection.execute("DELETE FROM documents")
    path = store / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["artifacts_sha256"]["metadata.sqlite3"] = hashlib.sha256((store / "metadata.sqlite3").read_bytes()).hexdigest()
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="metadata"):
        hybrid._validate_local_neural_store(repository, store)
