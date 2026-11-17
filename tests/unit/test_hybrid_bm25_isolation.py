"""Pure lexical ablation must remain usable without vector backends."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from sylph_tr.rag import hybrid


def test_bm25_only_never_queries_vector_or_model_first(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("disabled channel was invoked")

    retriever = object.__new__(hybrid.HybridTamarinRetriever)
    retriever.active = retriever.templates = Path("test-only")
    retriever.corpus_hash = "f" * 64
    retriever.vector = SimpleNamespace(search=forbidden)
    retriever.neural = SimpleNamespace(search=forbidden)
    retriever.model_level = SimpleNamespace(retrieve=forbidden)
    retriever.governance = SimpleNamespace(corpus_hash="g" * 64, govern_hit=lambda hit: dict(hit))
    retriever.obligation = SimpleNamespace(retrieve=lambda **kwargs: {"hits": [], "routed": []})
    retriever.graph = SimpleNamespace(expand=lambda **kwargs: {
        "hits": kwargs["hits"], "graph": {"graph_hash": "b" * 64, "enabled": False}})
    retriever._model_chunks = forbidden
    queries = []

    def chunks(path, query, **kwargs):
        queries.append(query)
        return [{"chunk_id": "lexical", "source_path": "fixture.spthy", "source_sha256": "a" * 64,
                 "kind": "rule", "title": "lexical", "text": "lexical fixture"}]

    monkeypatch.setattr(hybrid, "retrieve_property_templates", lambda *args, **kwargs: [])
    monkeypatch.setattr(hybrid, "retrieve_models", lambda *args, **kwargs: [])
    monkeypatch.setattr(hybrid, "retrieve_chunks", chunks)
    result = retriever.retrieve(query="fixed query", obligation_ids=[], graph_enabled=False,
                                channel_mode="bm25_only")
    assert queries == ["fixed query"]
    assert [hit["chunk_id"] for hit in result["hits"]] == ["lexical"]
    assert result["channels"]["semantic_vector"] == 0
    assert result["channels"]["neural_vector"] == 0
    assert result["channels"]["model_first"] == 0


def test_bm25_only_initializes_without_vector_model_or_indexes(monkeypatch):
    root = Path(__file__).resolve().parents[2]
    original_is_file = Path.is_file

    def no_vector_files(path):
        if path.name in {"vectors.faiss", "metadata.sqlite3", "semantic_vectors.sqlite3"}:
            return False
        return original_is_file(path)

    def forbidden(*args, **kwargs):
        raise AssertionError("vector backend must not initialize for pure BM25")

    monkeypatch.setattr(Path, "is_file", no_vector_files)
    monkeypatch.setattr(hybrid, "SemanticVectorIndex", forbidden)
    monkeypatch.setattr(hybrid, "NeuralVectorStore", forbidden)
    with hybrid.HybridTamarinRetriever.from_repository(root, channel_mode="bm25_only") as retriever:
        stats = retriever.stats()
        assert stats["hybrid"] is False
        assert stats["channel_mode"] == "bm25_only"
        assert set(stats["enabled_channels"]) == {
            "property_template_bm25", "structural_chunk_bm25",
            "model_catalog_bm25", "obligation_bm25"}
        assert set(stats["fusion"]["weights"]) == set(stats["enabled_channels"])
        result = retriever.retrieve(query="signature verification public key", obligation_ids=[],
                                    graph_enabled=False, channel_mode="bm25_only")
        assert result["channel_mode"] == "bm25_only"
        assert result["channels"]["semantic_vector"] == 0
        assert result["channels"]["neural_vector"] == 0
        assert all(set(row["fusion"]["channels"]) <= set(result["enabled_channels"])
                   for row in result["hits"])
        with pytest.raises(ValueError, match="initialized|mode"):
            retriever.retrieve(query="signature", obligation_ids=[], channel_mode="vector_only")
