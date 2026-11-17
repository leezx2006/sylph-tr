"""Guard the isolated E5 development experiment's encoding and ranking rules."""

import importlib
from copy import deepcopy
import numpy as np
import pytest
from tokenizers import Tokenizer
from tokenizers.models import WordLevel
from tokenizers.pre_tokenizers import Whitespace
from tokenizers.processors import TemplateProcessing
from unit.test_knowledge_hierarchy_index import development
from unit.test_knowledge_hierarchy_evaluation import preview_inputs
from unit.test_knowledge_hierarchy_routing import config
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.card_hierarchy_evaluation import compare_development_hierarchy


def _candidate():
    return importlib.import_module("tools.rag.evaluate_e5_candidate")


def _small_tokenizer() -> Tokenizer:
    tokenizer = Tokenizer(WordLevel({"<s>": 0, "<pad>": 1, "</s>": 2,
                                     "[UNK]": 3, "query": 4, ":": 5,
                                     "ok": 6, "long": 7}, unk_token="[UNK]"))
    tokenizer.pre_tokenizer = Whitespace()
    tokenizer.post_processor = TemplateProcessing(
        single="<s> $A </s>", special_tokens=[("<s>", 0), ("</s>", 2)])
    return tokenizer


def test_e5_batch_uses_prefix_and_rejects_implicit_truncation():
    make_e5_batch = _candidate().make_e5_batch
    tokenizer = _small_tokenizer()
    expected_ids = tokenizer.encode("query: ok").ids
    batch, counts = make_e5_batch(["ok"], prefix="query: ", tokenizer=tokenizer,
                                  max_tokens=len(expected_ids), pad_token_id=1)
    assert batch["input_ids"].tolist() == [expected_ids]
    assert counts == [len(expected_ids)]
    with pytest.raises(ValueError, match="exceeds"):
        make_e5_batch(["ok"], prefix="query: ", tokenizer=tokenizer,
                      max_tokens=len(expected_ids) - 1, pad_token_id=1)


def test_e5_mean_pool_excludes_padding_before_normalization():
    masked_mean_l2 = _candidate().masked_mean_l2
    hidden = np.array([[[3.0, 0.0], [0.0, 4.0], [100.0, 100.0]]], dtype=np.float32)
    mask = np.array([[1, 1, 0]], dtype=np.int64)
    pooled = masked_mean_l2(hidden, mask)
    assert pooled.dtype == np.float32
    np.testing.assert_allclose(pooled, [[0.6, 0.8]], atol=1e-6)


def test_e5_exact_rank_filters_then_collapses_multiple_views_per_card():
    rank_card_vectors = _candidate().rank_card_vectors
    vectors = np.array([[1.0, 0.0], [0.0, 1.0], [0.6, 0.8], [1.0, 0.0]],
                       dtype=np.float32)
    rows = [{"document_id": value, "view_id": f"v{i:03d}"}
            for i, value in enumerate(("card-a", "card-a", "card-b", "forbidden"))]
    ranked = rank_card_vectors(np.array([1.0, 0.0], dtype=np.float32), vectors,
                               rows, allowed_document_ids={"card-a", "card-b"},
                               limit=2, min_score=0.0)
    assert [(hit["document_id"], hit["score"]) for hit in ranked] == [
        ("card-a", 1.0), ("card-b", pytest.approx(0.6, abs=1e-6))]
    assert len(ranked) == 2


def test_e5_experiment_does_not_overwrite_an_existing_index(tmp_path):
    output = tmp_path / "existing"
    output.mkdir()
    with pytest.raises(ValueError, match="already exists"):
        _candidate().main([
            "--catalog", str(tmp_path / "catalog.json"),
            "--source-ledger", str(tmp_path / "sources.json"),
            "--queries", str(tmp_path / "queries.json"),
            "--model-dir", str(tmp_path / "model"), "--index-dir", str(tmp_path / "old"),
            "--spec", str(tmp_path / "spec.json"), "--minilm-report", str(tmp_path / "base.json"),
            "--output-dir", str(output), "--report", str(tmp_path / "new.json"),
        ])


def test_e5_experiment_refuses_unpinned_model_bytes(tmp_path):
    model = tmp_path / "model"
    (model / "onnx").mkdir(parents=True)
    (model / "onnx" / "model.onnx").write_bytes(b"wrong")
    with pytest.raises(ValueError, match="weight digest"):
        _candidate().verify_model_artifacts(model)


def _paired_case(development, phase="repair"):
    snapshot, hierarchy, _, queries, views = preview_inputs(development)
    routing = config()
    routing.update(schema_version="sylph-tr.knowledge-hierarchy-routing/1.1",
                   delivery_order="retrieval_rank")
    # Synthetic vector fixture only; real routing, eligibility and projection.
    vectors = np.tile(np.array([[1., 0.]], dtype=np.float32), (len(views), 1))
    def search(query, *, allowed_document_ids, limit, min_score):
        return _candidate().rank_card_vectors(np.array([1., 0.], dtype=np.float32),
            vectors, views, allowed_document_ids=allowed_document_ids,
            limit=limit, min_score=min_score)
    baseline = compare_development_hierarchy(queries=queries, views=views,
        documents=snapshot.documents, knowledge_hierarchy=hierarchy,
        hierarchy_routing=routing, dense_search=search, phase=phase,
        max_preview_cards=1, delivery_byte_budget=3000)
    spec = {"top_k": 5, "min_dense_score": 0., "hierarchy_preview": {
        "hierarchy_sha256": hierarchy.hierarchy_sha256,
        "routing_sha256": canonical_sha256(routing), "routing": routing,
        "query_module_ids": {"q": ["interaction"]}, "phase": phase,
        "max_preview_cards": 1, "delivery_byte_budget": 3000,
        "requirement_environment": None, "dependency_completion": False,
        "forbidden_source_ids": [], "revoked_hierarchy_sha256": []}}
    return snapshot, hierarchy, routing, queries, views, search, spec, baseline


def test_e5_same_phase_uses_module_allowed_set_and_whole_card_budget(development):
    snapshot, hierarchy, routing, queries, views, search, spec, baseline = _paired_case(development)
    report = _candidate().run_comparison(queries=queries, views=views,
        documents=snapshot.documents, dense_search=search,
        allowed_document_ids={c["document_id"] for c in snapshot.documents},
        spec=spec, baseline=baseline, hierarchy=hierarchy, routing=routing)
    assert report["phase"] == "repair"
    assert report["hierarchical"]["queries"][0]["allowed_document_ids"] == [
        "knowledge-jws-key-trust", "knowledge-tamarin-state-resources"]
    assert report["max_preview_cards"] == 1 and report["delivery_byte_budget"] == 3000
    preview = report["hierarchical"]["queries"][0]["delivery_preview"]["dense"]
    assert len(preview["selection"]["selected_ids"]["units"]) == 1
    assert preview["delivery"]["actual_utf8_bytes"] <= 3000
    assert report["formal_admission"] is False


@pytest.mark.parametrize("key,value", [("phase", "initial"),
    ("delivery_byte_budget", 4000), ("query_module_ids", {"q": ["goals"]}),
    ("routing_sha256", "0" * 64), ("hierarchy_sha256", "0" * 64)])
def test_e5_rejects_changed_baseline_controls_before_dense(development, key, value):
    snapshot, hierarchy, routing, queries, views, _, spec, baseline = _paired_case(development)
    baseline[key] = value
    def forbidden(*a, **k):
        raise AssertionError("mismatched comparison must not encode queries")
    with pytest.raises(ValueError, match="comparison controls"):
        _candidate().run_comparison(queries=queries, views=views,
            documents=snapshot.documents, dense_search=forbidden,
            allowed_document_ids={c["document_id"] for c in snapshot.documents},
            spec=spec, baseline=baseline, hierarchy=hierarchy, routing=routing)


@pytest.mark.parametrize("mutation", ["allowed", "lexical", "preview"])
def test_e5_rejects_changed_lexical_arm_or_budgeted_body(development, mutation):
    snapshot, hierarchy, routing, queries, views, search, spec, baseline = _paired_case(development)
    baseline = deepcopy(baseline)
    row = baseline["hierarchical"]["queries"][0]
    if mutation == "allowed":
        row["allowed_document_ids"] = []
    elif mutation == "lexical":
        row["lexical_view_ranking_sha256"] = "0" * 64
    else:
        row["delivery_preview"]["bm25"]["prompt_context"]["retrieved_cross_family_semantics"] = [
            {"document_id": "injected-budgeted-body"}]
    with pytest.raises(ValueError, match="lexical inputs"):
        _candidate().run_comparison(queries=queries, views=views,
            documents=snapshot.documents, dense_search=search,
            allowed_document_ids={c["document_id"] for c in snapshot.documents},
            spec=spec, baseline=baseline, hierarchy=hierarchy, routing=routing)


def test_e5_partial_hierarchy_cli_rejected_before_model_reads(tmp_path):
    args = [arg for name in ("catalog", "source-ledger", "queries", "model-dir",
        "index-dir", "spec", "minilm-report", "output-dir", "report")
        for arg in ("--" + name, str(tmp_path / name))]
    with pytest.raises(ValueError, match="hierarchy"):
        _candidate().main([*args, "--knowledge-hierarchy", str(tmp_path / "hierarchy.json")])
