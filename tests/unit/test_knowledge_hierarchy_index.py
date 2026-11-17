"""Hierarchy-index contracts with real source cards and test-only encodings.

Fake vectors exercise persistence/admission, not genuine embedding or review.
The two-card formal inputs contain explicitly synthetic independent reviews.
"""
from copy import deepcopy
from functools import lru_cache
import hashlib
import json
from types import SimpleNamespace

import numpy as np
import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.card_index_admission import CardSnapshot, open_card_index
from sylph_tr.rag.card_vector_index import CardVectorIndex, build_card_vector_index, card_encoder_fingerprint
from sylph_tr.rag.card_query import CardIndexQueryEngine
from sylph_tr.rag.card_index_recovery import recover_development_card_index
from sylph_tr.rag.knowledge_hierarchy import validate_knowledge_hierarchy
from sylph_tr.rag.reviewed_card_runtime import load_reviewed_card_runtime
from sylph_tr.rag.semantic_action_rag import build_ranked_semantic_action_retrieval
from unit._knowledge_hierarchy_fixture import development_inputs, ROOT, LEDGER, write
from unit.test_knowledge_hierarchy_runtime import inputs, host_policy
from unit.test_knowledge_hierarchy_routing import config as routing_config

CACHE = ROOT / "knowledge_base/vector_store/model_cache"


class ContractEncoder:
    def embed(self, texts, batch_size=8):
        for _ in texts:
            vector = np.zeros(384, dtype="float32")
            vector[0] = 1
            yield vector


@lru_cache(maxsize=1)
def tokenizer_fixture():
    from fastembed.common.preprocessor_utils import load_tokenizer
    from sylph_tr.rag.neural_vector import _verify_cached_model_file
    tokenizer, _ = load_tokenizer(_verify_cached_model_file(CACHE, required=True).parent)
    tokenizer.no_truncation()
    tokenizer.no_padding()
    return tokenizer


def token_count(text):
    return len(tokenizer_fixture().encode(text).ids)


@pytest.fixture
def development():
    snapshot, value = development_inputs()
    catalog = {**snapshot.catalog, "documents": deepcopy(snapshot.documents[:2])}
    snapshot = CardSnapshot(catalog, None, snapshot.source_ledger_sha256)
    value["entries"] = value["entries"][:2]
    value["catalog_sha256"] = canonical_sha256(catalog)
    hierarchy = validate_knowledge_hierarchy(value, snapshot=snapshot, namespace="development",
        source_ledger=LEDGER, repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(value))
    return snapshot, hierarchy, value


def build(folder, snapshot, hierarchy=None, routing=None):
    args = dict(catalog=snapshot.catalog, namespace="formal" if snapshot.release else "development",
        output_dir=folder, model_cache=CACHE, source_ledger_sha256=snapshot.source_ledger_sha256,
        release_sha256=snapshot.release.release_sha256 if snapshot.release else None,
        encoder=ContractEncoder(), token_count=token_count, encoder_contract=card_encoder_fingerprint(CACHE))
    if hierarchy is not None or routing is not None:
        args.update(knowledge_hierarchy=hierarchy, hierarchy_routing=routing)
    return build_card_vector_index(**args)


def open_bound(folder, snapshot, hierarchy, routing, manifest):
    return open_card_index(snapshot=snapshot, namespace="formal" if snapshot.release else "development",
        index_dir=folder, model_cache=CACHE, expected_index_manifest_sha256=canonical_sha256(manifest),
        expected_encoder_fingerprint_sha256=canonical_sha256(manifest["binding"]["encoder_fingerprint"]),
        knowledge_hierarchy=hierarchy, hierarchy_routing=routing)


def test_bound_index_admission_returns_same_source_cards_and_exact_subset(development, tmp_path):
    snapshot, hierarchy, _ = development
    route = routing_config()
    manifest = build(tmp_path / "bound", snapshot, hierarchy, route)
    with open_bound(tmp_path / "bound", snapshot, hierarchy, route, manifest) as index:
        allowed = {snapshot.documents[1]["document_id"]}
        assert [hit["document_id"] for hit in index.search_vector(np.eye(1, 384)[0], allowed_document_ids=allowed)] == list(allowed)
        assert index.manifest["binding"]["knowledge_hierarchy"]["hierarchy_sha256"] == hierarchy.hierarchy_sha256
        assert index.manifest["binding"]["knowledge_hierarchy"]["routing_sha256"] == canonical_sha256(route)


def test_flat_index_still_opens_but_cannot_satisfy_hierarchical_host(development, tmp_path):
    snapshot, hierarchy, _ = development
    manifest = build(tmp_path / "flat", snapshot)
    with open_card_index(snapshot=snapshot, namespace="development", index_dir=tmp_path / "flat", model_cache=CACHE):
        pass
    with pytest.raises(ValueError, match="hierarch"):
        open_bound(tmp_path / "flat", snapshot, hierarchy, routing_config(), manifest)


@pytest.mark.parametrize("mutation", ["no_class_pin", "no_route_pin", "wrong_class_pin", "wrong_route_pin"])
def test_low_level_bound_reader_rejects_missing_or_mismatched_host_pins(development, tmp_path, mutation):
    snapshot, hierarchy, _ = development
    route = routing_config()
    manifest = build(tmp_path / "bound", snapshot, hierarchy, route)
    args = dict(expected_catalog_sha256=canonical_sha256(snapshot.catalog),
        expected_encoder_fingerprint=manifest["binding"]["encoder_fingerprint"],
        expected_knowledge_hierarchy_sha256=hierarchy.hierarchy_sha256,
        expected_hierarchy_routing_sha256=canonical_sha256(route))
    if mutation == "no_class_pin": args.pop("expected_knowledge_hierarchy_sha256")
    elif mutation == "no_route_pin": args.pop("expected_hierarchy_routing_sha256")
    elif mutation == "wrong_class_pin": args["expected_knowledge_hierarchy_sha256"] = "0" * 64
    else: args["expected_hierarchy_routing_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="hierarch"):
        CardVectorIndex(tmp_path / "bound", **args)


@pytest.mark.parametrize("mutation", ["layer", "body", "duplicate", "routing", "extra_field", "legacy_schema"])
def test_rehashed_manifest_cannot_disagree_with_current_classification_or_mapping(development, tmp_path, mutation):
    snapshot, hierarchy, _ = development
    route = routing_config()
    manifest = build(tmp_path / "bound", snapshot, hierarchy, route)
    binding = manifest["binding"]["knowledge_hierarchy"]
    if mutation == "layer": binding["document_metadata"][0]["primary_layer"] = "K4"
    elif mutation == "body": binding["document_metadata"][0]["content_sha256"] = "0" * 64
    elif mutation == "duplicate": binding["document_metadata"].append(deepcopy(binding["document_metadata"][0]))
    elif mutation == "routing":
        binding["routing"]["per_layer_card_limit"]["K1"] = 0
        binding["routing_sha256"] = canonical_sha256(binding["routing"])
    elif mutation == "extra_field": binding["grant_execution"] = True
    else: manifest["schema_version"] = "sylph-tr.public-card-vector-index/1.0"
    binding["document_metadata_sha256"] = canonical_sha256(binding["document_metadata"])
    write(tmp_path / "bound/manifest.json", manifest)
    with pytest.raises(ValueError, match="hierarch"):
        open_bound(tmp_path / "bound", snapshot, hierarchy, route, manifest)


@pytest.mark.parametrize("missing", ["classification", "routing"])
def test_incomplete_hierarchy_build_rejects_before_publication(development, tmp_path, missing):
    snapshot, hierarchy, _ = development
    with pytest.raises(ValueError, match="hierarch"):
        build(tmp_path / "rejected", snapshot, None if missing == "classification" else hierarchy,
            None if missing == "routing" else routing_config())
    assert not (tmp_path / "rejected").exists()


def test_classification_change_requires_new_manifest_but_reuses_identical_encoding_views(development, tmp_path):
    snapshot, old, value = development
    route = routing_config()
    first = build(tmp_path / "bound", snapshot, old, route)
    value["entries"][0]["primary_layer"] = "K3"
    value["entries"][0]["classification_reason"] += " Synthetic pending reclassification contract test."
    new = validate_knowledge_hierarchy(value, snapshot=snapshot, namespace="development",
        source_ledger=LEDGER, repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(value))
    with pytest.raises(ValueError, match="hierarch"):
        open_bound(tmp_path / "bound", snapshot, new, route, first)
    before = {name: hashlib.sha256((tmp_path / "bound" / name).read_bytes()).hexdigest()
        for name in ("vectors.faiss", "metadata.sqlite3")}
    second = build(tmp_path / "bound", snapshot, new, route)
    assert second["build_stats"]["embedded_vectors"] == 0
    assert second["build_stats"]["reused_vectors"] == first["vector_count"]
    assert second["artifacts_sha256"] == before
    with open_bound(tmp_path / "bound", snapshot, new, route, second):
        pass
    with pytest.raises(ValueError, match="hierarch"):
        open_bound(tmp_path / "bound", snapshot, old, route, second)


def test_recovery_preserves_bound_bytes_and_rejects_old_classification_pin(development, tmp_path):
    snapshot, hierarchy, _ = development
    route = routing_config()
    manifest = build(tmp_path / "bound", snapshot, hierarchy, route)
    args = dict(source_dir=tmp_path / "bound", expected_manifest_sha256=canonical_sha256(manifest),
        expected_catalog_sha256=canonical_sha256(snapshot.catalog),
        expected_source_ledger_sha256=snapshot.source_ledger_sha256,
        expected_encoder_fingerprint=manifest["binding"]["encoder_fingerprint"],
        expected_knowledge_hierarchy_sha256=hierarchy.hierarchy_sha256,
        expected_hierarchy_routing_sha256=canonical_sha256(route))
    with pytest.raises(ValueError, match="hierarch"):
        recover_development_card_index(**{**args, "expected_knowledge_hierarchy_sha256": "0" * 64}, output_dir=tmp_path / "rejected")
    assert not (tmp_path / "rejected").exists()
    result = recover_development_card_index(**args, output_dir=tmp_path / "recovered")
    assert result["source_preserved"] is True
    for name in ("manifest.json", "vectors.faiss", "metadata.sqlite3"):
        assert (tmp_path / "bound" / name).read_bytes() == (tmp_path / "recovered" / name).read_bytes()
    with open_bound(tmp_path / "recovered", snapshot, hierarchy, route, manifest):
        pass


@pytest.mark.parametrize("backend", ["dense", "bm25_dense_rrf"])
def test_actual_hierarchical_host_rejects_old_flat_index_even_with_valid_release_pins(inputs, backend):
    snapshot, hierarchy, path, config = inputs
    folder = path.parent / "legacy-flat"
    manifest = build(folder, snapshot)
    config.update(backend=backend, index_path=str(folder), model_cache_path=str(CACHE),
        expected_index_manifest_sha256=canonical_sha256(manifest),
        expected_encoder_fingerprint_sha256=canonical_sha256(manifest["binding"]["encoder_fingerprint"]))
    write(path, config)
    with pytest.raises(ValueError, match="hierarch"):
        load_reviewed_card_runtime(path, repository_root=ROOT)


@pytest.mark.parametrize("backend", ["dense", "bm25_dense_rrf"])
def test_semantic_adapter_rejects_unbound_dense_engine_before_search(inputs, backend):
    snapshot, hierarchy, path, config = inputs
    folder = path.parent / "legacy-flat"
    manifest = build(folder, snapshot)
    with open_card_index(snapshot=snapshot, namespace="formal", index_dir=folder, model_cache=CACHE,
        expected_index_manifest_sha256=canonical_sha256(manifest),
        expected_encoder_fingerprint_sha256=canonical_sha256(manifest["binding"]["encoder_fingerprint"])) as index:
        engine = CardIndexQueryEngine(index, model_cache=CACHE, encoder=ContractEncoder(),
            token_count=token_count, encoder_contract=manifest["binding"]["encoder_fingerprint"])
        with pytest.raises(ValueError, match="hierarch"):
            build_ranked_semantic_action_retrieval(natural_language="signature key trust; state consume replay",
                trusted_catalog=snapshot.documents, benchmark_policy=host_policy(snapshot), ranking_mode=backend,
                query_channels={"keys": "signature key trust", "state": "state consume replay"},
                query_module_ids={"keys": ["initial_trust"], "state": ["state_and_threat"]},
                knowledge_hierarchy=hierarchy, hierarchy_routing=routing_config(), card_query_engine=engine,
                document_analysis_revision="1.2", min_dense_score=-1)
