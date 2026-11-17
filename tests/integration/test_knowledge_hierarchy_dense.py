"""Genuine local MiniLM/FAISS routing with explicitly synthetic formal reviews.

This is encoder and subset engineering evidence, not actual human review, live
Layer2 model delivery, formal activation or measured relevance improvements.
"""
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.card_vector_index import build_card_vector_index
from sylph_tr.rag.card_index_admission import open_card_index
from sylph_tr.rag.card_query import CardIndexQueryEngine
from sylph_tr.rag.knowledge_hierarchy import validate_knowledge_hierarchy
from sylph_tr.rag.semantic_action_rag import build_ranked_semantic_action_retrieval
from sylph_tr.rag.card_ranking import validate_card_ranking
from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
from unit._knowledge_hierarchy_fixture import formal_inputs,ROOT,LEDGER
from unit.test_knowledge_hierarchy_routing import config

CACHE=ROOT/"knowledge_base/vector_store/model_cache"


@pytest.fixture(scope="module")
def actual_encoder_case(tmp_path_factory):
    folder=tmp_path_factory.mktemp("hierarchy-real-encoder")
    snapshot,value=formal_inputs(folder)
    hierarchy=validate_knowledge_hierarchy(value,snapshot=snapshot,namespace="formal",
        source_ledger=LEDGER,repository_root=ROOT,expected_hierarchy_sha256=canonical_sha256(value))
    destination=folder/"正式合同夹具索引"
    manifest=build_card_vector_index(catalog=snapshot.catalog,namespace="formal",output_dir=destination,
        model_cache=CACHE,source_ledger_sha256=snapshot.source_ledger_sha256,
        release_sha256=snapshot.release.release_sha256,batch_size=8,threads=1,
        knowledge_hierarchy=hierarchy,hierarchy_routing=config())
    index=open_card_index(snapshot=snapshot,namespace="formal",index_dir=destination,model_cache=CACHE,
        expected_index_manifest_sha256=canonical_sha256(manifest),
        expected_encoder_fingerprint_sha256=canonical_sha256(manifest["binding"]["encoder_fingerprint"]),
        knowledge_hierarchy=hierarchy,hierarchy_routing=config())
    try:
        engine=CardIndexQueryEngine(index,model_cache=CACHE,threads=1)
        yield snapshot,hierarchy,engine
    finally:
        index.close()


@pytest.mark.parametrize("mode",["dense","bm25_dense_rrf"])
@pytest.mark.parametrize("phase",["initial","retry","repair"])
def test_real_precise_dense_and_hybrid_receive_exact_module_sets_before_search(actual_encoder_case,mode,phase):
    snapshot,hierarchy,engine=actual_encoder_case
    policy=resolve_benchmark_rag_policy("totp-development",host_manifest=snapshot.release.manifest)
    result=build_ranked_semantic_action_retrieval(natural_language="signature key trust; state consume replay",
        trusted_catalog=snapshot.documents,benchmark_policy=policy,ranking_mode=mode,phase=phase,
        query_channels={"keys":"signature key trust","state":"state consume replay"},
        query_module_ids={"keys":["initial_trust"],"state":["state_and_threat"]},
        knowledge_hierarchy=hierarchy,hierarchy_routing=config(),card_query_engine=engine,
        document_analysis_revision="1.2",min_dense_score=-1,dense_candidate_limit=20)
    ranking=result["ranking"]["collections"]["units"]
    allowed={"keys":[snapshot.documents[0]["document_id"]],"state":[snapshot.documents[1]["document_id"]]}
    assert ranking["query_allowed_document_ids"]==allowed
    assert ranking["dense_evidence"]["query_allowed_document_ids"]==allowed
    for channel,ids in allowed.items():
        assert [row["document_id"] for row in ranking["dense_evidence"]["query_channels"][channel]["hits"]]==ids
        assert ranking["lexical_ranking"]["query_channels"][channel]["candidate_count"]==1
    validate_card_ranking(ranking,lexical=ranking["lexical_ranking"],allowed_document_ids=set(allowed["keys"]+allowed["state"]),
        query_allowed_document_ids=allowed)
    assert {c["document_id"] for c in result["retrieval"]["retrieved_units"]}==set(allowed["keys"]+allowed["state"])
    assert all(r["applicability"]["execution_authorized"] is False for r in result["ranking"]["compatibility"].values())
    assert result["retrieval"]["proof_authority"]=="none"


def test_real_bound_index_loads_and_revalidates_in_actual_hierarchical_host(actual_encoder_case):
    from sylph_tr.rag.reviewed_card_runtime import load_reviewed_card_runtime
    from unit.test_reviewed_card_runtime_config import _config
    from unit._knowledge_hierarchy_fixture import write
    import json

    snapshot,hierarchy,engine=actual_encoder_case
    folder=engine.index.root.parent
    write(folder/"host-hierarchy.json",json.loads(hierarchy._snapshot_json))
    write(folder/"host-release-revocations.json",{"schema_version":"sylph-tr.rag-revocations/1.0",
        "revoked_release_sha256":[]})
    write(folder/"host-hierarchy-revocations.json",{"schema_version":"sylph-tr.knowledge-hierarchy-revocations/1.0",
        "revoked_hierarchy_sha256":[]})
    value=_config(folder)
    value.update(schema_version="sylph-tr.reviewed-card-runtime/1.2",backend="dense",
        release_path=str(folder/"synthetic-release.json"),expected_release_sha256=snapshot.release.release_sha256,
        source_ledger_path=str(LEDGER),expected_source_ledger_sha256=snapshot.source_ledger_sha256,
        revocations_path=str(folder/"host-release-revocations.json"),
        index_path=str(engine.index.root),model_cache_path=str(CACHE),
        expected_index_manifest_sha256=canonical_sha256(engine.index.manifest),
        expected_encoder_fingerprint_sha256=canonical_sha256(engine.fingerprint),
        knowledge_hierarchy_path=str(folder/"host-hierarchy.json"),
        expected_knowledge_hierarchy_sha256=hierarchy.hierarchy_sha256,
        knowledge_hierarchy_revocations_path=str(folder/"host-hierarchy-revocations.json"),
        knowledge_hierarchy_routing=config(),forbidden_source_ids=[])
    path=folder/"host-config.json";write(path,value)
    runtime=load_reviewed_card_runtime(path,repository_root=ROOT)
    try:
        assert runtime.query_engine._real_encoder is True
        assert runtime.knowledge_hierarchy==hierarchy
        runtime.revalidate()
        hits=runtime.query_engine.search("signature key trust",
            allowed_document_ids={snapshot.documents[0]["document_id"]},min_score=-1)
        assert [row["document_id"] for row in hits]==[snapshot.documents[0]["document_id"]]
        runtime.revalidate()
    finally:
        runtime.close()

    # The same actual index must also pass the existing experiment preparation
    # boundary. Reviews and twelve source requests remain synthetic fixtures.
    from unit.test_rag_actual_end_to_end_preparation import _inputs, _prepare, _write
    experiment = folder / "actual-index-experiment-contract"
    experiment.mkdir()
    paths, hashes, host_root, _ = _inputs(experiment)
    hashes[1] = _write(paths[1], value)
    bm25 = {**value, "backend": "bm25", "index_path": None, "model_cache_path": None,
        "expected_index_manifest_sha256": None, "expected_encoder_fingerprint_sha256": None}
    hashes[2] = _write(paths[2], bm25)
    report = _prepare(paths, hashes, host_root, experiment / "prepared")
    assert report["runtime_preflight_verified"] is True
    assert report["formal_release_activated"] is False
    spec = json.loads((experiment / "prepared/run-spec.json").read_text(encoding="utf-8"))
    assert spec["selected_backend"] == "dense"
    assert spec["host_config_sha256"] == canonical_sha256(value)
    assert spec["bm25_host_config_sha256"] == canonical_sha256(bm25)
