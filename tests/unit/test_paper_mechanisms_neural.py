"""Actual cached encoder and source-window reuse; no network/model sampling."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path

import pytest

from sylph_tr.rag.paper_collection import digest, json_bytes
from sylph_tr.rag.paper_mechanisms import build_paper_mechanisms
from sylph_tr.rag.paper_neural import build_paper_neural
from sylph_tr.rag.paper_reference_runtime import PaperReferenceIndex
from tests.fixtures.paper_mechanisms import CHALLENGE, licensed

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / "knowledge_base/vector_store/model_cache"


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    root = tmp_path_factory.mktemp("mechanism-neural")
    file_config = licensed(root, {"challenge.spthy": CHALLENGE,
        "other.spthy": "theory Other\nbegin\nrule Other: [ Fr(~x) ] --> [Out(~x)]\nend\n"})
    build_paper_neural(root=root, collection=root / "collection", output=root / "neural", model_cache=CACHE)
    build_paper_mechanisms(root=root, collection=root / "collection", output=root / "mechanisms")
    config = json.loads(file_config.read_bytes())
    config.update(context_unit="mechanism", retrieval_mode="hybrid",
        mechanisms={"index": "mechanisms", "manifest_sha256": digest((root / "mechanisms/manifest.json").read_bytes())},
        neural={"index": "neural", "manifest_sha256": digest((root / "neural/manifest.json").read_bytes()), "model_cache": str(CACHE)})
    path = root / "mechanism.json"
    path.write_bytes(json_bytes(config))
    return root, path


def test_actual_three_modes_same_source_contract_and_single_closure_votes(built):
    root, path = built
    index = PaperReferenceIndex(root, config_path=path)
    try:
        for mode in ("bm25_only", "neural_only", "hybrid"):
            result = index.diagnostic("verify signature Pending Commit", mode=mode)
            assert result["ranking"]["hits"] and result["hits"]
            assert result["context_unit"] == "mechanism"
            for channel in result["ranking"]["channels"].values():
                assert len(channel) == len(set(channel))
            for row in result["ranking"]["hits"]:
                assert row["score"] <= len(row["channels"]) / 61
        neural = index._neural
        contract, mapping = index.mechanisms._window_mapping
        assert contract[0] == neural.contract["sha256"]
        actual = set(neural.windows)
        for windows in mapping.values():
            assert set(windows) <= actual
        assert index.mechanisms.manifest["vectors_reencoded"] == 0
        assert index.mechanisms.manifest["semantic_completeness"] == "unverified"
    finally:
        index.close()


def test_actual_neural_filters_before_scoring_budget_and_close(built):
    root, path = built
    index = PaperReferenceIndex(root, config_path=path)
    try:
        allowed = {k for k, r in index.mechanisms.mechanisms.items() if r["entry_rule"] == "Other"}
        result = index.ranked("verify signature", allowed, mode="neural_only")
        assert {r["id"] for r in result["hits"]} <= allowed
        assert len(result["hits"]) == 1
        assert not index.diagnostic("signature", max_chars=1, mode="hybrid")["hits"]
        with ThreadPoolExecutor(max_workers=2) as pool:
            outputs = list(pool.map(lambda _: index.ranked("signature Commit", allowed, mode="neural_only"), range(3)))
        assert all(o == outputs[0] for o in outputs)
    finally:
        index.close()
    with pytest.raises(RuntimeError, match="closed"):
        index.ranked("signature", allowed, mode="neural_only")


@pytest.mark.parametrize("query", ["", " ", "x" * 16385])
def test_bad_query_rejected_before_encoder(built, query):
    root, path = built
    index = PaperReferenceIndex(root, config_path=path)
    try:
        with pytest.raises(ValueError, match="query"):
            index.ranked(query, index.mechanisms.mechanisms, mode="neural_only")
        assert index._neural is None
    finally:
        index.close()
