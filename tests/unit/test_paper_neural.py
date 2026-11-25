"""Real local embedding checks; no network or model-provider sampling."""
import json
from pathlib import Path
import shutil
from concurrent.futures import ThreadPoolExecutor

import pytest

from sylph_tr.rag.paper_collection import digest, json_bytes
from sylph_tr.rag.paper_neural import build_paper_neural, PaperNeuralStore
from sylph_tr.rag.paper_reference_runtime import PaperReferenceIndex
import test_paper_aligned_rag as paper_fixture

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / "knowledge_base/vector_store/model_cache"


def inputs(root):
    from sylph_tr.rag.paper_collection import build_collection
    path, _ = paper_fixture.PaperCodeCollectionTests().fixture(root)
    manifest = json.loads(path.read_bytes())
    text = b"theory Other\nbegin\n// persistent state must not be consumed as linear\nend\n"
    (root / "raw/other.spthy").write_bytes(text)
    manifest["sources"][0]["files"].append({"path": "other.spthy", "local_path": "raw/other.spthy",
        "sha256": digest(text), "bytes": len(text), "url": "https://example.test/other"})
    path.write_bytes(json_bytes(manifest))
    build_collection(root, path, root / "index")


def configure(root, directory="neural", mode="hybrid"):
    config = root / "runtime.json"
    config.write_bytes(json_bytes({"schema_version": "sylph-tr.paper-reference-runtime/1",
        "authority": "explanation_only", "index": "index", "retrieval_mode": mode,
        "index_manifest_sha256": digest((root / "index/manifest.json").read_bytes()),
        "neural": {"index": directory, "model_cache": str(CACHE),
            "manifest_sha256": digest((root / directory / "manifest.json").read_bytes())}}))
    return config


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    root = tmp_path_factory.mktemp("real-paper-neural")
    inputs(root)
    build_paper_neural(root=root, collection=root/"index", output=root/"neural", model_cache=CACHE, batch_size=4)
    return root


def test_real_neural_bm25_hybrid_budget_and_policy_scope(built):
    index = PaperReferenceIndex(built, config_path=configure(built))
    try:
        for mode in ("bm25_only", "neural_only", "hybrid"):
            result = index.diagnostic("persistent state linear", mode=mode)
            assert result["ranking"]["hits"]
            assert result["authority"] == "explanation_only" and result["proof_authority"] == "none"
            for row in result["ranking"]["hits"]:
                assert row["score"] <= len(row["channels"]) / 61
        key = next(iter(index.documents))
        assert [r["id"] for r in index.ranked("persistent state", {key}, mode="neural_only")["hits"]] == [key]
        bounded = index.diagnostic("persistent state linear", max_chars=0)
        assert not bounded["hits"] and bounded["omissions"]
        assert bounded["characters_used"] == 0
        from sylph_tr.rag.benchmark_rag_isolation import resolve_public_rag_policy
        manifest = index.merge_ordinary_manifest({})
        manifest["tasks"]["ordinary"]["excluded_source_ids"] = ["paper-fixture"]
        policy = resolve_public_rag_policy(host_manifest=manifest)
        assert index.select_public_catalog("persistent state", [], policy, phase="repair") == []
    finally:
        index.close()
    with pytest.raises(RuntimeError, match="closed"):
        index.ranked("state", index.documents)


@pytest.mark.parametrize("fault", ["artifact", "contract", "window", "vector"])
def test_real_neural_rejects_corrupt_or_rehashed_group(built, tmp_path, fault):
    import sqlite3
    shutil.copytree(built, tmp_path, dirs_exist_ok=True)
    path = tmp_path / "neural/manifest.json"
    manifest = json.loads(path.read_bytes())
    if fault == "artifact":
        with (tmp_path / "neural/vectors.faiss").open("ab") as stream:
            stream.write(b"corruption")
    elif fault == "contract":
        manifest["contract"]["encoder"]["effective_max_tokens"] += 1
    else:
        with sqlite3.connect(tmp_path / "neural/metadata.sqlite3") as db:
            if fault == "window":
                db.execute("UPDATE windows SET end_char=end_char+1 WHERE rowid=1")
            else:
                db.execute("UPDATE vectors SET value=zeroblob(1536) WHERE id=0")
        manifest["artifacts"]["metadata.sqlite3"] = digest((tmp_path / "neural/metadata.sqlite3").read_bytes())
    path.write_bytes(json_bytes(manifest))
    with pytest.raises(ValueError, match="mismatch"):
        index = PaperReferenceIndex(tmp_path, config_path=configure(tmp_path))
        index.diagnostic("persistent state")


def test_real_neural_checkpoint_resume_and_immutable_output(tmp_path, monkeypatch):
    from sylph_tr.rag import paper_neural
    inputs(tmp_path)
    original = paper_neural._encoder
    def failing(cache, threads):
        real = original(cache, threads)
        class FailAfterFirstRealBatch:
            calls = 0
            def embed(self, texts, **kwargs):
                self.calls += 1
                if self.calls > 1:
                    raise RuntimeError("injected second batch failure")
                return real.embed(texts, **kwargs)
        return FailAfterFirstRealBatch()
    monkeypatch.setattr(paper_neural, "_encoder", failing)
    args = dict(root=tmp_path, collection=tmp_path/"index", output=tmp_path/"neural", model_cache=CACHE, batch_size=1)
    with pytest.raises(RuntimeError, match="injected"):
        build_paper_neural(**args)
    assert not (tmp_path/"neural").exists()
    assert not (tmp_path/"neural.building/manifest.json").exists()
    assert (tmp_path/"neural.building/failure.json").is_file()
    monkeypatch.setattr(paper_neural, "_encoder", original)
    result = build_paper_neural(**args, resume=True)
    assert result["resumed_vectors"] == 1
    assert result["plan"]["max_window_tokens"] <= result["plan"]["effective_max_tokens"]
    with pytest.raises(ValueError, match="immutable"):
        build_paper_neural(**args)


def test_two_distinct_complete_groups_switch_and_rollback(built):
    small = built/"canary"
    if not small.exists():
        build_paper_neural(root=built, collection=built/"index", output=small, model_cache=CACHE, document_limit=1)
    identities = []
    for directory in ("neural", "canary", "neural"):
        index = PaperReferenceIndex(built, config_path=configure(built, directory))
        try:
            result = index.diagnostic("persistent state", mode="neural_only")
            identities.append((index.neural_config["manifest_sha256"], result["ranking"]["hits"]))
        finally:
            index.close()
    assert identities[0] == identities[2] and identities[0][0] != identities[1][0]


def test_real_queries_and_close_are_serialized(built):
    index = PaperReferenceIndex(built, config_path=configure(built))
    store = index._neural_store()
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(store.search, "persistent state", index.documents) for _ in range(4)]
        pool.submit(store.close).result()
        for future in futures:
            try:
                assert future.result()
            except RuntimeError as error:
                assert "closed" in str(error)
    index.close()
