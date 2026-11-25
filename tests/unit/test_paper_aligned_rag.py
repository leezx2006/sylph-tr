from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from sylph_tr.rag.paper_aligned import SourceSpec, build_index, chunk_spthy, retrieve


MODEL = """theory Demo
begin
builtins: hashing

rule Send:
  let payload = h(~n)
  in
  [ Fr(~n) ] --[ Sent(~n) ]-> [ Out(payload) ]

lemma executable:
  exists-trace
  \"Ex n #i. Sent(n)@i\"

lemma secrecy:
  \"All n #i. Sent(n)@i ==> not (Ex #j. K(n)@j)\"
end
"""


class PaperAlignedRagTests(unittest.TestCase):
    def test_structural_chunker_keeps_rule_let_block_atomic(self) -> None:
        chunks = chunk_spthy(MODEL)
        rules = [text for kind, _, text in chunks if kind == "rule"]
        self.assertEqual(len(rules), 1)
        self.assertIn("let payload", rules[0])
        self.assertIn("Out(payload)", rules[0])

    def test_builds_persistent_index_deduplicates_and_retrieves(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = root / "sources"
            sources.mkdir()
            (sources / "demo.spthy").write_text(MODEL, encoding="utf-8")
            (sources / "duplicate.spthy").write_text(MODEL, encoding="utf-8")
            output = root / "active"
            manifest = build_index(
                root,
                output,
                source_specs=[
                    SourceSpec(
                        sources,
                        "test",
                        "fixture",
                        "https://example.test/source",
                        "MIT",
                        "verified_reference",
                    )
                ],
                include_crypformbench=False,
            )
            self.assertEqual(manifest["counts"]["source_files"], 1)
            self.assertEqual(manifest["counts"]["skipped"]["duplicate_file"], 1)
            self.assertTrue((output / "tamarin_rag.sqlite3").is_file())
            self.assertTrue((output / "chunks.jsonl").is_file())
            hits = retrieve(
                output / "tamarin_rag.sqlite3",
                "hashing secrecy executable trace",
                capability="generation",
                property_families=["A", "D"],
                top_k=3,
            )
            self.assertTrue(hits)
            self.assertEqual(hits[0]["language"], "spthy")
            self.assertIn("source_sha256", hits[0])
            taxonomy = json.loads((output / "taxonomy.json").read_text(encoding="utf-8"))
            self.assertEqual(taxonomy["capabilities"][0], "generation")


class PaperCodeCollectionTests(unittest.TestCase):
    def fixture(self, root: Path, *, duplicate: bool = False):
        from sylph_tr.rag.paper_collection import digest, json_bytes
        (root / "raw").mkdir()
        data = (MODEL + "\n// NEGATIVE EXAMPLE: inversion is impossible; do not adopt this rule.\n").encode()
        (root / "raw/model.spthy").write_bytes(data)
        (root / "raw/LICENSE").write_bytes(b"MIT fixture license")
        source = {"source_id":"paper-fixture", "status":"licensed_reference", "revision":"a"*40,
            "paper_ids":["p01"], "repository":"https://github.com/example/protocol", "license_id":"MIT",
            "version_relation":"paper-linked pinned snapshot; no reproduced proof",
            "license_evidence":[{"local_path":"raw/LICENSE", "sha256":digest(b"MIT fixture license"), "bytes":19}],
            "files":[{"path":"model.spthy", "local_path":"raw/model.spthy", "sha256":digest(data), "bytes":len(data), "url":"https://github.com/example/protocol/blob/"+"a"*40+"/model.spthy"}]}
        sources = [source]
        if duplicate:
            sources.append({**source, "source_id":"alias-fixture", "repository":"https://github.com/example/alias"})
        sources.append({"source_id":"unlicensed", "status":"license_pending", "paper_ids":["p02"], "files":[{"local_path":"must-not-read"}]})
        manifest = root / "sources.json"
        manifest.write_bytes(json_bytes({"papers":[{"paper_id":"p01", "title":"Fixture hashing secrecy"}, {"paper_id":"p02", "title":"Unlicensed quantum protocol", "code_status":"license_pending"}], "sources":sources}))
        return manifest, data

    def test_complete_tail_and_negative_purpose_are_preserved_without_adoption(self):
        from sylph_tr.rag.paper_collection import build_collection, query_collection
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest, data = self.fixture(root)
            build_collection(root, manifest, root/"index")
            result = query_collection(root, root/"index", "inversion secrecy")
            self.assertEqual(result["hits"][0]["text"].encode(), data)
            self.assertFalse(result["hits"][0]["adoption_allowed"])
            self.assertIn("unreviewed", result["hits"][0]["purpose"])
            self.assertEqual(result["wire_delivery"], "not_attempted")
            with self.assertRaisesRegex(ValueError, "host admission"):
                query_collection(root, root/"index", "hashing", capability="generation")

    def test_budget_omits_whole_file_and_unlicensed_code_remains_metadata(self):
        from sylph_tr.rag.paper_collection import build_collection, query_collection
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest, _ = self.fixture(root)
            build_collection(root, manifest, root/"index")
            result = query_collection(root, root/"index", "hashing", max_chars=5)
            self.assertEqual(result["characters_used"], 0)
            self.assertNotIn("text", result["hits"][0])
            self.assertFalse(result["hits"][0]["included_complete_file"])
            other = query_collection(root, root/"index", "quantum")
            self.assertEqual(other["hits"], [])
            self.assertEqual(other["paper_references"][0]["code_status"], "license_pending")

    def test_exact_duplicates_keep_source_aliases(self):
        from sylph_tr.rag.paper_collection import build_collection, query_collection
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest, _ = self.fixture(root, duplicate=True)
            built = build_collection(root, manifest, root/"index")
            self.assertEqual(built["counts"]["unique_code_files"], 1)
            hit = query_collection(root, root/"index", "hashing")["hits"][0]
            self.assertEqual(len(hit["origins"]), 2)

    def test_repository_identity_retrieves_code_without_changing_source_text(self):
        from sylph_tr.rag.paper_collection import build_collection, query_collection
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest, data = self.fixture(root)
            self.assertNotIn(b"protocol", data.lower())
            built = build_collection(root, manifest, root/"index")
            hits = query_collection(root, root/"index", "protocol")["hits"]
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["text"].encode(), data)
            self.assertEqual(hits[0]["origins"][0]["repository"], "https://github.com/example/protocol")
            self.assertFalse(hits[0]["adoption_allowed"])
            self.assertEqual(built["retrieval_projection"]["version"], "paper-source-identity/v2")

    def test_source_license_and_index_corruption_fail_closed(self):
        from sylph_tr.rag.paper_collection import build_collection, query_collection
        for name in ["raw/model.spthy", "raw/LICENSE", "index/papers.sqlite3", "index/sources.json"]:
            with self.subTest(artifact=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                manifest, _ = self.fixture(root)
                build_collection(root, manifest, root/"index")
                path = root/name
                path.write_bytes(path.read_bytes()+b"corruption")
                with self.assertRaises(ValueError):
                    query_collection(root, root/"index", "hashing")

    def test_no_overwrite_and_no_completion_marker_for_invalid_input(self):
        from sylph_tr.rag.paper_collection import build_collection
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest, _ = self.fixture(root)
            build_collection(root, manifest, root/"index")
            with self.assertRaises(FileExistsError):
                build_collection(root, manifest, root/"index")
            (root/"raw/LICENSE").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                build_collection(root, manifest, root/"new-index")
            self.assertFalse((root/"new-index/manifest.json").exists())

    def test_invalid_paths_and_malformed_queries_are_rejected(self):
        from sylph_tr.rag.paper_collection import relative_path, build_collection, query_collection
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ["../escape", "/absolute", "C:/escape", "raw\\escape", "NUL.txt", "raw/x."]:
                with self.subTest(path=name), self.assertRaises(ValueError):
                    relative_path(root, name)
            manifest, _ = self.fixture(root)
            build_collection(root, manifest, root/"index")
            for query in ["", " ", "x"*16385, "!!!"]:
                with self.subTest(query=query[:20]), self.assertRaises(ValueError):
                    query_collection(root, root/"index", query)


if __name__ == "__main__":
    unittest.main()


def test_paper_runtime_rejects_rehashed_index_body_not_matching_source(tmp_path):
    import sqlite3
    import pytest
    from sylph_tr.rag.paper_collection import digest, json_bytes
    from sylph_tr.rag.paper_reference_runtime import PaperReferenceIndex
    paper_runtime_fixture(tmp_path)
    database = tmp_path / "index/papers.sqlite3"
    with sqlite3.connect(database) as db:
        key, raw = db.execute("SELECT id,body FROM documents").fetchone()
        row = json.loads(raw)
        row["text"] += "\n// text absent from the pinned licensed source\n"
        db.execute("UPDATE documents SET body=? WHERE id=?", (json.dumps(row), key))
    manifest_path = tmp_path / "index/manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest["artifacts"]["papers.sqlite3"] = digest(database.read_bytes())
    manifest_path.write_bytes(json_bytes(manifest))
    config = tmp_path / "knowledge_base/paper_artifacts/runtime.json"
    runtime = json.loads(config.read_bytes())
    runtime["index_manifest_sha256"] = digest(manifest_path.read_bytes())
    config.write_bytes(json_bytes(runtime))
    with pytest.raises(ValueError, match="licensed source"):
        PaperReferenceIndex(tmp_path)


def paper_runtime_fixture(root):
    from sylph_tr.rag.paper_collection import build_collection, digest, json_bytes
    manifest, data = PaperCodeCollectionTests().fixture(root)
    build_collection(root, manifest, root / "index")
    config = root / "knowledge_base/paper_artifacts/runtime.json"
    config.parent.mkdir(parents=True)
    config.write_bytes(json_bytes({"schema_version": "sylph-tr.paper-reference-runtime/1",
        "authority": "explanation_only", "index": "index",
        "index_manifest_sha256": digest((root / "index/manifest.json").read_bytes())}))
    return data


def test_paper_modes_keep_bm25_independent_and_neural_prerequisites_explicit(tmp_path):
    import pytest
    from sylph_tr.rag.paper_reference_runtime import PaperReferenceIndex
    paper_runtime_fixture(tmp_path)
    index = PaperReferenceIndex(tmp_path)
    assert index.diagnostic("protocol", mode="bm25_only")["hits"]
    assert index._neural is None
    for mode in ("neural_only", "hybrid"):
        with pytest.raises(ValueError, match="not configured"):
            index.ranked("protocol", [], mode=mode)
    with pytest.raises(ValueError, match="non-negative"):
        index.diagnostic("protocol", token_budget=-1)
    index.close()
    with pytest.raises(RuntimeError, match="closed"):
        index.diagnostic("protocol")


def test_paper_host_configuration_pointer_requires_new_instance(tmp_path, monkeypatch):
    import threading
    import pytest
    from types import SimpleNamespace
    from sylph_tr.rag.paper_reference_runtime import paper_index_for_host
    paper_runtime_fixture(tmp_path)
    monkeypatch.setenv("SYLPH_TR_PAPER_RAG_ENABLED", "1")
    monkeypatch.delenv("SYLPH_TR_PAPER_RAG_CONFIG", raising=False)
    host = SimpleNamespace(repository_root=tmp_path, _rag_lock=threading.RLock())
    first = paper_index_for_host(host)
    other = tmp_path / "other.json"
    other.write_bytes(first.config_bytes)
    monkeypatch.setenv("SYLPH_TR_PAPER_RAG_CONFIG", str(other))
    with pytest.raises(ValueError, match="pointer changed"):
        paper_index_for_host(host)
    first.close()


def test_paper_runtime_filters_sources_before_ranking_and_keeps_conditions_pending(tmp_path):
    from sylph_tr.rag.paper_reference_runtime import PaperReferenceIndex
    from sylph_tr.rag.benchmark_rag_isolation import resolve_public_rag_policy
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
    data = paper_runtime_fixture(tmp_path)
    index = PaperReferenceIndex(tmp_path)
    manifest = index.merge_ordinary_manifest({})
    policy = resolve_public_rag_policy(host_manifest=manifest)
    catalog = index.select_public_catalog("protocol", [], policy, phase="initial")
    assert len(catalog) == 1 and catalog[0]["reference_text"].encode() == data
    context = prepare_retrieval_search_context(natural_language="protocol hashing", phase="initial", candidate_id="paper:1",
        rag_enabled=True, trusted_catalog=catalog, benchmark_policy=policy)
    validate_retrieval_search_context(context, benchmark_policy=policy)
    assert context["ranking"]["compatibility"][catalog[0]["document_id"]]["status"] == "conditional"
    assert context["prompt_context"]["advisory_knowledge_guidance"]["documents"][0]["usage"] == "explanation_only"
    manifest["tasks"]["ordinary"]["excluded_source_ids"] = ["paper-fixture"]
    blocked = resolve_public_rag_policy(host_manifest=manifest)
    assert index.select_public_catalog("protocol", [], blocked, phase="repair") == []


def test_paper_runtime_zero_budget_and_live_source_changes_fail_closed(tmp_path):
    import pytest
    from sylph_tr.rag.paper_reference_runtime import PaperReferenceIndex
    paper_runtime_fixture(tmp_path)
    from sylph_tr.rag.hybrid import HybridTamarinRetriever
    unloaded = HybridTamarinRetriever.__new__(HybridTamarinRetriever)
    unloaded.root = tmp_path
    assert unloaded._paper_references()["configured"]
    assert not hasattr(unloaded, "_paper_reference_index")
    index = PaperReferenceIndex(tmp_path)
    empty = index.diagnostic("protocol", max_chars=0)
    assert empty["hits"] == [] and empty["omissions"] and empty["characters_used"] == 0
    (tmp_path / "raw/model.spthy").write_bytes(b"changed")
    with pytest.raises(ValueError, match="changed"):
        index.diagnostic("protocol")
    with pytest.raises(ValueError, match="mismatch"):
        PaperReferenceIndex(tmp_path)


def test_paper_runtime_uses_bounded_canonical_projection_and_wire_binding(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import sys
    from sylph_tr.runtime.api.server import BenchmarkApiRuntime
    from sylph_tr.verification.model_call_evidence import canonical_guidance_delivery, retrieval_context_binding
    from sylph_tr.hashing import canonical_sha256
    paper_runtime_fixture(tmp_path)
    monkeypatch.setenv("SYLPH_TR_PAPER_RAG_ENABLED", "1")
    runtime = BenchmarkApiRuntime(repository_root=tmp_path, cases_path=tmp_path/"cases", artifacts_root=tmp_path/"artifacts",
        tamarin=sys.executable, codex_cli_path=str(tmp_path/"NO_MODEL"), deepseek_api_key="NO_CALL",
        public_rag_manifest={}, trusted_public_rag_catalog=[])
    job = SimpleNamespace(workflow_id="paper-task", benchmark_mode=False, excluded_family_ids=[],
        text_rag_enabled=True, retrieval_scope="public_and_atomic", document_contract=None, task_mode="model_existing")
    try:
        for phase in ("initial", "retry", "repair"):
            packet = runtime._build_workflow_retrieval(job, phase=phase, natural_language="protocol hashing")
            guidance = runtime._workflow_prompt_guidance(job, packet)
            audit = runtime._workflow_retrieval_context(job, packet)["query_context"]["paper_recall"]
            assert audit["ranking"]["mode"] == "bm25_only"
            assert guidance["retrieval_search_binding"]["paper_recall_sha256"] == canonical_sha256(audit)
            assert packet["retrieved_units"][0]["adoption_allowed"] is False
            messages = [{"role":"user", "content":json.dumps(guidance)}]
            delivery = canonical_guidance_delivery(messages, packet, provider_called=False, transport_completed=False)
            assert delivery["prepared_context_matches_actual"] and delivery["retrieval_context_bound"]
            assert delivery["status"] == "not_sent"
            assert delivery["phase"] == phase and delivery["candidate_id"].startswith("paper-task:")
            assert packet["retrieved_units"][0]["document_id"] in delivery["delivered_ids"]
            tampered = dict(delivery["prompt_context"])
            tampered["retrieved_cross_family_semantics"] = [dict(packet["retrieved_units"][0], adoption_allowed=True)]
            assert not retrieval_context_binding(tampered, packet)[0]
        suppressed = runtime._build_workflow_retrieval(job, phase="repair", natural_language="protocol", suppress_retrieval=True)
        assert not suppressed["retrieved_units"] and not suppressed["retrieved_atomic_operators"]
        job.text_rag_enabled = False
        closed = runtime._build_workflow_retrieval(job, phase="initial", natural_language="protocol")
        assert not closed["retrieved_units"] and not closed["retrieved_atomic_operators"]
        # The collection is unclassified for family isolation: do not infer
        # benchmark qualification from a working ordinary reference channel.
        job.text_rag_enabled = True
        job.excluded_family_ids = ["held-out-family"]
        job.workflow_id = "excluded-task"
        assert not runtime._build_workflow_retrieval(job, phase="initial", natural_language="protocol")["retrieved_units"]
        job.workflow_id, job.benchmark_mode, job.excluded_family_ids = "benchmark-task", True, []
        monkeypatch.setattr(runtime._contract_store, 'load', lambda _identity: {'task_id':'frozen-task',
            'benchmark_rag_manifest':{'schema_version':'sylph-tr.benchmark-rag-policy/1.0', 'policy_version':'fixture/1',
                'family_aliases':{}, 'tasks':{'frozen-task':{'target_family_ids':['held-out-family']}}, 'documents':[]}})
        isolated = runtime._build_workflow_retrieval(job, phase="initial", natural_language="protocol")
        assert not isolated['retrieved_units'] and isolated['task_id'] == 'frozen-task'
    finally:
        runtime.close()


def test_paper_parent_alias_cannot_bypass_host_counterexample_or_exclusion(tmp_path):
    from copy import deepcopy
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.rag.paper_reference_runtime import PaperReferenceIndex
    from sylph_tr.rag.benchmark_rag_isolation import resolve_public_rag_policy
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context
    paper_runtime_fixture(tmp_path)
    index = PaperReferenceIndex(tmp_path)
    for reason in ('counterexample', 'host_exclusion'):
        base = deepcopy(next(iter(index.public_rows.values())))
        base['document_id'] = base['pilot_id'] = 'existing-host-reference'
        if reason == 'counterexample':
            base['knowledge']['reference_role'] = 'counterexample'
        manifest = {'schema_version':'sylph-tr.benchmark-rag-policy/1.0', 'policy_version':'alias-test/1',
            'family_aliases':{}, 'tasks':{'ordinary':{'usage':'ordinary','target_family_ids':[],
                'excluded_document_ids':[base['document_id']] if reason == 'host_exclusion' else []}},
            'documents':[{'document_id':base['document_id'],'kind':'protocol_unit','family_ids':[base['family_id']],
                'source_ids':base['source_ids'],'content_sha256':canonical_sha256(base),'derived_from':[]}]}
        policy = resolve_public_rag_policy(host_manifest=index.merge_ordinary_manifest(manifest))
        catalog = index.select_public_catalog('protocol hashing', [base], policy, phase='initial')
        context = prepare_retrieval_search_context(natural_language='protocol hashing', phase='initial',
            candidate_id='alias:'+reason, rag_enabled=True, trusted_catalog=catalog, benchmark_policy=policy)
        assert context['retrieval']['retrieved_units'] == [], reason


def test_suppressed_paper_channel_never_initializes_or_queries_unavailable_sources(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import sys
    import pytest
    from sylph_tr.runtime.api.server import BenchmarkApiRuntime
    data = paper_runtime_fixture(tmp_path)
    monkeypatch.setenv("SYLPH_TR_PAPER_RAG_ENABLED", "1")
    source = tmp_path / "raw/model.spthy"
    source.write_bytes(b"unavailable")
    runtime = BenchmarkApiRuntime(repository_root=tmp_path, cases_path=tmp_path/"cases", artifacts_root=tmp_path/"artifacts",
        tamarin=sys.executable, codex_cli_path=str(tmp_path/"NO_MODEL"), public_rag_manifest={}, trusted_public_rag_catalog=[])
    job = SimpleNamespace(workflow_id="cold-suppressed", benchmark_mode=False, excluded_family_ids=[],
        text_rag_enabled=True, retrieval_scope="public_and_atomic", document_contract=None, task_mode="model_existing")
    try:
        cold = runtime._build_workflow_retrieval(job, phase="repair", natural_language="protocol", suppress_retrieval=True)
        guide = runtime._workflow_prompt_guidance(job, cold)
        assert not cold["retrieved_units"] and not cold["retrieved_atomic_operators"]
        assert guide["retrieved_cross_family_semantics"] == []
        assert not hasattr(runtime, "_paper_reference_index")
        with pytest.raises(ValueError, match="mismatch"):
            runtime._build_workflow_retrieval(job, phase="retry", natural_language="protocol")
        source.write_bytes(data)
        job.workflow_id = "warm-suppressed"
        initial = runtime._build_workflow_retrieval(job, phase="initial", natural_language="protocol")
        assert initial["retrieved_units"]
        source.write_bytes(b"changed after initial preparation")
        closed = runtime._build_workflow_retrieval(job, phase="repair", natural_language="protocol", suppress_retrieval=True)
        assert not closed["retrieved_units"] and not closed["retrieved_atomic_operators"]
        assert runtime._workflow_prompt_guidance(job, closed)["retrieved_cross_family_semantics"] == []
        with pytest.raises(ValueError, match="changed"):
            runtime._build_workflow_retrieval(job, phase="retry", natural_language="protocol")
    finally:
        runtime.close()
