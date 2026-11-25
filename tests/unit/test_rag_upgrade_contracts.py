"""Public compatibility and whole-unit context regressions; no model/prover."""
from copy import deepcopy
import json
from pathlib import Path
import sqlite3

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from sylph_tr.rag.benchmark_rag_isolation import resolve_public_rag_policy
from sylph_tr.rag.semantic_action_rag import build_ranked_semantic_action_retrieval
from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
from sylph_tr.rag.context_packages import ContextPackager
from sylph_tr.rag.deployment import load_release, assert_release_unchanged, REQUIRED_COMPONENTS


def public_row(**assumptions):
    return {"document_id": "public:fragment", "pilot_id": "public:fragment", "family_id": "public-family",
            "source_ids": ["test:public"], "semantic_intent": "signature nonce state binding",
            "forbidden_oracle_material_present": False, "proof_authority": "none",
            "knowledge": {"schema_version": "sylph-tr.public-knowledge/2.0", "kind": "modeling_fragment",
                "evidence_level": "reference_only", "proof_scope": "none", "allowed_uses": ["generation", "repair"],
                "operator_ids": ["sign"], "assumptions": assumptions}}


def policy(row):
    return resolve_public_rag_policy(host_manifest={"schema_version": "sylph-tr.benchmark-rag-policy/1.0",
        "policy_version": "upgrade-test/1", "family_aliases": {},
        "tasks": {"ordinary": {"usage": "ordinary", "target_family_ids": []}},
        "documents": [{"document_id": row["document_id"], "kind": "protocol_unit", "family_ids": [row["family_id"]],
            "source_ids": row["source_ids"], "content_sha256": canonical_sha256(row), "derived_from": []}]})


def environment(timing=None):
    return {"keys": [{"id": "SigningKey", "kind": "signing_private", "owner": "Alice", "trust_source": "registered"}],
            "threat_model": {"network": "active_dolev_yao", "compromises": [] if timing is None else [
                {"id": "Reveal", "key_id": "SigningKey", "timing": timing}]}}


def test_explicit_key_reveal_conflict_never_reaches_ranking():
    row = public_row(compromise="no_key_reveal")
    out = build_ranked_semantic_action_retrieval(natural_language="signature nonce", requirement_environment=environment("any_time"),
        trusted_catalog=[row], benchmark_policy=policy(row))
    assert out["ranking"]["compatibility"][row["document_id"]]["reason"] == "compromise_conflict"
    assert out["ranking"]["collections"]["units"]["candidate_count"] == 0
    assert out["retrieval"]["retrieved_units"] == []


def test_unknown_conditions_cannot_become_typed_mechanism_advice():
    row = public_row(equational_theories=["diffie-hellman"])
    out = build_ranked_semantic_action_retrieval(natural_language="signature nonce", requirement_environment=environment(),
        trusted_catalog=[row], benchmark_policy=policy(row))
    assert out["ranking"]["compatibility"][row["document_id"]]["status"] == "conditional"
    assert out["retrieval"]["retrieved_units"] == []


def test_ordinary_signing_theory_is_checked_against_public_host_contract():
    row = public_row(equational_theories=["signing"], compromise="none", signature_theory="signing",
                     key_kind="signing_private", role_id="Alice", trust_source="registered")
    result = knowledge_eligibility(row, environment(), phase="initial", operator_ids=["sign"])
    assert result["status"] == "conditional"
    assert "target_operator_bindings" in result["pending"]
    assert "equational_theories" not in result["pending"]
    row["knowledge"]["assumptions"]["equational_theories"] = ["revealing-signing"]
    assert knowledge_eligibility(row, environment(), phase="initial", operator_ids=["sign"])["reason"] == "equational_theory_conflict"


@pytest.mark.parametrize("phase", ["initial", "retry", "repair"])
def test_explanation_reference_is_explicit_and_bound_for_every_phase(phase):
    row = public_row(compromise="unknown")
    row["knowledge"].update(advice_class="explanation_only", operator_ids=[])
    context = prepare_retrieval_search_context(natural_language="signature nonce state", candidate_id="candidate:" + phase,
        phase=phase, rag_enabled=True, trusted_catalog=[row], benchmark_policy=policy(row))
    assert context["prompt_context"]["retrieved_cross_family_semantics"] == [row]
    guide = context["prompt_context"]["advisory_knowledge_guidance"]
    assert guide["documents"][0]["usage"] == "explanation_only"
    validate_retrieval_search_context(context, benchmark_policy=policy(row))
    closed = prepare_retrieval_search_context(natural_language="signature nonce state", candidate_id="closed",
        phase=phase, rag_enabled=False, trusted_catalog=[row], benchmark_policy=policy(row))
    assert closed["prompt_context"]["retrieved_cross_family_semantics"] == []
    assert "advisory_knowledge_guidance" not in closed["prompt_context"]


def test_context_budget_omits_whole_source_unit(tmp_path):
    active = tmp_path / "knowledge_base/active"
    active.mkdir(parents=True)
    row = {"chunk_id": "rule-1", "source_path": "public.spthy", "source_sha256": "a" * 64,
           "kind": "rule", "text": "rule Commit: [ State(nonce) ] --[ Accepted(nonce) ]-> [ Out(nonce) ]"}
    with sqlite3.connect(active / "tamarin_rag.sqlite3") as c:
        c.execute("CREATE TABLE chunks(metadata_json,source_path,source_sha256,chunk_id)")
        c.execute("INSERT INTO chunks VALUES(?,?,?,?)", (json.dumps(row), row["source_path"], row["source_sha256"], row["chunk_id"]))
    with sqlite3.connect(active / "model_catalog.sqlite3") as c:
        c.execute("CREATE TABLE models(model_id,source_path)")
        c.execute("CREATE TABLE dependency_edges(model_id,relation,from_node,to_node,symbol)")
        c.execute("INSERT INTO models VALUES('model','public.spthy')")
        c.executemany("INSERT INTO dependency_edges VALUES(?,?,?,?,?)", [
            ("model", "consumes_fact", "fact:State", "rule:Commit", "State"),
            ("model", "produces_fact", "rule:MissingProducer", "fact:State", "State")])
    packager = ContextPackager(tmp_path, "frozen-source")
    hit = {**row, "context_type": "code_example"}
    small = packager.package(hit, token_budget=2)
    assert small["text"] == "" and not small["context_package"]["eligible"]
    assert small["context_package"]["omitted_chunk_ids"] == ["rule-1"]
    full = packager.package(hit, token_budget=1000)
    assert row["text"] in full["text"]
    assert full["context_package"]["static_interface_check"]["complete_protocol_compiled"] is False
    assert full["context_package"]["unresolved_symbols"] == ["source_unit:rule:MissingProducer"]
    assert full["context_package"]["status"] == "bounded_reference"
    assert not full["context_package"]["mechanism_adoption_eligible"]


def test_structural_units_keep_indented_rule_tail_and_ignore_comment_declarations():
    from sylph_tr.rag.source_units import structural_units, surface_check
    text = """// rule ThisIsAComment:
    rule Commit [color=#aabbcc]:
      [ State(nonce, key) ] --[ Accepted(nonce, key) ]-> [ Done(nonce, key) ]
    // rule AnotherComment:
    rule Truncated:
      [ State("""
    units = structural_units(text)
    assert len(units) == 2
    first, last = units
    assert first["text"] == text[first["start_char"]:first["end_char"]]
    assert "Done(nonce, key)" in first["text"]
    assert first["surface_check"]["status"] == "bounded_surface_pass"
    assert "Accepted(nonce, key)" in first["surface_check"]["mechanism_summary"]["events"]
    assert last["surface_check"]["status"] == "fragment_or_mixed_units"
    assert surface_check(text, kind="rule")["status"] == "fragment_or_mixed_units"


def test_explicit_unknown_signature_theory_does_not_become_compatible():
    row = public_row(signature_theory="unknown")
    result = knowledge_eligibility(row, environment(), phase="initial", operator_ids=["sign"])
    assert result["status"] == "conditional" and result["permitted_advice"] == "explanation_only"


def test_unrelated_key_does_not_establish_a_signature_theory():
    row = public_row(signature_theory="signing")
    target = {"keys": [{"id": "EncryptionKey", "kind": "decryption_private", "owner": "Alice"}]}
    result = knowledge_eligibility(row, target, phase="initial", operator_ids=["sign"])
    assert result["status"] == "conditional" and "signature_theory" in result["pending"]


def test_missing_signing_conditions_are_not_a_compatible_mechanism():
    row = public_row()
    result = knowledge_eligibility(row, environment(), phase="initial", operator_ids=["sign"])
    assert result["status"] == "conditional"
    assert {"applicability_not_encoded", "key_kind", "signature_theory", "compromise"} <= set(result["pending"])


def test_omitted_public_unit_is_also_absent_from_delivered_condition_guidance(monkeypatch):
    from sylph_tr.generation.search import retrieval_search as shared
    row = public_row(compromise="unknown")
    row["knowledge"].update(advice_class="explanation_only", operator_ids=[], reference_fragment="nonce signature " * 100)
    context = prepare_retrieval_search_context(natural_language="signature nonce", candidate_id="bounded",
        phase="initial", rag_enabled=True, trusted_catalog=[row], benchmark_policy=policy(row))
    monkeypatch.setattr(shared, "PROMPT_CONTEXT_MAX_CHARS", context["delivery"]["actual_chars"] - 100)
    prompt, delivery = shared._prompt_projection(context["retrieval"], enabled=True, dependencies=None)
    assert delivery["omitted_document_ids"] == [row["document_id"]]
    assert prompt["retrieved_cross_family_semantics"] == []
    assert prompt["advisory_knowledge_guidance"]["documents"] == []


def release_fixture(root):
    from hashlib import sha256
    from sylph_tr.rag.deployment import STATIC_COMPONENT_PATHS
    artifacts = {}
    for index, name in enumerate(sorted(REQUIRED_COMPONENTS)):
        path = root / STATIC_COMPONENT_PATHS.get(name, "parts/" + str(index))
        path.parent.mkdir(parents=True, exist_ok=True)
        data = json.dumps({"encoding_contract": {"contract_sha256": "test-encoder"}}).encode() if name == "neural:manifest.json" else name.encode()
        path.write_bytes(data)
        artifacts[name] = {"path": str(path.relative_to(root)), "sha256": sha256(data).hexdigest()}
    store = root / "store"
    store.mkdir()
    for name in ("manifest.json", "metadata.sqlite3", "vectors.faiss"):
        original = artifacts["neural:" + name]
        (store / name).write_bytes((root / original["path"]).read_bytes())
        original["path"] = "store/" + name
    body = {"schema_version": "sylph-tr.rag-release/1.0", "encoding_contract_sha256": "test-encoder",
            "retrieval_defaults": {"graph_enabled": False},
            "paths": {"vector_store": "store", "public_catalog": artifacts["public_catalog"]["path"],
                      "public_manifest": artifacts["public_manifest"]["path"], "model_cache": "cache"}, "artifacts": artifacts}
    manifest = {**body, "release_sha256": canonical_sha256(body)}
    path = root / "release.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path, manifest


def test_release_cache_does_not_hide_modified_index(tmp_path):
    path, manifest = release_fixture(tmp_path)
    loaded = load_release(tmp_path, filename=str(path))
    (tmp_path / "store/vectors.faiss").write_bytes(b"changed-index")
    with pytest.raises(ValueError, match="changed"):
        assert_release_unchanged(tmp_path, loaded)
    with pytest.raises(ValueError, match="changed"):
        load_release(tmp_path, filename=str(path))


def test_cli_and_api_release_pointer_can_be_disabled_for_controlled_comparisons(tmp_path, monkeypatch):
    path, manifest = release_fixture(tmp_path)
    (tmp_path / ".env").write_text('SYLPH_TR_RAG_RELEASE="release.json"\n', encoding="utf-8")
    monkeypatch.delenv("SYLPH_TR_RAG_RELEASE", raising=False)
    assert load_release(tmp_path)["release_sha256"] == manifest["release_sha256"]
    assert load_release(tmp_path)["retrieval_defaults"]["graph_enabled"] is False
    monkeypatch.setenv("SYLPH_TR_RAG_RELEASE", "")
    assert load_release(tmp_path) is None


def test_release_rejects_mixed_vector_path_even_after_manifest_rehash(tmp_path):
    path, manifest = release_fixture(tmp_path)
    manifest["paths"]["vector_store"] = "parts"
    manifest["release_sha256"] = canonical_sha256({k: v for k, v in manifest.items() if k != "release_sha256"})
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises((ValueError, FileNotFoundError)):
        load_release(tmp_path, filename=str(path))


def test_release_cannot_hash_an_unused_static_index_in_place_of_the_runtime_index(tmp_path):
    path, manifest = release_fixture(tmp_path)
    source = tmp_path / manifest["artifacts"]["active_chunks"]["path"]
    other = tmp_path / "unused.sqlite3"
    other.write_bytes(source.read_bytes())
    manifest["artifacts"]["active_chunks"]["path"] = "unused.sqlite3"
    manifest["release_sha256"] = canonical_sha256({k: v for k, v in manifest.items() if k != "release_sha256"})
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="static component path"):
        load_release(tmp_path, filename=str(path))


def test_cohort_owns_encoder_and_detects_changes_without_reencoding(tmp_path):
    from hashlib import sha256
    from sylph_tr.rag.deployment import (COHORT_SCHEMA, STATIC_COMPONENT_PATHS,
        SOURCE_COMPONENT_PATHS, REPORT_COMPONENT_PATHS, governance_dependencies)
    path, manifest = release_fixture(tmp_path)
    manifest["schema_version"] = COHORT_SCHEMA
    manifest["paths"].update(data_root="cohort", model_cache="cohort/encoder-cache")
    components = {**STATIC_COMPONENT_PATHS, **SOURCE_COMPONENT_PATHS,
                  **REPORT_COMPONENT_PATHS, **governance_dependencies(tmp_path)}
    for name, relative in components.items():
        target = tmp_path / "cohort" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.write_bytes(name.encode())
        manifest["artifacts"][name] = {"path": target.relative_to(tmp_path).as_posix(),
                                      "sha256": sha256(target.read_bytes()).hexdigest()}
    weight = tmp_path / "cohort/encoder-cache/snapshot/model.onnx"
    weight.parent.mkdir(parents=True)
    weight.write_bytes(b"frozen encoder")
    manifest["artifacts"]["encoder:snapshot/model.onnx"] = {
        "path": weight.relative_to(tmp_path).as_posix(), "sha256": sha256(weight.read_bytes()).hexdigest()}
    manifest["release_sha256"] = canonical_sha256({k: v for k, v in manifest.items() if k != "release_sha256"})
    path.write_text(json.dumps(manifest), encoding="utf-8")
    loaded = load_release(tmp_path, filename=str(path))
    # The working cache is outside this cohort and cannot mutate its encoder.
    (tmp_path / "cache").mkdir()
    (tmp_path / "cache/model.onnx").write_bytes(b"unrelated next build")
    assert_release_unchanged(tmp_path, loaded)
    extra = weight.parent/'unexpected-cache-row.json'
    extra.write_bytes(b'{}')
    with pytest.raises(ValueError, match='file set changed'):
        assert_release_unchanged(tmp_path, loaded)
    extra.unlink()
    weight.write_bytes(b"replaced encoder")
    with pytest.raises(ValueError, match="changed"):
        assert_release_unchanged(tmp_path, loaded)
    with pytest.raises(ValueError, match="changed.*encoder"):
        load_release(tmp_path, filename=str(path))


def test_release_build_rejects_recursive_cache_destination_before_copying(tmp_path):
    from sylph_tr.rag.deployment import create_release
    with pytest.raises(ValueError, match="inside its input model cache"):
        create_release(tmp_path, output=tmp_path / "new/release.json", model_cache=tmp_path,
            vector_store=tmp_path / "absent-vectors", public_snapshot=tmp_path / "absent-public")
    assert not (tmp_path / "new/release-data").exists()


def test_generation_pilot_preparation_binds_actual_messages_and_spends_no_calls(tmp_path, monkeypatch):
    import importlib.util
    import sys
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("rag_pilot_contract_test", root / "tools/rag/run_generation_pilot.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    row = public_row(compromise="unknown")
    row["knowledge"].update(advice_class="explanation_only", operator_ids=[])
    manifest = policy(row).manifest
    requests = module.prepared([row], manifest)
    assert len(requests) == 6
    assert all(request["prepared_delivery"]["status"] == "not_sent" for request in requests)
    assert all(request["prepared_delivery"]["prepared_context_matches_actual"] for request in requests)
    assert all(request["prepared_delivery"]["retrieval_context_bound"] for request in requests)
    with pytest.raises(ValueError, match="sampling-attempt"):
        module.require_sampling_budget({"bounded_sampling_attempts": False})
    module.save_report(tmp_path / "report.json", {"model_calls": 0, "outer_attempts_started": 1,
        "records": [{"status": "in_flight_outcome_unknown"}]})
    monkeypatch.setattr(sys, "argv", [str(root / "tools/rag/run_generation_pilot.py"), "--execute",
        "--public-snapshot", str(tmp_path / "missing-catalog"), "--output", str(tmp_path)])
    with pytest.raises(ValueError, match="already started"):
        module.main()

def test_model_first_chinese_fallback_is_independent_of_property_templates():
    from sylph_tr.rag.model_level import ModelLevelIndex
    result = ModelLevelIndex(Path(__file__).resolve().parents[2]).retrieve("会话结束后长期私钥被偷也不能恢复旧会话密钥")
    assert result["hits"]
    assert result["query_normalization"]["strategy"] == "empty_raw_then_bilingual_lexicon"
    assert result["query_normalization"]["analyzer"]["config_sha256"]


def test_health_probe_is_version_bound_bounded_and_copies_results(monkeypatch):
    import threading
    from types import SimpleNamespace
    from unittest.mock import Mock
    from sylph_tr.rag import readiness
    now = [0]
    monkeypatch.setattr(readiness.time, "monotonic", lambda: now[0])
    engine = SimpleNamespace(corpus_hash="first", retrieve=Mock(return_value={"hits": ["source"]}))
    runtime = SimpleNamespace(rag=engine, _rag_probe_lock=threading.Lock())
    readiness.cached_retrieval_probe(runtime)["hits"].clear()
    assert readiness.cached_retrieval_probe(runtime)["hits"] == ["source"]
    assert engine.retrieve.call_count == 1
    engine.corpus_hash = "next"
    readiness.cached_retrieval_probe(runtime)
    assert engine.retrieve.call_count == 2
    now[0] = 61
    readiness.cached_retrieval_probe(runtime)
    assert engine.retrieve.call_count == 3


def test_public_snapshot_bytes_remain_source_bound_after_policy_rehash(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from sylph_tr.rag import public_snapshot
    from sylph_tr.rag.source_units import structural_units
    parent = "rule Commit: [ State(nonce) ] --[ Accepted(nonce) ]-> [ Done(nonce) ]"
    unit = structural_units(parent)[0]
    row = public_row(compromise="unknown")
    row["knowledge"].update(advice_class="explanation_only", operator_ids=[], reference_fragment=parent,
        provenance={"governance_document_id": "source", "human_review_claimed": False,
            "semantic_compatibility_reviewed": False, "governance_corpus_hash": "corpus",
            "source_path": "public.spthy", "source_sha256": "a" * 64, "chunk_id": "root",
            "unit_span": {key: unit[key] for key in ("start_char", "end_char", "position_base", "text_sha256")},
            "surface_check": unit["surface_check"]})
    governance = SimpleNamespace(corpus_hash="corpus", by_id={"source": {"allowed_capabilities": ["generation"],
        "document_id": "source",
        "license_verified": True, "source_repository": "test:public", "protocol_family": "public-family",
        "source_path": "public.spthy", "content_sha256": "a" * 64}})
    monkeypatch.setattr(public_snapshot, "KnowledgeGovernanceIndex", lambda _: governance)
    active = tmp_path / "knowledge_base/active"
    active.mkdir(parents=True)
    with sqlite3.connect(active / "tamarin_rag.sqlite3") as connection:
        connection.execute("CREATE TABLE chunks(chunk_id,source_path,source_sha256,metadata_json)")
        connection.execute("INSERT INTO chunks VALUES(?,?,?,?)", ("root", "public.spthy", "a" * 64, json.dumps({"text": parent})))
    snapshot = tmp_path / "public"
    snapshot.mkdir()
    def write():
        (snapshot / "catalog.json").write_text(json.dumps([row]), encoding="utf-8")
        manifest = policy(row).manifest
        manifest["documents"][0]["derived_from"] = ["source"]
        manifest["documents"].append({"document_id": "source", "kind": "protocol_unit", "family_ids": [row["family_id"]],
            "source_ids": row["source_ids"], "content_sha256": "a" * 64, "derived_from": []})
        (snapshot / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    write()
    assert public_snapshot.validate_public_snapshot(tmp_path, snapshot)["source_bound"]
    manifest = json.loads((snapshot / "manifest.json").read_text())
    manifest["tasks"]["ordinary"]["excluded_document_ids"] = ["source"]
    from sylph_tr.rag.benchmark_rag_isolation import filter_public_documents
    isolated = resolve_public_rag_policy(host_manifest=manifest)
    assert filter_public_documents([row], isolated) == ([], [row["document_id"]])
    row["knowledge"]["reference_fragment"] = parent.replace("Done(nonce)", "Done(key)")
    write()
    with pytest.raises(ValueError, match="source span"):
        public_snapshot.validate_public_snapshot(tmp_path, snapshot)


def test_deployment_pointer_rollback_preserves_each_environment_file(tmp_path, monkeypatch):
    import importlib.util
    import sys
    module_path = Path(__file__).resolve().parents[2] / "tools/rag/manage_rag_release.py"
    spec = importlib.util.spec_from_file_location("rag_release_pointer_test", module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "ROOT", tmp_path)
    release, _ = release_fixture(tmp_path)
    files = [tmp_path / "first.env", tmp_path / "second.env", tmp_path / "third.env"]
    original = [b"KEEP=first\r\n", b"KEEP=second\n", b"KEEP=unterminated-line"]
    for env, content in zip(files, original):
        env.write_bytes(content)
        monkeypatch.setattr(sys, "argv", [str(module_path), "activate", "--release", str(release), "--environment-file", str(env)])
        assert module.main() == 0
        assert content in env.read_bytes()
    for env, content in zip(files, original):
        monkeypatch.setattr(sys, "argv", [str(module_path), "rollback", "--release", str(release), "--environment-file", str(env)])
        assert module.main() == 0
        assert env.read_bytes() == content


@pytest.mark.parametrize('prefix,separator,ending', [('', '=', ''), ('  ', ' = ', '\r\n'), ('\ufeff', '=', '')])
def test_existing_pointer_format_roundtrips_without_duplicate_settings(tmp_path, monkeypatch, prefix, separator, ending):
    import importlib.util
    import sys
    module_path = Path(__file__).resolve().parents[2] / 'tools/rag/manage_rag_release.py'
    spec = importlib.util.spec_from_file_location('rag_pointer_format', module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, 'ROOT', tmp_path)
    release, _ = release_fixture(tmp_path)
    env = tmp_path/'format.env'
    original = (prefix+'SYLPH_TR_RAG_RELEASE'+separator+'"'+str(release)+'"'+ending).encode('utf-8')
    env.write_bytes(original)
    for action in ('activate', 'rollback'):
        monkeypatch.setattr(sys, 'argv', [str(module_path), action, '--release', str(release), '--environment-file', str(env)])
        assert module.main() == 0
        if action == 'activate':
            settings = [line for line in env.read_text(encoding='utf-8-sig').splitlines()
                        if line.partition('=')[0].strip() == 'SYLPH_TR_RAG_RELEASE']
            assert len(settings) == 1
    assert env.read_bytes() == original

