"""Root-cause regressions for advisory source purpose and host-bound interfaces."""
from copy import deepcopy
import hashlib
import json
import sqlite3
import threading

import pytest

from sylph_tr.rag.public_knowledge import knowledge_eligibility
from sylph_tr.rag.reference_context import reference_context
from sylph_tr.rag.semantic_action_rag import build_ranked_semantic_action_retrieval
from tests.unit.test_rag_upgrade_contracts import public_row, policy, environment


def eligible(row, target):
    return knowledge_eligibility(row, target, phase="initial", operator_ids=["sign", "consume_state", "load_state"])


def test_shared_key_and_unrelated_signer_cannot_jointly_satisfy_binding():
    row = public_row(signature_theory="signing", key_kind="shared", role_id="Alice",
                     trust_source="registered", compromise="none", equational_theories=["signing"])
    target = environment()
    target["keys"][0]["owner"] = "Bob"
    target["keys"].append({"id": "K", "kind": "shared", "owner": "Alice", "trust_source": "registered"})
    out = build_ranked_semantic_action_retrieval(natural_language="signature nonce", requirement_environment=target,
        trusted_catalog=[row], benchmark_policy=policy(row))
    assert out["ranking"]["compatibility"][row["document_id"]]["reason"] == "host_key_type_conflict"
    assert not out["retrieval"]["retrieved_units"]


def test_key_type_conflict_is_rejected_in_a_complete_host_valid_environment():
    from tests.unit.test_semantic_action_plan import base_environment
    from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
    target = base_environment()
    target["keys"].append({"id": "Shared", "kind": "shared", "owner": "Alice", "owners": ["Alice", "Bob"],
                           "trust_source": "initial"})
    target["threat_model"] = {"network": "active_dolev_yao", "compromises": []}
    target = validate_requirement_environment(target).normalized
    row = public_row(signature_theory="signing", key_kind="shared", role_id="Alice",
                     trust_source="initial", compromise="none", equational_theories=["signing"])
    assert eligible(row, target)["reason"] == "host_key_type_conflict"


@pytest.mark.parametrize("operator,persistent", [("consume_state", True), ("load_state", False)])
def test_state_mode_must_match_existing_atomic_contract(operator, persistent):
    row = public_row(state_id="S", persistent=persistent)
    row["knowledge"]["operator_ids"] = [operator]
    assert eligible(row, {"states": [{"id": "S", "persistent": persistent}]})["reason"] == "host_state_mode_conflict"


def test_state_accessor_conflict_uses_host_owner_constraint():
    from tests.unit.test_semantic_action_plan import base_environment
    target = base_environment()
    row = public_row(state_id="PendingChallenge", persistent=False)
    row["knowledge"]["operator_ids"] = ["consume_state"]
    row['knowledge']['ir_operations'] = [{'operator_id':'consume_state','role_id':'Alice',
        'operation':{'kind':'consume_state','state_id':'PendingChallenge'}}]
    result = eligible(row,target)
    assert result['reason']=='host_atomic_binding_conflict'
    assert result['diagnostic']['code']=='atomic.owner'


@pytest.mark.parametrize("field", ["preconditions", "negative_conditions", "state_effects", "inputs", "outputs", "abstractions"])
@pytest.mark.parametrize("advice_class", ["mechanism", "explanation_only"])
def test_unexecuted_conditions_cannot_be_silently_accepted(field, advice_class):
    row = public_row(signature_theory="signing", key_kind="signing_private", role_id="Alice",
                     trust_source="registered", compromise="none", equational_theories=["signing"])
    row["knowledge"][field] = ["additional source-specific requirement"]
    row["knowledge"]["advice_class"] = advice_class
    result = eligible(row, environment())
    assert result["status"] == "conditional"
    assert "unverified_metadata:" + field in result["pending"]


def test_multikey_target_requires_actual_binding_and_does_not_infer_session():
    row = public_row(signature_theory="signing", key_kind="signing_private", role_id="Alice",
                     trust_source="registered", compromise="after_commit", equational_theories=["signing"])
    target = environment("after_commit")
    target["keys"].append({**target["keys"][0], "id": "SecondKey"})
    result = eligible(row, target)
    assert {"exact_key_instance_binding", "target_operator_bindings", "compromise_completion_binding"} <= set(result["pending"])


def test_negative_comment_is_preserved_by_exact_source_span_without_name_heuristic():
    fragment = "rule InnocentName: [ In(h(x)) ] --> [ Out(x) ]"
    text = "theory T\nbegin\nbuiltins: hashing\n/* Failed to derive Variable(s): x */\n" + fragment + "\nend"
    rows = [{"kind": "complete_model", "chunk_id": "full", "source_sha256": "a" * 64, "text": text}]
    result = reference_context(rows, fragment)
    assert result["reference_role"] == "counterexample"
    for part in result["comments"]:
        assert text[part["start_char"]:part["end_char"]] == part["text"]
    assert reference_context([{**rows[0], "text": "theory T\nbegin\n" + fragment + "\nend"}], fragment)["reference_role"] == "unreviewed"


@pytest.mark.parametrize("phase", ["initial", "retry", "repair"])
def test_counterexample_is_never_generation_advice_in_any_phase(phase):
    row = public_row(compromise="unknown")
    row["knowledge"].update(advice_class="explanation_only", operator_ids=[], reference_role="counterexample")
    result = build_ranked_semantic_action_retrieval(natural_language="signature nonce", requirement_environment=environment(),
        trusted_catalog=[row], benchmark_policy=policy(row), phase=phase)
    assert not result["retrieval"]["retrieved_units"]


def test_legacy_conditions_cannot_gain_current_mechanism_authority():
    row = public_row()
    row["knowledge"]["schema_version"] = "sylph-tr.public-knowledge/1.0"
    assert eligible(row, environment())["permitted_advice"] == "explanation_only"


def test_frozen_projected_reference_requires_context_revalidation_before_reuse():
    row = public_row(compromise="unknown")
    row["knowledge"].update(advice_class="explanation_only", operator_ids=[],
        provenance={"governance_document_id": "old", "unit_span": {}})
    assert eligible(row, environment())["reason"] == "reference_context_requires_revalidation"


def test_isolation_peers_block_copies_in_both_directions_without_faking_derivation():
    from sylph_tr.rag.benchmark_rag_isolation import resolve_public_rag_policy, filter_public_documents
    from sylph_tr.hashing import canonical_sha256
    row = public_row(compromise="unknown")
    row["knowledge"].update(advice_class="explanation_only", operator_ids=[])
    manifest = policy(row).manifest
    record = manifest["documents"][0]
    record["isolation_peers"] = ["copy:source"]
    manifest["documents"].append({"document_id": "copy:source", "kind": "protocol_unit", "family_ids": ["heldout"],
        "source_ids": ["copy:repo"], "content_sha256": canonical_sha256("copy identity"), "derived_from": []})
    restricted = resolve_public_rag_policy(host_manifest=manifest, additional_excluded_family_ids=["heldout"])
    allowed, blocked = filter_public_documents([row], restricted)
    assert allowed == [] and row["document_id"] in blocked
    # Reverse direction is equally restrictive; no fake derived_from edge.
    manifest["documents"][1]["isolation_peers"] = [row["document_id"]]
    record.pop("isolation_peers")
    reverse = resolve_public_rag_policy(host_manifest=manifest, additional_excluded_family_ids=["heldout"])
    assert filter_public_documents([row], reverse)[0] == []
    assert all(not r["derived_from"] for r in manifest["documents"])


def test_current_host_validated_application_still_requires_contextual_validation():
    from tests.unit.test_semantic_action_plan import base_environment
    target = base_environment()
    target["threat_model"] = {"network": "active_dolev_yao", "compromises": []}
    row = public_row(signature_theory="signing", key_kind="signing_private", role_id="Alice",
                     trust_source="initial", compromise="none", equational_theories=["signing"])
    row["knowledge"]["ir_operations"] = [{"operator_id": "sign", "role_id": "Alice", "operation": {
        "kind": "sign_registered", "key_ref": "alice_sk", "message_ref": "auth_transcript", "output_ref": "alice_signature"}}]
    result = eligible(row, target)
    assert result["status"] == "conditional"
    assert result["binding_check"]["receipts"][0]["static_ports_passed"]
    assert result["pending"] == ["contextual_plan_and_dependency_validation"]
    changed = deepcopy(row)
    changed["knowledge"]["ir_operations"][0]["role_id"] = "Bob"
    assert eligible(changed, target)["reason"] == "host_atomic_binding_conflict"


@pytest.mark.parametrize("theory", ["diffie-hellman", "xor", "symmetric-encryption"])
def test_unestablished_equational_theories_stay_pending(theory):
    row = public_row(equational_theories=[theory])
    assert "equational_theories" in eligible(row, environment())["pending"]


def test_same_key_reveal_scope_is_not_confused_with_unrelated_role():
    row = public_row(key_kind="signing_private", role_id="Alice", trust_source="registered", compromise="no_key_reveal")
    target = environment()
    target["keys"].append({**target["keys"][0], "id": "BobKey", "owner": "Bob"})
    target["threat_model"]["compromises"] = [{"key_id": "BobKey", "timing": "any_time"}]
    assert eligible(row, target)["status"] == "conditional"
    target["threat_model"]["compromises"].append({"key_id": "SigningKey", "timing": "any_time"})
    assert eligible(row, target)["reason"] == "compromise_conflict"


def test_verification_advice_checks_the_paired_private_key_reveal():
    from tests.unit.test_semantic_action_plan import base_environment
    target = base_environment()
    target["threat_model"] = {"network": "active_dolev_yao", "compromises": [
        {"id": "Reveal", "key_id": "alice_sk", "timing": "any_time"}]}
    row = public_row(signature_theory="signing", key_kind="verification_public", role_id="Alice",
                     trust_source="registered", compromise="no_key_reveal", equational_theories=["signing"])
    row["knowledge"]["operator_ids"] = ["verify_signature"]
    from sylph_tr.rag.public_knowledge import knowledge_eligibility
    assert knowledge_eligibility(row, target, phase="initial", operator_ids=["verify_signature"])["reason"] == "compromise_conflict"


def test_verifier_actor_is_distinct_from_the_bound_key_owner():
    from tests.unit.test_semantic_action_plan import base_environment
    target = base_environment()
    target['threat_model'] = {'network':'active_dolev_yao','compromises':[]}
    row = public_row(signature_theory='signing',key_kind='verification_public',role_id='Alice',
        trust_source='registered',compromise='none',equational_theories=['signing'])
    row['knowledge']['operator_ids'] = ['verify_signature']
    row['knowledge']['ir_operations'] = [{'operator_id':'verify_signature','role_id':'Bob','operation':{
        'kind':'verify_registered_signature','key_ref':'alice_pk','message_ref':'auth_transcript',
        'signature_ref':'alice_signature','output_ref':'verified_auth'}}]
    result = knowledge_eligibility(row,target,phase='initial',operator_ids=['verify_signature'])
    assert result['status']=='conditional'
    assert result['binding_check']['receipts'][0]['static_ports_passed']
    assert result['permitted_advice']=='explanation_only'


def test_exact_source_recovery_closes_dependencies_and_detects_tampering(tmp_path):
    from sylph_tr.rag.context_packages import ContextPackager
    active = tmp_path / "knowledge_base/active"
    active.mkdir(parents=True)
    text = "theory T\nbegin\nrule Make: [ Fr(x) ] --> [ State(x) ]\nrule Use: [ State(x) ] --> [ Out(x) ]\nend"
    digest = hashlib.sha256(text.encode()).hexdigest()
    root = {"chunk_id": "root", "source_path": "T.spthy", "source_sha256": digest, "kind": "rule",
            "text": "rule Use: [ State(x) ] --> [ Out(x) ]"}
    with sqlite3.connect(active / "tamarin_rag.sqlite3") as c:
        c.execute("CREATE TABLE chunks(metadata_json,source_path,source_sha256,chunk_id)")
        c.execute("INSERT INTO chunks VALUES(?,?,?,?)", (json.dumps(root), "T.spthy", digest, "root"))
    with sqlite3.connect(active / "model_catalog.sqlite3") as c:
        c.execute("CREATE TABLE models(model_id,source_path)")
        c.execute("CREATE TABLE dependency_edges(model_id,relation,from_node,to_node,symbol)")
        c.execute("INSERT INTO models VALUES('T','T.spthy')")
        c.executemany("INSERT INTO dependency_edges VALUES(?,?,?,?,?)", [
            ("T", "produces_fact", "rule:Make", "fact:State", "State"),
            ("T", "consumes_fact", "fact:State", "rule:Use", "State")])
    source = tmp_path / "restored.spthy"
    source.write_bytes(text.encode())
    manifest = tmp_path / "recovered.json"
    manifest.write_text(json.dumps({"sources": [{"status": "restored", "path": source.name,
        "source_path": "T.spthy", "content_sha256": digest}]}), encoding="utf-8")
    package = ContextPackager(tmp_path, "test", recovered_manifest=manifest).package(
        {**root, "context_type": "code_example"}, token_budget=1000)["context_package"]
    assert package["eligible"] and package["unresolved_symbols"] == []
    assert any("recovered_source_span" in u and u["kind"] == "rule" for u in package["units"])
    assert package["mechanism_adoption_eligible"] is False
    source.write_text(text + "\n// changed", encoding="utf-8")
    with pytest.raises(ValueError, match="identity differs"):
        ContextPackager(tmp_path, "changed", recovered_manifest=manifest)


def test_close_cannot_clear_search_mappings_mid_query():
    from sylph_tr.rag.windowed_vector import WindowedNeuralVectorStore
    from collections import OrderedDict
    store = object.__new__(WindowedNeuralVectorStore)
    store._lock, store._closed = threading.RLock(), False
    store._cache, store._windows, store._documents = OrderedDict(), {}, {"alive": True}
    store.encoder = store.index = None
    entered, release, closed = threading.Event(), threading.Event(), threading.Event()
    def search(*args, **kwargs):
        entered.set()
        assert release.wait(3)
        assert store._documents == {"alive": True}
        return []
    store._search = search
    result = []
    thread = threading.Thread(target=lambda: result.append(store.search("nonce")))
    thread.start()
    assert entered.wait(3)
    closer = threading.Thread(target=lambda: (store.close(), closed.set()))
    closer.start()
    assert not closed.wait(.05)
    release.set()
    thread.join(3)
    closer.join(3)
    assert result == [[]] and closed.is_set()
    with pytest.raises(RuntimeError, match="closed"):
        store.search("nonce")


def test_hybrid_close_waits_for_whole_operation_and_rejects_new_queries():
    from sylph_tr.rag.hybrid import HybridTamarinRetriever, _live_operation
    retriever = object.__new__(HybridTamarinRetriever)
    retriever._resource_lock = threading.RLock()
    retriever._resource_condition = threading.Condition(retriever._resource_lock)
    retriever._active_operations, retriever._closed = 0, False
    entered, release, resource_closed = threading.Event(), threading.Event(), threading.Event()
    class Resource:
        def close(self):
            resource_closed.set()
    retriever.neural = Resource()
    @_live_operation
    def operation(self):
        entered.set()
        assert release.wait(3)
        assert not resource_closed.is_set()
    query = threading.Thread(target=lambda: operation(retriever))
    query.start()
    assert entered.wait(3)
    closer = threading.Thread(target=retriever.close)
    closer.start()
    assert not resource_closed.wait(.05)
    with pytest.raises(RuntimeError, match="closed"):
        operation(retriever)
    release.set()
    query.join(3)
    closer.join(3)
    assert resource_closed.is_set() and retriever._active_operations == 0


def test_liveness_observes_initialization_without_loading_or_querying():
    from sylph_tr.rag.readiness import lightweight_rag_state
    class Runtime:
        _rag, _rag_lock = None, threading.Lock()
        @property
        def rag(self):
            raise AssertionError("liveness must not initialize retrieval")
    runtime = Runtime()
    assert lightweight_rag_state(runtime)["state"] == "not_initialized"
    with runtime._rag_lock:
        assert lightweight_rag_state(runtime)["state"] == "initializing"
    assert lightweight_rag_state(runtime)["actual_model_delivery_attested"] is False


def test_cached_health_cannot_hide_a_changed_release(tmp_path):
    import time
    from types import SimpleNamespace
    from tests.unit.test_rag_upgrade_contracts import release_fixture
    from sylph_tr.rag.deployment import load_release
    from sylph_tr.runtime.api.runtime_readiness import health
    path,_ = release_fixture(tmp_path)
    loaded = load_release(tmp_path,filename=str(path))
    runtime = SimpleNamespace(repository_root=tmp_path,_rag_release=loaded,
        _readiness_cache=(time.monotonic(),{'status':'ok','checks':{'rag':{'ready':True}}}),
        _task_executor=SimpleNamespace(stats=lambda:{}))
    (tmp_path/'store/vectors.faiss').write_bytes(b'changed release vector')
    status,payload = health(runtime,_ports=None)
    assert int(status)==503 and payload['checks']['rag']['ready'] is False
    assert runtime._readiness_cache is None


@pytest.mark.parametrize("query", ["", "   ", None, "x" * 16385])
def test_malformed_or_oversized_queries_fail_before_encoding(query):
    from sylph_tr.rag.windowed_vector import WindowedNeuralVectorStore
    store = object.__new__(WindowedNeuralVectorStore)
    with pytest.raises(ValueError, match="nonempty"):
        store.search(query)
    from sylph_tr.rag.hybrid import HybridTamarinRetriever
    # Validate before any engine is opened, including BM25-only requests.
    with pytest.raises(ValueError, match="nonempty"):
        HybridTamarinRetriever.retrieve.__wrapped__(None, query=query,
            obligation_ids=[], channel_mode="bm25_only")


def test_direct_window_store_rejects_metadata_tampering_before_loading_encoder(tmp_path):
    from sylph_tr.rag.neural_vector import NeuralVectorStore
    metadata = tmp_path / "metadata.sqlite3"
    metadata.write_bytes(b"original metadata")
    (tmp_path / "manifest.json").write_text(json.dumps({"schema_version": "2.0", "artifacts_sha256": {
        "metadata.sqlite3": hashlib.sha256(metadata.read_bytes()).hexdigest()}}), encoding="utf-8")
    metadata.write_bytes(b"changed metadata")
    with pytest.raises(ValueError, match="metadata hash"):
        NeuralVectorStore(tmp_path)


def test_query_checks_complete_contract_before_loading_vectors(tmp_path, monkeypatch):
    from sylph_tr.rag import windowed_vector
    metadata = tmp_path/'metadata.sqlite3'
    metadata.write_bytes(b'identity-bound metadata fixture')
    contract = {'schema_version':'sylph-tr.encoding-windows/5.0', 'contract_sha256':'nominal-id',
                'dependencies':{'faiss-cpu':'recorded-runtime'}, 'build_implementation_sha256':'a'*64}
    (tmp_path/'manifest.json').write_text(json.dumps({'encoding_contract':contract,
        'artifacts_sha256':{'metadata.sqlite3':hashlib.sha256(metadata.read_bytes()).hexdigest()}}),encoding='utf-8')
    changed = {**contract, 'dependencies':{'faiss-cpu':'different-runtime'}}
    monkeypatch.setattr(windowed_vector,'encoding_contract',lambda *a,**k:(changed,None))
    monkeypatch.setattr(windowed_vector,'_imports',lambda:pytest.fail('backend loaded before contract rejection'))
    with pytest.raises(ValueError,match='query encoder contract differs'):
        windowed_vector.WindowedNeuralVectorStore(tmp_path,model_cache=tmp_path)


def test_packed_recovery_keeps_identity_and_checks_rows_on_cold_read(tmp_path):
    from sylph_tr.rag.recovered_sources import RecoveredSources
    text = "theory T\nbegin\nrule R: [ Fr(x) ] --> [ Out(x) ]\nend"
    digest = hashlib.sha256(text.encode()).hexdigest()
    store = tmp_path / "sources.sqlite3"
    with sqlite3.connect(store) as c:
        c.execute("CREATE TABLE sources(source_path,source_sha256,text)")
        c.execute("INSERT INTO sources VALUES(?,?,?)", ("T.spthy", digest, text))
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"source_store": store.name,
        "source_store_sha256": hashlib.sha256(store.read_bytes()).hexdigest(),
        "sources": [{"status": "restored", "source_path": "T.spthy", "content_sha256": digest}]}), encoding="utf-8")
    recovery = RecoveredSources(tmp_path, manifest)
    assert recovery.read("T.spthy", digest)["text"] == text
    assert recovery.read("other.spthy", digest) is None
    with sqlite3.connect(store) as c:
        c.execute("UPDATE sources SET text='changed source'")
    with pytest.raises(ValueError, match="bytes changed"):
        recovery.read("T.spthy", digest)


def test_retrieval_evaluation_retains_cancelled_attempt_and_unrun_plan(monkeypatch):
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parents[2] / "tools/rag/evaluate_rag_upgrade.py"
    spec = importlib.util.spec_from_file_location("rag_evaluation_denominator", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    def evaluate_case(_retriever, case, _mode, _policy):
        if case["query_id"] == "cancel":
            raise KeyboardInterrupt()
        return {"query_id": case["query_id"], "status": "retrieved", "recall_at_5": 1,
                "mrr_at_5": 1, "forbidden_document_hits": []}
    monkeypatch.setattr(module, "evaluate_case", evaluate_case)
    evidence = []
    with pytest.raises(KeyboardInterrupt):
        module.evaluate(None, [{"query_id": key} for key in ("first", "cancel", "unrun")],
            ["bm25_only", "hybrid"], checkpoint=lambda row: evidence.append(deepcopy(row)))
    attempted = evidence[-1]["bm25_only"]
    assert attempted["query_count"] == 3 and attempted["metric_denominator"] == 2
    assert attempted["retrieval_failures"] == 1 and attempted["not_run"] == 1
    assert attempted["mrr_at_5"] == .5
    assert evidence[-1]["hybrid"]["metric_denominator"] == 0
    assert evidence[-1]["hybrid"]["recall_at_5"] is None


def test_current_candidate_host_checks_detect_repeated_state_consumption():
    from tests.unit.test_semantic_action_plan import base_environment, base_plan
    from sylph_tr.rag.advisory_binding import check_contextual_binding
    plan=base_plan()
    plan['steps'][-1]['operations'].insert(1,{'kind':'consume_state','state_id':'PendingChallenge'})
    result=check_contextual_binding({'ir_operations':[]},base_environment(),
        candidate_plan=plan,candidate_id='repeated-consume')
    assert result['local_check']['status']=='rejected'
    assert result['pending'] and not result['mechanism_adoption_approved']


def test_host_checked_advice_binding_cannot_reuse_another_candidate_operation():
    from tests.unit.test_semantic_action_plan import base_environment, base_plan
    from sylph_tr.rag.advisory_binding import check_contextual_binding
    plan=base_plan()
    metadata={'ir_operations':[{'operator_id':'sign','role_id':'Bob',
        'operation':deepcopy(plan['steps'][1]['operations'][2])}]}
    result=check_contextual_binding(metadata,base_environment(),candidate_plan=plan,candidate_id='new')
    assert result['local_check']['status']=='passed'
    assert result['reason']=='target_binding_not_in_current_candidate'


def test_plan_check_is_recomputed_and_never_grants_source_qualification():
    from tests.unit.test_semantic_action_plan import base_environment, base_plan
    from sylph_tr.rag.advisory_binding import check_contextual_binding
    target,plan=base_environment(),base_plan()
    before=check_contextual_binding({'ir_operations':[]},target,candidate_plan=plan,candidate_id='first')
    plan['steps'][-1]['operations'].insert(1,{'kind':'consume_state','state_id':'PendingChallenge'})
    after=check_contextual_binding({'ir_operations':[]},target,candidate_plan=plan,candidate_id='second')
    assert before['local_check']['status']=='passed' and after['local_check']['status']=='rejected'
    assert before['candidate_sha256']!=after['candidate_sha256']
    assert not before['mechanism_adoption_approved']
    assert 'source_semantic_qualification_and_complete_dependency_binding' in before['pending']


def test_async_warmup_is_single_flight_and_status_never_waits_for_native_work(monkeypatch):
    from types import SimpleNamespace
    from sylph_tr.rag import readiness
    started,release=threading.Event(),threading.Event()
    calls=[]
    def probe(runtime):
        calls.append(1)
        started.set()
        assert release.wait(3)
        return {'hits':[{}]}
    monkeypatch.setattr(readiness,'cached_retrieval_probe',probe)
    runtime=SimpleNamespace(_rag=None,rag=SimpleNamespace(_deployment=None))
    manager=readiness.AsyncRetrievalProbe()
    assert manager.status(runtime)['state']=='not_initialized' and not calls
    assert manager.status(runtime,start=True)['state']=='initializing'
    assert started.wait(1)
    for _ in range(5):
        assert manager.status(runtime,start=True)['state']=='initializing'
    assert len(calls)==1
    release.set()
    manager._thread.join(3)
    assert manager.status(runtime)['ready']
    assert not manager.status(runtime)['actual_model_delivery_attested']
    manager.close(wait=True)


def test_async_probe_suppresses_late_ready_after_close(monkeypatch):
    from types import SimpleNamespace
    from sylph_tr.rag import readiness
    started,release=threading.Event(),threading.Event()
    def probe(runtime):
        started.set()
        assert release.wait(3)
        return {'hits':[{}]}
    monkeypatch.setattr(readiness,'cached_retrieval_probe',probe)
    runtime=SimpleNamespace(_rag=None,rag=SimpleNamespace(_deployment=None))
    manager=readiness.AsyncRetrievalProbe()
    manager.status(runtime,start=True)
    assert started.wait(1)
    manager.close()
    release.set()
    manager._thread.join(3)
    assert manager.status(runtime)['state']=='closed'
    assert not manager.status(runtime,start=True)['ready']


def test_async_cached_ready_is_revoked_when_bound_artifact_changes(monkeypatch):
    from types import SimpleNamespace
    from sylph_tr.rag import readiness,deployment
    monkeypatch.setattr(readiness,'cached_retrieval_probe',lambda runtime:{'hits':[{}]})
    runtime=SimpleNamespace(_rag=None,rag=SimpleNamespace(_deployment=None))
    manager=readiness.AsyncRetrievalProbe()
    manager.status(runtime,start=True)
    manager._thread.join(3)
    assert manager.status(runtime)['ready']
    def changed(*args):
        raise ValueError('changed')
    monkeypatch.setattr(deployment,'assert_release_unchanged',changed)
    assert manager.status(runtime)['error']=='rag_release_changed'
    assert not manager.status(runtime)['ready']
    manager.close(wait=True)


@pytest.mark.parametrize('field,value',[('role_id',['Alice']),('operator_id',['sign']),('key_ref',['alice_sk'])])
def test_malformed_binding_values_are_rejected_before_hash_membership(field,value):
    from tests.unit.test_semantic_action_plan import base_environment,base_plan
    row=public_row(signature_theory='signing',key_kind='signing_private',role_id='Alice',trust_source='initial')
    application={'operator_id':'sign','role_id':'Alice','operation':deepcopy(base_plan()['steps'][1]['operations'][2])}
    if field=='key_ref':
        application['operation'][field]=value
    else:
        application[field]=value
    row['knowledge']['ir_operations']=[application]
    assert eligible(row,base_environment())['reason']=='invalid_target_operator_binding'


def test_missing_enabled_neural_dependencies_never_load_or_validate_model(monkeypatch,tmp_path):
    from unittest.mock import Mock
    from sylph_tr.rag import hybrid,neural_vector
    retriever=hybrid.HybridTamarinRetriever.__new__(hybrid.HybridTamarinRetriever)
    retriever._resource_lock=threading.RLock()
    retriever.root=tmp_path
    retriever.neural_root=tmp_path/'absent'
    retriever.neural_root.mkdir()
    for name in ('vectors.faiss','metadata.sqlite3','manifest.json'):
        (retriever.neural_root/name).touch()
    retriever.neural=None
    gate=Mock(side_effect=RuntimeError('dependency gate'))
    constructor=Mock(side_effect=AssertionError('encoder loaded'))
    validator=Mock(side_effect=AssertionError('expensive model validation'))
    monkeypatch.setattr(neural_vector,'require_neural_dependencies',gate)
    monkeypatch.setattr(hybrid,'NeuralVectorStore',constructor)
    monkeypatch.setattr(hybrid,'_validate_local_neural_store',validator)
    with pytest.raises(RuntimeError,match='dependency gate'):
        retriever._neural_index()
    gate.assert_called_once()
    constructor.assert_not_called()
    validator.assert_not_called()
