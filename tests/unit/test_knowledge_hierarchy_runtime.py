"""Real host loaders/workflow with synthetic review records and handoff fixtures.

These tests do not attest independent people, actual model messages or release acceptance.
"""
from copy import deepcopy
from types import SimpleNamespace
import json

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.benchmark_rag_isolation import (resolve_benchmark_rag_policy,
    validate_retrieval_for_task,validate_retrieval_context)
from sylph_tr.rag.knowledge_hierarchy import validate_knowledge_hierarchy
from sylph_tr.rag.reviewed_card_runtime import load_reviewed_card_runtime
from sylph_tr.generation.search.retrieval_search import (prepare_retrieval_search_context,
    validate_retrieval_search_context)
from unit._knowledge_hierarchy_fixture import formal_inputs,development_inputs,write,ROOT,LEDGER
from unit.test_reviewed_card_runtime_config import _config
from unit.test_knowledge_hierarchy_routing import config as routing_config
from unit.test_layer1_retrieval import bundle


def host_policy(snapshot):
    return resolve_benchmark_rag_policy("totp-development",host_manifest=snapshot.release.manifest)


@pytest.fixture(params=["1.0", "1.1"])
def inputs(tmp_path, request):
    snapshot,value=formal_inputs(tmp_path)
    path=tmp_path/"hierarchy.json";write(path,value)
    hierarchy=validate_knowledge_hierarchy(value,snapshot=snapshot,namespace="formal",
        source_ledger=LEDGER,repository_root=ROOT,expected_hierarchy_sha256=canonical_sha256(value))
    config=_config(tmp_path)
    config.update(schema_version="sylph-tr.reviewed-card-runtime/1.2",
        layer1_query_strategy="B",release_path=str(tmp_path/"synthetic-release.json"),
        expected_release_sha256=snapshot.release.release_sha256,
        source_ledger_path=str(LEDGER),expected_source_ledger_sha256=snapshot.source_ledger_sha256,
        revocations_path=str(tmp_path/"revocations.json"),
        knowledge_hierarchy_path=str(path),expected_knowledge_hierarchy_sha256=hierarchy.hierarchy_sha256,
        knowledge_hierarchy_revocations_path=str(tmp_path/"hierarchy-revocations.json"),
        knowledge_hierarchy_routing=routing_config(),forbidden_source_ids=[],delivery_token_budget=16000)
    if request.param == "1.1":
        config["knowledge_hierarchy_routing"].update(
            schema_version="sylph-tr.knowledge-hierarchy-routing/1.1", delivery_order="retrieval_rank")
    write(tmp_path/"revocations.json",{"schema_version":"sylph-tr.rag-revocations/1.0","revoked_release_sha256":[]})
    write(tmp_path/"hierarchy-revocations.json",{"schema_version":"sylph-tr.knowledge-hierarchy-revocations/1.0","revoked_hierarchy_sha256":[]})
    config_path=tmp_path/"host.json";write(config_path,config)
    return snapshot,hierarchy,config_path,config


def context(inputs,**changes):
    snapshot,hierarchy,_,config=inputs
    args=dict(natural_language="public",candidate_id="synthetic-h2",phase="initial",rag_enabled=True,
        layer1_output=bundle(),layer1_query_strategy="B",layer1_query_revision="1.8",
        query_analysis_revision="1.1",document_analysis_revision="1.2",
        trusted_catalog=snapshot.documents,benchmark_policy=host_policy(snapshot),
        knowledge_hierarchy=hierarchy,hierarchy_routing=config["knowledge_hierarchy_routing"],delivery_token_budget=16000)
    args.update(changes)
    return prepare_retrieval_search_context(**args),args["benchmark_policy"]


def test_bm25_hierarchy_host_loads_real_formal_contract_without_an_encoder(inputs,monkeypatch):
    from sylph_tr.rag import reviewed_card_runtime as module
    monkeypatch.setattr(module,"CardIndexQueryEngine",lambda *a,**k:pytest.fail("BM25 instantiated an encoder"))
    _,hierarchy,path,_=inputs
    runtime=load_reviewed_card_runtime(path,repository_root=ROOT)
    assert runtime.knowledge_hierarchy==hierarchy
    assert runtime.index is None and runtime.query_engine is None
    runtime.revalidate()


@pytest.mark.parametrize("phase",["initial","retry","repair"])
def test_six_module_hierarchy_is_bound_to_context_ranking_and_delivery(inputs,phase):
    result,policy=context(inputs,phase=phase)
    hierarchy=result["ranking"]["knowledge_hierarchy"];route=hierarchy["route"]
    assert result["binding"]["knowledge_hierarchy_sha256"]==inputs[1].hierarchy_sha256
    assert result["binding"]["knowledge_hierarchy_routing_sha256"]==canonical_sha256(inputs[3]["knowledge_hierarchy_routing"])
    assert route["query_modules"]=={q["id"]:q["modules"] for q in result["query_context"]["layer1"]["queries"]}
    assert result["ranking"]["schema_version"]=="sylph-tr.semantic-action-ranking/4.0"
    for name in ("units","operators"):
        ranking=result["ranking"]["collections"][name]
        expected={q:sorted(set(ids)&set(ranking["ordered_ids"])) for q,ids in route["query_allowed_document_ids"].items()}
        assert ranking["query_allowed_document_ids"]==expected
    assert "knowledge_content_layers" in result["prompt_context"]
    assert result["delivery"]["actual_utf8_bytes"]<=16000
    validate_retrieval_search_context(result,benchmark_policy=policy)


@pytest.mark.parametrize("field",["query_allowed_document_ids","phase","routing_sha256"])
def test_rehashed_hierarchy_receipt_cannot_disagree_with_actual_query_or_route(inputs,field):
    result,policy=context(inputs)
    route=result["ranking"]["knowledge_hierarchy"]["route"]
    if field=="query_allowed_document_ids":route[field][next(iter(route[field]))].append("unknown")
    elif field=="phase":route[field]="repair"
    else:route[field]="0"*64
    route["route_sha256"]=canonical_sha256({k:v for k,v in route.items() if k!="route_sha256"})
    result["ranking"]["ranking_sha256"]=canonical_sha256({k:v for k,v in result["ranking"].items() if k!="ranking_sha256"})
    result["context_sha256"]=canonical_sha256({k:v for k,v in result.items() if k!="context_sha256"})
    with pytest.raises(ValueError,match="hierarchy"):
        validate_retrieval_search_context(result,benchmark_policy=policy)


def test_classification_does_not_make_a_pending_development_catalog_runtime_admissible(inputs):
    snapshot,value=development_inputs()
    hierarchy=validate_knowledge_hierarchy(value,snapshot=snapshot,namespace="development",
        source_ledger=LEDGER,repository_root=ROOT,expected_hierarchy_sha256=canonical_sha256(value))
    with pytest.raises(ValueError,match="hierarchy.*formal|hierarchy.*review"):
        context(inputs,knowledge_hierarchy=hierarchy,trusted_catalog=snapshot.documents)


def test_hierarchy_runtime_requires_a_real_six_module_handoff(inputs):
    with pytest.raises(ValueError,match="hierarchy.*handoff|hierarchy.*structured"):
        context(inputs,layer1_output=None,layer1_query_revision="1.5",query_analysis_revision="1.0")


@pytest.mark.parametrize("mutation",["body","revoked","host_route"])
def test_runtime_revalidation_rejects_classification_drift_revocation_and_route_change(inputs,mutation):
    _,_,path,config=inputs
    runtime=load_reviewed_card_runtime(path,repository_root=ROOT)
    if mutation=="body":
        hierarchy_path=path.parent/"hierarchy.json"
        value=json.loads(hierarchy_path.read_text(encoding="utf-8"));value["entries"][0]["primary_layer"]="K4";write(hierarchy_path,value)
    elif mutation=="revoked":
        write(path.parent/"hierarchy-revocations.json",{"schema_version":"sylph-tr.knowledge-hierarchy-revocations/1.0",
            "revoked_hierarchy_sha256":[config["expected_knowledge_hierarchy_sha256"]]})
    else:
        value=deepcopy(config);value["knowledge_hierarchy_routing"]["per_layer_card_limit"]["K1"]=0;write(path,value)
    with pytest.raises(ValueError,match="hierarchy|config"):
        runtime.revalidate()


@pytest.mark.parametrize("phase",["initial","retry","repair"])
def test_actual_shared_workflow_passes_host_hierarchy_and_rejects_stale_cached_context(inputs,monkeypatch,phase):
    from sylph_tr.runtime.workflow.runtime_retrieval import _build_workflow_retrieval,_workflow_retrieval_context
    monkeypatch.setattr("sylph_tr.runtime.api.runtime_clarification.validate_workflow_clarification",lambda *unused:None)
    snapshot,_,path,config=inputs
    runtime=load_reviewed_card_runtime(path,repository_root=ROOT)
    policy=host_policy(snapshot)
    host=SimpleNamespace(_reviewed_card_runtime=runtime,_rag_policy=lambda job:policy,
        trusted_public_rag_catalog=snapshot.documents,_retrieval_search_audit={},_retrieval_packets={},_retrieval_search_handles={})
    job=SimpleNamespace(workflow_id="synthetic-h2",layer1_output=bundle(),text_rag_enabled=True)
    ports=SimpleNamespace(prepare_retrieval_search_context=prepare_retrieval_search_context,
        canonical_sha256=canonical_sha256,validate_retrieval_for_task=validate_retrieval_for_task,
        validate_retrieval_context=validate_retrieval_context,validate_retrieval_search_context=validate_retrieval_search_context)
    packet=_build_workflow_retrieval(host,job,phase=phase,_ports=ports,natural_language="public")
    current=_workflow_retrieval_context(host,job,packet,_ports=ports)
    assert current["binding"]["knowledge_hierarchy_sha256"]==config["expected_knowledge_hierarchy_sha256"]
    write(path.parent/"hierarchy-revocations.json",{"schema_version":"sylph-tr.knowledge-hierarchy-revocations/1.0",
        "revoked_hierarchy_sha256":[config["expected_knowledge_hierarchy_sha256"]]})
    with pytest.raises(ValueError,match="hierarchy"):
        _workflow_retrieval_context(host,job,packet,_ports=ports)


@pytest.mark.parametrize("node",["requirement_semantic_plan_initial","semantic_action_plan_repair",
    "requirement_semantic_plan_repair","requirement_semantic_plan_cross_layer_repair"])
def test_native_layer2_transport_keeps_hierarchy_projection_and_matches_host_receipt(inputs,monkeypatch,node):
    """Native transport adaptation only; no actual provider/model invocation."""
    from sylph_tr.runtime.providers.layer2_prompt import structured_layer2_messages
    from sylph_tr.runtime.providers.call_evidence import verify_native_retrieval_message
    from sylph_tr.requirements.layer2_input import validate_layer2_input
    from unit.test_semantic_action_plan import base_plan
    monkeypatch.setattr("sylph_tr.runtime.providers.layer2_prompt.validate_workflow_clarification",lambda *unused:None)
    result,_=context(inputs,phase="repair" if "repair" in node else "initial")
    original={**deepcopy(result["prompt_context"]),"retrieval_search_binding":{
        "prompt_context_sha256":result["delivery"]["prompt_context_sha256"],"phase":result["binding"]["phase"],
        "candidate_id":result["binding"]["candidate_id"],"proof_authority":"none"},
        "rejected_semantic_action_plan":base_plan(),"previous_candidate":{"protocol_id":"synthetic-h2"},
        "host_diagnostic":{"code":"missing_binding","path":"steps"}}
    job=SimpleNamespace(layer1_output=bundle(),result=None)
    host=SimpleNamespace(_model_call_context=SimpleNamespace(workflow_id="synthetic-h2",node=node),
        _workflow_jobs={"synthetic-h2":job})
    messages=structured_layer2_messages(host,[{"role":"system","content":"Host instructions."},
        {"role":"user","content":json.dumps(original)}],{"type":"object"})
    packet=json.loads(messages[-1]["content"])
    assert packet["retrieval_context"]["knowledge_content_layers"]==result["prompt_context"]["knowledge_content_layers"]
    assert validate_layer2_input(packet)==job.layer1_output
    assert verify_native_retrieval_message(request_payload={"messages":messages},
        native_context=result,retrieval_payload=result["retrieval"])["passed"]


def test_formal_projection_scores_actual_configured_delivery_order(inputs):
    """Synthetic classification review for testing scoring order, not relevance gold."""
    from sylph_tr.rag.formal_receipt_projection import project_retrieval_context
    snapshot,_,path,settings=inputs
    value=json.loads((path.parent/"hierarchy.json").read_text(encoding="utf-8"))
    entry=value["entries"][1];entry["primary_layer"]="K3"
    entry["classification_review"]["reviewed_entry_sha256"]=canonical_sha256({k:v for k,v in entry.items() if k!="classification_review"})
    hierarchy=validate_knowledge_hierarchy(value,snapshot=snapshot,namespace="formal",
        source_ledger=LEDGER,repository_root=ROOT,expected_hierarchy_sha256=canonical_sha256(value))
    result,policy=context(inputs,knowledge_hierarchy=hierarchy,query_analysis_revision="1.0",layer1_query_revision="1.5")
    projection=project_retrieval_context(context=result,benchmark_policy=policy,reviewed_release=snapshot.release,
        query_text="public",channel="bm25",allowed_document_ids={c["document_id"] for c in snapshot.documents},
        top_k=20,delivery_k=5,latency_ms=0)
    expected = [snapshot.documents[1]["document_id"],snapshot.documents[0]["document_id"]]
    if settings["knowledge_hierarchy_routing"].get("delivery_order") == "retrieval_rank":
        expected = [row["id"] for row in result["ranking"]["collections"]["units"]["ranked_candidates"] if row["score"] > 0]
    assert projection["ranked_document_ids"] == expected


def test_rehashed_context_cannot_reverse_the_bound_delivery_order(inputs):
    from sylph_tr.generation.search.retrieval_search import _prompt_projection
    from sylph_tr.rag.benchmark_rag_isolation import audit_retrieval_content
    result, policy = context(inputs, query_analysis_revision="1.0", layer1_query_revision="1.5")
    validate_retrieval_search_context(result, benchmark_policy=policy)
    packet, ranking = result["retrieval"], result["ranking"]
    assert len(packet["retrieved_units"]) == 2
    for key in ("retrieved_units", "retrieved_family_ids", "retrieved_pilot_ids", "scores"):
        packet[key].reverse()
    packet["isolation_audit"] = {**audit_retrieval_content(packet, policy),
        "blocked_document_ids": packet["isolation_audit"]["blocked_document_ids"]}
    packet["retrieval_sha256"] = canonical_sha256({k:v for k,v in packet.items() if k != "retrieval_sha256"})
    ranking["retrieval_sha256"] = packet["retrieval_sha256"]
    ranking["collections"]["units"]["selected_ids"].reverse()
    ranking["knowledge_hierarchy"]["selection"]["selected_ids"]["units"].reverse()
    ranking["ranking_sha256"] = canonical_sha256({k:v for k,v in ranking.items() if k != "ranking_sha256"})
    result["prompt_context"], result["delivery"] = _prompt_projection(packet, enabled=True,
        dependencies=result["prompt_context"].get("dependency_context"),
        compatibility=ranking["compatibility"], max_utf8_bytes=result["binding"]["delivery_token_budget"],
        hierarchy_layers={entry["document_id"]:entry["primary_layer"]
            for entry in ranking["knowledge_hierarchy"]["route"]["entries"]})
    result["operator_priority"] = [row["operator_id"] for row in result["prompt_context"]["atomic_guidance"]["operators"]]
    result["context_sha256"] = canonical_sha256({k:v for k,v in result.items() if k != "context_sha256"})
    with pytest.raises(ValueError, match="hierarchy.*delivery|hierarchy.*order"):
        validate_retrieval_search_context(result, benchmark_policy=policy)


def test_rehashed_selection_audit_cannot_claim_another_delivery_order(inputs):
    result, policy = context(inputs)
    result["ranking"]["knowledge_hierarchy"]["selection"]["delivery_order"] = "client_layer_priority"
    result["ranking"]["ranking_sha256"] = canonical_sha256({k:v for k,v in result["ranking"].items() if k != "ranking_sha256"})
    result["context_sha256"] = canonical_sha256({k:v for k,v in result.items() if k != "context_sha256"})
    with pytest.raises(ValueError, match="hierarchy.*delivery|hierarchy.*order"):
        validate_retrieval_search_context(result, benchmark_policy=policy)
