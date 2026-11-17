"""Hierarchy routing uses real pending metadata; no independent review claims."""
from copy import deepcopy
import importlib
import importlib.util
import json

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.knowledge_hierarchy import validate_knowledge_hierarchy
from sylph_tr.requirements.layer1_schema import MODULE_BUCKETS_11
from unit._knowledge_hierarchy_fixture import development_inputs, ROOT, LEDGER


def api():
    name = "sylph_tr.rag.knowledge_hierarchy_routing"
    assert importlib.util.find_spec(name), "hierarchy routing is missing"
    return importlib.import_module(name)


def config():
    return {"schema_version": "sylph-tr.knowledge-hierarchy-routing/1.0",
        "allowed_layers": ["K1", "K2", "K3", "K4"],
        "phase_layer_order": {"initial": ["K3", "K2", "K1", "K4"],
            "retry": ["K3", "K2", "K1", "K4"], "repair": ["K4", "K3", "K2", "K1"]},
        "per_layer_card_limit": {"K1": 2, "K2": 3, "K3": 3, "K4": 2},
        "module_match": "any", "navigation_mode": "audit_only"}


@pytest.fixture(scope="module")
def real_development():
    snapshot, value = development_inputs()
    hierarchy = validate_knowledge_hierarchy(value, snapshot=snapshot, namespace="development",
        source_ledger=LEDGER, repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(value))
    return snapshot, hierarchy


@pytest.mark.parametrize("module", MODULE_BUCKETS_11)
@pytest.mark.parametrize("phase", ["initial", "retry", "repair"])
def test_real_metadata_routes_six_modules_and_phase_uses_before_ranking(real_development,module,phase):
    snapshot,hierarchy = real_development
    route = api().plan_hierarchy_routes(hierarchy=hierarchy, documents=snapshot.documents,
        query_modules={"query": [module]}, phase=phase, config=config())
    use = "repair" if phase=="repair" else "generation"
    expected = sorted(e["document_id"] for e in hierarchy.entries
        if module in e["module_ids"] and use in e["allowed_uses"])
    assert route["query_allowed_document_ids"] == {"query":expected}
    assert route["hierarchy_sha256"]==hierarchy.hierarchy_sha256
    assert route["routing_sha256"]==canonical_sha256(config())
    assert route["navigation_mode"]=="audit_only" and route["proof_authority"]=="none"
    api().validate_hierarchy_route(route,hierarchy=hierarchy)


@pytest.mark.parametrize("mutation", ["unknown", "k0", "duplicate", "bool_budget", "large_budget", "bad_phase", "missing_phase", "expand", "extra_module_match"])
def test_host_route_config_is_closed_and_bounded(mutation):
    value=config()
    if mutation=="unknown":value["client_reviewed"]=True
    elif mutation=="k0":value["allowed_layers"].append("K0")
    elif mutation=="duplicate":value["allowed_layers"].append("K1")
    elif mutation=="bool_budget":value["per_layer_card_limit"]["K1"]=True
    elif mutation=="large_budget":value["per_layer_card_limit"]["K1"]=65
    elif mutation=="bad_phase":value["phase_layer_order"]["repair"]=["K4","K4","K3","K1"]
    elif mutation=="missing_phase":del value["phase_layer_order"]["retry"]
    elif mutation=="expand":value["navigation_mode"]="executable_dependency"
    else:value["module_match"]="infer_missing_user_facts"
    with pytest.raises(ValueError,match="hierarchy"):
        api().validate_hierarchy_routing_config(value)


def test_disabled_layer_never_enters_a_query_candidate_set(real_development):
    snapshot,hierarchy=real_development
    settings=config();settings["per_layer_card_limit"]["K1"]=0
    route=api().plan_hierarchy_routes(hierarchy=hierarchy,documents=snapshot.documents,
        query_modules={"whole":list(MODULE_BUCKETS_11)},phase="initial",config=settings)
    assert all(hierarchy.entry(i)["primary_layer"]!="K1" for i in route["query_allowed_document_ids"]["whole"])
    assert any(reason=="layer_budget_disabled" for reason in route["excluded_by_query"]["whole"].values())


@pytest.mark.parametrize("mutation", ["card_body", "unknown_module", "empty_modules", "unknown_card"])
def test_router_rejects_unbound_cards_or_untyped_query_modules(real_development,mutation):
    snapshot,hierarchy=real_development
    documents=deepcopy(snapshot.documents[:2]);modules={"whole":["interaction"]}
    if mutation=="card_body":documents[0]["family_id"]="spoofed-family"
    elif mutation=="unknown_card":documents[0]["document_id"]="unknown"
    elif mutation=="unknown_module":modules={"whole":["objects"]}
    else:modules={"whole":[]}
    with pytest.raises(ValueError,match="hierarchy"):
        api().plan_hierarchy_routes(hierarchy=hierarchy,documents=documents,
            query_modules=modules,phase="initial",config=config())


def test_rehashed_route_metadata_is_checked_against_host_snapshot(real_development):
    snapshot,hierarchy=real_development
    route=api().plan_hierarchy_routes(hierarchy=hierarchy,documents=snapshot.documents,
        query_modules={"whole":["interaction"]},phase="initial",config=config())
    route["entries"][0]["primary_layer"]="K4"
    route["route_sha256"]=canonical_sha256({k:v for k,v in route.items() if k!="route_sha256"})
    with pytest.raises(ValueError,match="hierarchy"):
        api().validate_hierarchy_route(route,hierarchy=hierarchy)


def test_layer_limit_is_shared_by_units_and_composite_advice(real_development):
    snapshot,hierarchy=real_development
    documents=snapshot.documents[:2]
    route=api().plan_hierarchy_routes(hierarchy=hierarchy,documents=documents,
        query_modules={"whole":["interaction"]},phase="initial",config=config())
    settings=config();settings["per_layer_card_limit"]["K1"]=1
    route=api().plan_hierarchy_routes(hierarchy=hierarchy,documents=documents,
        query_modules={"whole":["interaction"]},phase="initial",config=settings)
    collections={name:{"rows":[(1,"x",documents[index])],
        "ranking":{"ranked_candidates":[{"id":documents[index]["document_id"],"score":1.0}]},"limit":3}
        for index,name in enumerate(("units","operators"))}
    selected,audit=api().select_hierarchy_cards(collections=collections,route=route)
    assert sum(len(rows) for rows in selected.values())==1
    assert audit["selected_layer_counts"]["K1"]==1
    assert audit["omitted"][0]["reason"]=="layer_card_budget"


def test_phase_layer_priority_is_recorded_before_card_budget_for_downstream_scoring(real_development):
    snapshot,hierarchy=real_development
    by_id={c["document_id"]:c for c in snapshot.documents}
    ids=[next(e["document_id"] for e in hierarchy.entries if e["primary_layer"]==layer
        and "generation" in e["allowed_uses"]) for layer in ("K1","K3")]
    documents=[by_id[i] for i in ids]
    route=api().plan_hierarchy_routes(hierarchy=hierarchy,documents=documents,
        query_modules={"whole":list(MODULE_BUCKETS_11)},phase="initial",config=config())
    rows=[(1,str(n),c) for n,c in enumerate(documents)]
    ranking={"ranked_candidates":[{"id":ids[0],"score":2.0},{"id":ids[1],"score":1.0}]}
    chosen,audit=api().select_hierarchy_cards(route=route,
        collections={"units":{"rows":rows,"ranking":ranking,"limit":1}})
    assert audit["priority_ordered_ids"]["units"]==[ids[1],ids[0]]
    assert chosen["units"][0][2]["document_id"]==ids[1]
