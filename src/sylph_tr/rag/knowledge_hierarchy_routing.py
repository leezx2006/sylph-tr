"""Bounded content routing after host policy and applicability filtering.

Classification is not executable dependency completion or proof authority.
Navigation expansion stays disabled until error analysis supports evaluating it.
"""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
import re
from typing import Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.knowledge_hierarchy import CARD_LAYERS, KnowledgeHierarchySnapshot
from sylph_tr.requirements.layer1_schema import MODULE_BUCKETS_11

CONFIG_SCHEMA = "sylph-tr.knowledge-hierarchy-routing/1.0"
CONFIG_SCHEMA_11 = "sylph-tr.knowledge-hierarchy-routing/1.1"
ROUTE_SCHEMA = "sylph-tr.knowledge-hierarchy-route/1.0"
_CONFIG_FIELDS = {"schema_version", "allowed_layers", "phase_layer_order",
                  "per_layer_card_limit", "module_match", "navigation_mode"}
_ENTRY_FIELDS = ("document_id", "content_sha256", "primary_layer", "module_ids",
                 "module_field_refs", "source_passage_ids", "allowed_uses")
_ROUTE_FIELDS = {"schema_version", "namespace", "hierarchy_sha256", "routing_sha256",
    "routing", "phase", "query_modules", "entries", "query_allowed_document_ids",
    "excluded_by_query", "navigation_mode", "proof_authority", "route_sha256"}
_HASH = re.compile(r"[0-9a-f]{64}\Z")


def _distinct(value, allowed, *, empty=False):
    return (isinstance(value, list) and (empty or bool(value))
        and all(isinstance(v, str) and v in allowed for v in value)
        and len(value)==len(set(value)))


def validate_hierarchy_routing_config(config):
    relevance_order = isinstance(config, dict) and config.get("schema_version") == CONFIG_SCHEMA_11
    fields = _CONFIG_FIELDS | {"delivery_order"} if relevance_order else _CONFIG_FIELDS
    if (not isinstance(config, dict) or set(config)!=fields
            or config["schema_version"] not in (CONFIG_SCHEMA, CONFIG_SCHEMA_11)
            or relevance_order and config["delivery_order"] != "retrieval_rank"
            or not _distinct(config["allowed_layers"], CARD_LAYERS)
            or config["module_match"]!="any" or config["navigation_mode"]!="audit_only"):
        raise ValueError("hierarchy.routing: closed content routing schema required")
    orders=config["phase_layer_order"]; limits=config["per_layer_card_limit"]
    if (not isinstance(orders, dict) or set(orders)!={"initial","retry","repair"}
            or any(not _distinct(order, CARD_LAYERS)
                or set(order)!=set(config["allowed_layers"]) for order in orders.values())
            or not isinstance(limits, dict) or set(limits)!=set(CARD_LAYERS)
            or any(type(n) is not int or not 0<=n<=8 for n in limits.values())):
        raise ValueError("hierarchy.routing: exact phase orders and bounded layer budgets required")
    return deepcopy(config)


def _queries(modules):
    if (not isinstance(modules, Mapping) or not 1<=len(modules)<=6
            or any(not isinstance(k,str) or not k or
                   not _distinct(v,MODULE_BUCKETS_11) for k,v in modules.items())):
        raise ValueError("hierarchy.query: 1..6 explicit six-module query mappings required")


def _project(entry):
    return {key:deepcopy(entry[key]) for key in _ENTRY_FIELDS}


def _sets(entries, modules, phase, config):
    use="repair" if phase=="repair" else "generation"
    allowed,excluded={},{}
    for query,names in sorted(modules.items()):
        allowed[query]=[];excluded[query]={}
        for entry in entries:
            layer=entry["primary_layer"]; identity=entry["document_id"]
            if use not in entry["allowed_uses"]:reason="use_not_permitted"
            elif layer not in config["allowed_layers"]:reason="layer_disabled"
            elif config["per_layer_card_limit"][layer]==0:reason="layer_budget_disabled"
            elif not set(names)&set(entry["module_ids"]):reason="module_not_requested"
            else:
                allowed[query].append(identity)
                continue
            excluded[query][identity]=reason
    return allowed,excluded


def plan_hierarchy_routes(*, hierarchy, documents, query_modules, phase, config):
    settings=validate_hierarchy_routing_config(config)
    _queries(query_modules)
    if not isinstance(hierarchy,KnowledgeHierarchySnapshot) or phase not in settings["phase_layer_order"]:
        raise ValueError("hierarchy.route: validated classification and known phase required")
    entries=[];seen=set()
    by_id={e["document_id"]:e for e in hierarchy.entries}
    for card in documents:
        identity=card.get("document_id")
        if (identity in seen or identity not in by_id
                or canonical_sha256(card)!=by_id[identity]["content_sha256"]):
            raise ValueError("hierarchy.route: current card body and classification binding differ")
        seen.add(identity);entries.append(_project(by_id[identity]))
    entries.sort(key=lambda e:e["document_id"])
    allowed,excluded=_sets(entries,query_modules,phase,settings)
    body={"schema_version":ROUTE_SCHEMA,"namespace":hierarchy.namespace,
        "hierarchy_sha256":hierarchy.hierarchy_sha256,"routing_sha256":canonical_sha256(settings),
        "routing":settings,"phase":phase,"query_modules":deepcopy(dict(query_modules)),
        "entries":entries,"query_allowed_document_ids":allowed,"excluded_by_query":excluded,
        "navigation_mode":"audit_only","proof_authority":"none"}
    return {**body,"route_sha256":canonical_sha256(body)}


def validate_hierarchy_route(route, *, hierarchy=None):
    """Check a receipt; a live host must also supply its current pinned snapshot."""
    if (not isinstance(route,dict) or set(route)!=_ROUTE_FIELDS or route["schema_version"]!=ROUTE_SCHEMA
            or route["route_sha256"]!=canonical_sha256({k:v for k,v in route.items() if k!="route_sha256"})
            or route["namespace"] not in {"development","formal"}
            or not isinstance(route["hierarchy_sha256"],str) or not _HASH.fullmatch(route["hierarchy_sha256"])
            or route["navigation_mode"]!="audit_only" or route["proof_authority"]!="none"):
        raise ValueError("hierarchy.route: invalid bound route receipt")
    config=validate_hierarchy_routing_config(route["routing"])
    _queries(route["query_modules"])
    if route["routing_sha256"]!=canonical_sha256(config) or route["phase"] not in config["phase_layer_order"]:
        raise ValueError("hierarchy.route: routing pin or phase differs")
    entries=route["entries"]
    if (not isinstance(entries,list) or any(not isinstance(e,dict) or set(e)!=set(_ENTRY_FIELDS)
            or not isinstance(e["document_id"],str) or not e["document_id"]
            or not isinstance(e["content_sha256"],str) or not _HASH.fullmatch(e["content_sha256"])
            or e["primary_layer"] not in CARD_LAYERS
            or not _distinct(e["module_ids"],MODULE_BUCKETS_11)
            or not _distinct(e["allowed_uses"],{"generation","repair","explanation"}) for e in entries)
            or [e["document_id"] for e in entries]!=sorted({e["document_id"] for e in entries})):
        raise ValueError("hierarchy.route: invalid classification entry projection")
    if hierarchy is not None:
        if (not isinstance(hierarchy,KnowledgeHierarchySnapshot)
                or hierarchy.hierarchy_sha256!=route["hierarchy_sha256"]
                or hierarchy.namespace!=route["namespace"]
                or any(e!=_project(hierarchy.entry(e["document_id"])) for e in entries)):
            raise ValueError("hierarchy.route: receipt differs from current host classification")
    allowed,excluded=_sets(entries,route["query_modules"],route["phase"],config)
    if route["query_allowed_document_ids"]!=allowed or route["excluded_by_query"]!=excluded:
        raise ValueError("hierarchy.route: query allowed sets differ from module/layer/use rules")
    return True


def select_hierarchy_cards(*, collections, route):
    """Select with shared layer quotas, then apply the bound delivery order."""
    validate_hierarchy_route(route)
    entries={e["document_id"]:e for e in route["entries"]}
    allowed={i for ids in route["query_allowed_document_ids"].values() for i in ids}
    order=route["routing"]["phase_layer_order"][route["phase"]]
    candidates=[]
    for name,collection in collections.items():
        positive={r["id"] for r in collection["ranking"]["ranked_candidates"] if r["score"]>0}
        for rank,row in enumerate(collection["rows"]):
            identity=row[2]["document_id"]
            if identity in positive and identity in allowed:
                candidates.append((order.index(entries[identity]["primary_layer"]),rank,name,identity,row))
    selected={name:[] for name in collections};layers=Counter();sources={name:Counter() for name in collections}
    seen=set();omitted=[]
    candidates.sort(key=lambda c:c[:4])
    for _,_,name,identity,row in candidates:
        layer=entries[identity]["primary_layer"];source=tuple(sorted(row[2].get("source_ids",[])))
        if identity in seen:reason="duplicate_card"
        elif len(selected[name])>=collections[name]["limit"]:reason="collection_card_budget"
        elif layers[layer]>=route["routing"]["per_layer_card_limit"][layer]:reason="layer_card_budget"
        elif source and sources[name][source]>=2:reason="source_diversity_bound"
        else:
            selected[name].append(row);seen.add(identity);layers[layer]+=1
            if source:sources[name][source]+=1
            continue
        omitted.append({"document_id":identity,"collection":name,"reason":reason})
    selection_ordered_ids={name:[row[2]["document_id"] for row in rows] for name,rows in selected.items()}
    if route["routing"].get("delivery_order") == "retrieval_rank":
        for name, rows in selected.items():
            ranks={row["id"]:rank for rank,row in enumerate(collections[name]["ranking"]["ranked_candidates"])}
            rows.sort(key=lambda row:ranks[row[2]["document_id"]])
    audit={"phase_layer_order":deepcopy(order),"per_layer_card_limit":deepcopy(route["routing"]["per_layer_card_limit"]),
        "collection_limits":{name:row["limit"] for name,row in collections.items()},
        "priority_ordered_ids":{name:[c[3] for c in candidates if c[2]==name] for name in collections},
        "selected_ids":{name:[row[2]["document_id"] for row in rows] for name,rows in selected.items()},
        "selected_layer_counts":{layer:layers[layer] for layer in CARD_LAYERS},"omitted":omitted,
        "max_per_source_per_collection":2,"scope":"whole_advisory_cards_no_state_promotion"}
    if route["routing"].get("delivery_order") == "retrieval_rank":
        audit.update(delivery_order="retrieval_rank",selection_ordered_ids=selection_ordered_ids)
    return selected,audit
