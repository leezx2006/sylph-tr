"""Delivery-order contracts; source cards are real and remain unreviewed."""
from copy import deepcopy

import pytest

from sylph_tr.generation.search.retrieval_search import _prompt_projection
from sylph_tr.rag.knowledge_hierarchy_routing import (
    plan_hierarchy_routes, select_hierarchy_cards, validate_hierarchy_routing_config,
)
from sylph_tr.requirements.layer1_schema import MODULE_BUCKETS_11
from unit.test_knowledge_hierarchy_routing import config, real_development


def relevance_config():
    value = config()
    value.update(schema_version="sylph-tr.knowledge-hierarchy-routing/1.1",
                 delivery_order="retrieval_rank")
    return value


def selection(real_development, phase, settings, *, limit=2, second_score=1.0):
    snapshot, hierarchy = real_development
    cards = {card["document_id"]: card for card in snapshot.documents}
    ids = ["knowledge-jws-key-trust", "knowledge-tamarin-fresh-values"]
    route = plan_hierarchy_routes(hierarchy=hierarchy,
        documents=[cards[identity] for identity in ids], phase=phase,
        query_modules={"whole": list(MODULE_BUCKETS_11)}, config=settings)
    collections = {"units": {"limit": limit,
        "rows": [(2, ids[0], cards[ids[0]]), (1, ids[1], cards[ids[1]])],
        "ranking": {"ranked_candidates": [
            {"id": ids[0], "score": 2.0}, {"id": ids[1], "score": second_score}]}}}
    return select_hierarchy_cards(collections=collections, route=route)


@pytest.mark.parametrize("phase", ["initial", "retry", "repair"])
def test_relevance_delivery_preserves_layer_selected_set_and_restores_best_rank_first(real_development, phase):
    legacy, legacy_audit = selection(real_development, phase, config())
    selected, audit = selection(real_development, phase, relevance_config())
    assert [row[2]["document_id"] for row in legacy["units"]] == [
        "knowledge-tamarin-fresh-values", "knowledge-jws-key-trust"]
    assert [row[2]["document_id"] for row in selected["units"]] == [
        "knowledge-jws-key-trust", "knowledge-tamarin-fresh-values"]
    assert audit["selected_layer_counts"] == legacy_audit["selected_layer_counts"]
    assert audit["omitted"] == legacy_audit["omitted"]
    assert audit["selection_ordered_ids"] == legacy_audit["selected_ids"]
    assert audit["delivery_order"] == "retrieval_rank"


def test_relevance_order_keeps_best_selected_source_card_under_whole_card_byte_budget(real_development):
    selected, _ = selection(real_development, "initial", relevance_config())
    packet = {"retrieved_units": [row[2] for row in selected["units"]],
        "retrieved_executable_operators": [], "retrieved_atomic_operators": []}
    prompt, receipt = _prompt_projection(packet, enabled=True, dependencies=None,
        max_utf8_bytes=3000, hierarchy_layers={"knowledge-jws-key-trust": "K1",
            "knowledge-tamarin-fresh-values": "K3"})
    assert [card["document_id"] for card in prompt["retrieved_cross_family_semantics"]] == ["knowledge-jws-key-trust"]
    assert receipt["omitted_document_ids"] == ["knowledge-tamarin-fresh-values"]
    assert receipt["actual_utf8_bytes"] <= 3000
    assert prompt["knowledge_content_layers"] == {"knowledge-jws-key-trust": "K1"}


def test_relevance_delivery_does_not_reintroduce_card_excluded_by_selection_budget(real_development):
    chosen, audit = selection(real_development, "initial", relevance_config(), limit=1)
    assert [row[2]["document_id"] for row in chosen["units"]] == ["knowledge-tamarin-fresh-values"]
    assert audit["omitted"] == [{"document_id": "knowledge-jws-key-trust",
        "collection": "units", "reason": "collection_card_budget"}]


def test_relevance_delivery_does_not_select_nonpositive_knowledge(real_development):
    chosen, _ = selection(real_development, "initial", relevance_config(), second_score=0.0)
    assert [row[2]["document_id"] for row in chosen["units"]] == ["knowledge-jws-key-trust"]


@pytest.mark.parametrize("mutation", ["missing", "unknown_order", "wrong_type", "legacy_extra", "unknown_field"])
def test_delivery_order_requires_a_closed_versioned_host_config(mutation):
    value = relevance_config()
    if mutation == "missing":
        del value["delivery_order"]
    elif mutation == "unknown_order":
        value["delivery_order"] = "client_inferred_priority"
    elif mutation == "wrong_type":
        value["delivery_order"] = True
    elif mutation == "legacy_extra":
        value["schema_version"] = "sylph-tr.knowledge-hierarchy-routing/1.0"
    else:
        value["client_reviewed"] = True
    with pytest.raises(ValueError, match="hierarchy.routing"):
        validate_hierarchy_routing_config(value)
