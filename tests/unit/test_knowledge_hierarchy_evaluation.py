"""Behavior of development-only routed statistics, ranking and whole-card previews."""
from copy import deepcopy
import pytest

from sylph_tr.rag.card_development_eval import compare_development_retrieval
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.card_encoding_view import project_card_encoding_views
from sylph_tr.rag.card_index_admission import CardSnapshot
from sylph_tr.rag.knowledge_hierarchy import validate_knowledge_hierarchy
from unit.test_knowledge_hierarchy_index import development, token_count
from unit._knowledge_hierarchy_fixture import ROOT, LEDGER
from unit.test_knowledge_hierarchy_routing import config


def proposed():
    return [{"query_id": "q", "module": "interaction", "text": "nonce replay",
        "expected_evidence_document_ids": ["nonce"], "source_passage_id": "public-passage",
        "answer_in_corpus": None, "label_status": "machine_proposed_pending_independent_review", "split": "development"}]


def views():
    return [{"document_id": "nonce", "view_id": "v", "text": "nonce replay"},
        {"document_id": "other", "view_id": "v", "text": "nonce replay certificate"}]


def test_route_filters_lexical_statistics_and_dense_before_ranking():
    def dense(query, *, allowed_document_ids, limit, min_score):
        return [{"document_id": document_id, "score": .8} for document_id in sorted(allowed_document_ids)]
    report = compare_development_retrieval(queries=proposed(), views=views(), dense_search=dense,
        allowed_document_ids={"nonce", "other"}, query_allowed_document_ids={"q": ["nonce"]})
    row = report["queries"][0]
    assert row["rankings"]["dense"] == row["rankings"]["bm25"] == ["nonce"]
    assert row["allowed_document_ids"] == ["nonce"] and row["allowed_view_count"] == 1
    assert row["lexical_view_ranking"]["candidate_count"] == 1
    assert report["formal_admission"] is False


def test_routed_expected_evidence_remains_in_denominator_when_filtered_out():
    report = compare_development_retrieval(queries=proposed(), views=views(),
        dense_search=lambda *a, **k: [{"document_id": "other", "score": .8}],
        allowed_document_ids={"nonce", "other"}, query_allowed_document_ids={"q": ["other"]})
    assert report["queries"][0]["provisional_metrics"]["dense"]["any_expected_at_k"] is False
    assert report["provisional_aggregates"]["dense"]["answerable_denominator"] == 1


def test_empty_route_skips_dense_without_turning_expected_into_no_answer():
    def forbidden(*a, **k):
        raise AssertionError("empty route must not encode")
    report = compare_development_retrieval(queries=proposed(), views=views(), dense_search=forbidden,
        allowed_document_ids={"nonce", "other"}, query_allowed_document_ids={"q": []})
    assert all(ids == [] for ids in report["queries"][0]["rankings"].values())
    assert report["queries"][0]["proposed_answer_in_corpus"] is True
    assert report["queries"][0]["dense_execution"] == "skipped_empty_allowed_set"


@pytest.mark.parametrize("allowed", [{"x": ["nonce"]}, {"q": ["private"]}, {"q": ["nonce", "nonce"]}])
def test_invalid_route_is_rejected_before_any_dense_encoding(allowed):
    def forbidden(*a, **k):
        raise AssertionError("invalid route must be rejected before encoding")
    with pytest.raises(ValueError, match="allowed|query"):
        compare_development_retrieval(queries=proposed(), views=views(), dense_search=forbidden,
            allowed_document_ids={"nonce", "other"}, query_allowed_document_ids=allowed)


def test_dense_cannot_return_another_querys_allowed_document():
    with pytest.raises(ValueError, match="outside allowed"):
        compare_development_retrieval(queries=proposed(), views=views(),
            dense_search=lambda *a, **k: [{"document_id": "other", "score": .8}],
            allowed_document_ids={"nonce", "other"}, query_allowed_document_ids={"q": ["nonce"]})


def preview_inputs(development):
    snapshot, hierarchy, value = development
    query = proposed()[0]
    query.update(text="signature public key state persistent", expected_evidence_document_ids=["knowledge-jws-key-trust"])
    projected = [{"document_id": card["document_id"], "view_id": view["view_id"], "text": view["text"]}
        for card in snapshot.documents
        for view in project_card_encoding_views(card, token_count=token_count, max_tokens=128)]
    return snapshot, hierarchy, value, [query], projected


def preview(development, **options):
    from sylph_tr.rag.card_hierarchy_evaluation import compare_development_hierarchy
    snapshot, hierarchy, _, queries, projected = preview_inputs(development)
    def dense(query, *, allowed_document_ids, limit, min_score):
        return [{"document_id": identity, "score": .8} for identity in sorted(allowed_document_ids)]
    return compare_development_hierarchy(queries=queries, views=projected, documents=snapshot.documents,
        knowledge_hierarchy=hierarchy, hierarchy_routing=config(), dense_search=dense, **options)


def test_pending_preview_keeps_card_body_and_does_not_grant_formal_delivery(development):
    report = preview(development)
    assert report["formal_admission"] is False and report["actual_model_delivery_executed"] is False
    row = report["hierarchical"]["queries"][0]
    assert row["delivery_preview"]["dense"]["prompt_context"]["retrieved_cross_family_semantics"] == development[0].documents
    assert all(check["applicability"]["execution_authorized"] is False for check in report["compatibility"].values())
    assert all(check["applicability"]["state"] == "unknown" for check in report["compatibility"].values())


@pytest.mark.parametrize("phase,wanted", [("initial", "knowledge-jws-key-trust"),
    ("repair", "knowledge-tamarin-state-resources")])
def test_phase_priority_controls_preview_before_collection_cutoff(development, phase, wanted):
    snapshot, _, value = development
    changed = deepcopy(value)
    changed["entries"][1]["primary_layer"] = "K4"
    changed["entries"][1]["classification_reason"] = "Synthetic pending classification for phase-priority test only."
    hierarchy = validate_knowledge_hierarchy(changed, snapshot=snapshot, namespace="development",
        source_ledger=LEDGER, repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(changed))
    report = preview((snapshot, hierarchy, changed), phase=phase, max_preview_cards=1)
    assert report["hierarchical"]["queries"][0]["delivery_preview"]["dense"]["preview_document_ids"] == [wanted]


def test_whole_card_budget_omits_card_instead_of_truncating_conditions(development):
    report = preview(development, delivery_byte_budget=512)
    for arm in ("flat", "hierarchical"):
        row = report[arm]["queries"][0]["delivery_preview"]["dense"]
        assert row["preview_document_ids"] == []
        assert set(row["delivery"]["omitted_document_ids"]) == {
            "knowledge-jws-key-trust", "knowledge-tamarin-state-resources"}
        assert row["delivery"]["actual_utf8_bytes"] <= 512


def test_explicit_conflict_is_excluded_from_both_arm_statistics(development):
    # Actual source cards have no typed requirements yet. This explicit pending
    # test premise exercises conflict filtering; it does not certify that corpus.
    snapshot, _, value = development
    catalog = deepcopy(snapshot.catalog)
    catalog["documents"][0]["knowledge"]["requirements"] = [
        {"kind": "key", "ref": "pk", "property": "trust_source", "equals": "registered"}]
    snapshot = CardSnapshot(catalog, None, snapshot.source_ledger_sha256)
    value = deepcopy(value)
    value["catalog_sha256"] = canonical_sha256(catalog)
    value["entries"][0]["content_sha256"] = canonical_sha256(catalog["documents"][0])
    hierarchy = validate_knowledge_hierarchy(value, snapshot=snapshot, namespace="development",
        source_ledger=LEDGER, repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(value))
    report = preview((snapshot, hierarchy, value), requirement_environment={"keys": [{"id": "pk",
        "kind": "public", "owner": "Mallory", "trust_source": "untrusted"}]})
    assert report["compatibility"]["knowledge-jws-key-trust"]["applicability"]["state"] == "conflict"
    for arm in ("flat", "hierarchical"):
        assert "knowledge-jws-key-trust" not in report[arm]["queries"][0]["allowed_document_ids"]
        assert "knowledge-jws-key-trust" not in report[arm]["queries"][0]["delivery_preview"]["dense"]["preview_document_ids"]


def test_classification_and_changed_card_body_rejected_before_dense(development):
    from sylph_tr.rag.card_hierarchy_evaluation import compare_development_hierarchy
    snapshot, hierarchy, _, queries, projected = preview_inputs(development)
    changed = deepcopy(snapshot.documents)
    changed[0]["semantic_intent"] += " injected body change"
    def forbidden(*a, **k):
        raise AssertionError("body drift must be rejected before encoding")
    with pytest.raises(ValueError, match="catalog|body|classification"):
        compare_development_hierarchy(queries=queries, views=projected, documents=changed,
            knowledge_hierarchy=hierarchy, hierarchy_routing=config(), dense_search=forbidden)
