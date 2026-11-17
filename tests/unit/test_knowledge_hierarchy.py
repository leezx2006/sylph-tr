"""H1 metadata cannot change a card's contents, permissions or review authority."""
from copy import deepcopy
import importlib
import importlib.util
import json

import pytest

from sylph_tr.hashing import canonical_sha256
from unit._knowledge_hierarchy_fixture import (
    DRAFT, LEDGER, ROOT, development_inputs, formal_inputs, write,
)


def api():
    name = "sylph_tr.rag.knowledge_hierarchy"
    assert importlib.util.find_spec(name), "versioned knowledge hierarchy admission is missing"
    return importlib.import_module(name)


def load(tmp_path, snapshot, value, **kwargs):
    path = tmp_path / "hierarchy.json"
    write(path, value)
    return api().load_knowledge_hierarchy(path, snapshot=snapshot,
        namespace=value["namespace"], source_ledger=LEDGER, repository_root=ROOT,
        expected_hierarchy_sha256=canonical_sha256(value), **kwargs)


def test_pending_hierarchy_returns_exact_layers_and_detached_metadata(tmp_path):
    snapshot, value = development_inputs()
    loaded = load(tmp_path, snapshot, value)
    assert loaded.layer_counts == {"K1": 9, "K2": 32, "K3": 12, "K4": 0}
    jti = loaded.entry("knowledge-dpop-jti-uniqueness")
    assert jti["primary_layer"] == "K2"
    assert jti["module_ids"] == ["interaction", "state_and_threat", "goals"]
    assert jti["operator_ids"] == ["load_state", "create_state", "check_equality"]
    assert loaded.namespace == "development" and loaded.formal_admission is False
    jti["allowed_uses"].append("proof")
    assert "proof" not in loaded.entry("knowledge-dpop-jti-uniqueness")["allowed_uses"]
    assert len(loaded.source_nodes) == 10
    assert sum(len(e["relations"]) for e in loaded.entries) == 20


@pytest.mark.parametrize("mutation", [
    "schema", "extra_root", "extra_entry", "extra_relation", "extra_review", "extra_source",
    "duplicate_id", "omitted_id", "unknown_id", "stale_card", "catalog_binding", "ledger_binding",
    "invalid_layer", "invalid_module", "wrong_module", "invalid_field", "wrong_field_module",
    "duplicate_module", "duplicate_field", "family", "source_passage", "operator", "use_escalation",
    "self_relation", "unknown_target", "duplicate_relation", "cycle", "unknown_relation",
    "executable_dependency", "development_review_claim", "missing_classification_review",
])
def test_repinning_invalid_metadata_does_not_hide_wrong_binding_or_authority(tmp_path, mutation):
    snapshot, value = development_inputs()
    entry = value["entries"][0]
    relation = {"kind": "uses_concept", "target_document_id": value["entries"][1]["document_id"],
                "review_status": "pending_independent_review", "executable_dependency": False}
    if mutation == "schema": value["schema_version"] = "sylph-tr.knowledge-hierarchy/9.0"
    elif mutation == "extra_root": value["runtime_admission_granted"] = True
    elif mutation == "extra_entry": entry["reviewed"] = True
    elif mutation == "extra_relation":
        entry["relations"] = [{**relation, "ready": True}]
    elif mutation == "extra_review": entry["classification_review"]["signed"] = True
    elif mutation == "extra_source": value["source_nodes"][0]["reviewed"] = True
    elif mutation == "duplicate_id": value["entries"].append(deepcopy(entry))
    elif mutation == "omitted_id": value["entries"].pop()
    elif mutation == "unknown_id": entry["document_id"] = "nonexistent-card"
    elif mutation == "stale_card": entry["content_sha256"] = "0" * 64
    elif mutation == "catalog_binding": value["catalog_sha256"] = "0" * 64
    elif mutation == "ledger_binding": value["source_ledger_sha256"] = "0" * 64
    elif mutation == "invalid_layer": entry["primary_layer"] = "K9"
    elif mutation == "invalid_module": entry["module_ids"][0] = "made_up_module"
    elif mutation == "wrong_module":
        entry["module_ids"] = ["goals"]
        entry["module_field_refs"] = {"goals": ["security.property"]}
    elif mutation == "invalid_field": entry["module_field_refs"]["participants"] = ["participant.secret_property"]
    elif mutation == "wrong_field_module": entry["module_field_refs"]["participants"] = ["security.property"]
    elif mutation == "duplicate_module": entry["module_ids"].append(entry["module_ids"][0])
    elif mutation == "duplicate_field": entry["module_field_refs"]["participants"].append("participant.identity")
    elif mutation == "family": entry["family_id"] = "another-family"
    elif mutation == "source_passage": entry["source_passage_ids"] = ["rfc9449-section-4-2-proof-claims"]
    elif mutation == "operator": entry["operator_ids"].append("delete_all_states")
    elif mutation == "use_escalation": entry["allowed_uses"].append("proof")
    elif mutation == "self_relation": entry["relations"] = [{**relation, "target_document_id": entry["document_id"]}]
    elif mutation == "unknown_target": entry["relations"] = [{**relation, "target_document_id": "hidden-oracle"}]
    elif mutation == "duplicate_relation": entry["relations"] = [relation, deepcopy(relation)]
    elif mutation == "cycle":
        entry["relations"] = [relation]
        value["entries"][1]["relations"] = [{**relation, "target_document_id": entry["document_id"]}]
    elif mutation == "unknown_relation": entry["relations"] = [{**relation, "kind": "grants_permission"}]
    elif mutation == "executable_dependency": entry["relations"] = [{**relation, "executable_dependency": True}]
    elif mutation == "development_review_claim": entry["classification_review"]["reviewer_id"] = "pretend-reviewer"
    else: entry.pop("classification_review")
    with pytest.raises(ValueError, match="hierarchy"):
        load(tmp_path, snapshot, value)


def test_host_pin_and_namespace_reject_changed_or_repurposed_catalog(tmp_path):
    snapshot, value = development_inputs()
    pin = canonical_sha256(value)
    value["entries"][0]["primary_layer"] = "K2"
    path = tmp_path / "modified.json"
    write(path, value)
    with pytest.raises(ValueError, match="pin"):
        api().load_knowledge_hierarchy(path, snapshot=snapshot, namespace="development",
            source_ledger=LEDGER, repository_root=ROOT, expected_hierarchy_sha256=pin)
    with pytest.raises(ValueError, match="namespace|formal|release"):
        api().load_knowledge_hierarchy(path, snapshot=snapshot, namespace="formal",
            source_ledger=LEDGER, repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(value))


@pytest.mark.parametrize("guard", ["source", "hierarchy"])
def test_host_forbidden_source_or_revoked_hierarchy_is_rejected(tmp_path, guard):
    snapshot, value = development_inputs()
    kwargs = ({"forbidden_source_ids": ("rfc9449",)} if guard == "source" else
              {"revoked_hierarchy_sha256": (canonical_sha256(value),)})
    with pytest.raises(ValueError, match="forbidden|revoked"):
        load(tmp_path, snapshot, value, **kwargs)


def test_raw_source_corruption_is_not_hidden_by_a_rehashed_ledger(tmp_path):
    snapshot, value = development_inputs()
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
    ledger["sources"][0]["raw_sha256"] = "0" * 64
    changed = tmp_path / "changed-ledger.json"
    write(changed, ledger)
    value["source_ledger_sha256"] = canonical_sha256(ledger)
    snapshot.source_ledger_sha256 = value["source_ledger_sha256"]
    path = tmp_path / "hierarchy.json"
    write(path, value)
    with pytest.raises(ValueError, match="source"):
        api().load_knowledge_hierarchy(path, snapshot=snapshot, namespace="development",
            source_ledger=changed, repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(value))


def test_json_duplicate_keys_are_rejected_even_when_last_value_matches_pin(tmp_path):
    snapshot, value = development_inputs()
    path = tmp_path / "duplicate-key.json"
    text = json.dumps(value).replace('"namespace": "development"',
        '"namespace": "formal", "namespace": "development"', 1)
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        api().load_knowledge_hierarchy(path, snapshot=snapshot, namespace="development",
            source_ledger=LEDGER, repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(value))


def test_draft_migration_is_explicit_keeps_pending_and_does_not_mutate_input(tmp_path):
    snapshot, expected = development_inputs()
    draft = json.loads(DRAFT.read_text(encoding="utf-8"))
    before = deepcopy(draft)
    with pytest.raises(ValueError, match="schema"):
        api().load_knowledge_hierarchy(DRAFT, snapshot=snapshot, namespace="development",
            source_ledger=LEDGER, repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(draft))
    migrated = api().migrate_development_hierarchy_draft(draft, snapshot=snapshot,
        source_ledger=LEDGER, repository_root=ROOT)
    assert draft == before
    assert migrated == expected
    assert load(tmp_path, snapshot, migrated).formal_admission is False


def test_formal_classification_uses_real_release_v2_validation_with_synthetic_reviews(tmp_path):
    snapshot, value = formal_inputs(tmp_path)
    loaded = load(tmp_path, snapshot, value)
    assert loaded.namespace == "formal" and loaded.formal_admission is True
    assert [e["document_id"] for e in loaded.entries] == [
        "knowledge-jws-key-trust", "knowledge-tamarin-state-resources"]


@pytest.mark.parametrize("mutation", ["pending", "self_review", "stale_classification", "stale_relation",
                                    "blank_notes", "wrong_release", "unreviewed_authority"])
def test_formal_classification_requires_current_independent_review_of_all_metadata(tmp_path, mutation):
    snapshot, value = formal_inputs(tmp_path)
    entry = value["entries"][0]
    if mutation == "pending": entry["classification_review"]["status"] = "pending_independent_review"
    elif mutation == "self_review": entry["classification_review"]["reviewer_id"] = value["author_id"]
    elif mutation == "stale_classification": entry["primary_layer"] = "K2"
    elif mutation == "stale_relation":
        entry["relations"] = [{"kind": "uses_concept", "target_document_id": value["entries"][1]["document_id"],
            "review_status": "independently_reviewed", "executable_dependency": False}]
    elif mutation == "blank_notes": entry["classification_review"]["notes"] = " "
    elif mutation == "wrong_release": value["release_sha256"] = "0" * 64
    else: entry["classification_authority"] = "machine_proposed"
    with pytest.raises(ValueError, match="hierarchy"):
        load(tmp_path, snapshot, value)

