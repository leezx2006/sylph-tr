"""Host policy, not candidate metadata, owns benchmark retrieval isolation."""
from __future__ import annotations

from copy import deepcopy
import importlib
from unittest.mock import patch

import pytest

from sylph_tr.generation.semantic_action_rag import build_semantic_action_retrieval
from sylph_tr.hashing import canonical_sha256


def isolation_api():
    from sylph_tr.generation import semantic_action_rag
    assert hasattr(semantic_action_rag, "resolve_benchmark_rag_policy"), "Host-derived benchmark policy API is absent"
    return importlib.import_module("sylph_tr.generation.benchmark_rag_isolation")


def unit(document_id="public-safe", family_id="safe-family"):
    return {
        "document_id": document_id, "pilot_id": document_id, "family_id": family_id,
        "semantic_intent": "Signature authentication transcript binding",
        "forbidden_oracle_material_present": False,
        "source_ids": ["public-rfc"],
    }


def host_manifest(*rows):
    rows = rows or (unit(),)
    return {
        "schema_version": "sylph-tr.benchmark-rag-policy/1.0", "policy_version": "synthetic-test-1",
        "family_aliases": {"target-alias": "target-family", "target-variant": "target-alias"},
        "tasks": {
            "blind-task": {"target_family_ids": ["target-family"],
                "excluded_document_ids": ["target-reference"], "excluded_source_ids": ["target-reference-source"],
                "excluded_content_sha256": [], "host_target_skeleton_status": "unverified"},
            "other-task": {"target_family_ids": ["other-family"], "host_target_skeleton_status": "absent"},
        },
        "documents": [{"document_id": row["document_id"], "kind": "protocol_unit",
            "family_ids": [row["family_id"]], "source_ids": row["source_ids"],
            "content_sha256": canonical_sha256(row), "derived_from": []} for row in rows],
    }


def policy(manifest=None, **kwargs):
    return isolation_api().resolve_benchmark_rag_policy("blind-task", host_manifest=manifest or host_manifest(), **kwargs)


def retrieve(*rows, manifest=None, atomic_only=False, **kwargs):
    return build_semantic_action_retrieval(natural_language="Signature authentication", atomic_only=atomic_only,
        benchmark_policy=policy(manifest or host_manifest(*rows)), trusted_catalog=list(rows), **kwargs)


def test_client_exclusions_alone_cannot_assert_target_isolation():
    evidence = build_semantic_action_retrieval(natural_language="Signature", atomic_only=True,
                                              excluded_family_ids=["pretend-target"])
    assert evidence.get("isolation_status") == "isolation_unverified"
    assert evidence["retrieved_target_family"] is None


def test_legacy_catalog_is_not_loaded_when_no_safe_public_snapshot_is_supplied():
    with patch("sylph_tr.generation.semantic_action_rag.semantic_rag_catalog", side_effect=AssertionError("forbidden oracle access")):
        with pytest.raises(ValueError, match="public catalog|public_catalog|trusted_catalog"):
            build_semantic_action_retrieval(natural_language="Signature")


def test_unknown_host_task_rejected_even_when_client_excludes_a_family():
    api = isolation_api()
    with pytest.raises(ValueError, match="task"):
        api.resolve_benchmark_rag_policy("not-a-task", host_manifest=host_manifest(),
                                         additional_excluded_family_ids=["safe-family"])


def test_host_exclusions_cannot_be_replaced_by_client_values():
    evidence = retrieve(unit(), excluded_family_ids=["irrelevant"])
    assert {"target-family", "target-alias", "target-variant", "irrelevant"} <= set(evidence["excluded_family_ids"])
    assert evidence["isolation_status"] == "verified"
    assert evidence["retrieved_target_family"] is False
    assert evidence["host_target_skeleton_status"] == "unverified"


@pytest.mark.parametrize("target", ["target-family", "target-alias", "target-variant"])
def test_target_aliases_never_enter_selected_context(target):
    safe, forbidden = unit(), unit("target-doc", target)
    evidence = retrieve(safe, forbidden)
    assert evidence["retrieved_pilot_ids"] == ["public-safe"]
    assert "target-doc" in evidence["isolation_audit"]["blocked_document_ids"]


@pytest.mark.parametrize("reason", ["source", "hash", "derived", "explicit"])
def test_registered_target_provenance_closure_is_filtered(reason):
    safe, hidden = unit(), unit("indirect-doc", "apparently-safe")
    manifest = host_manifest(safe, hidden)
    record = manifest["documents"][1]
    if reason == "source":
        record["source_ids"] = ["target-reference-source"]
    elif reason == "hash":
        manifest["tasks"]["blind-task"]["excluded_content_sha256"] = [canonical_sha256(hidden)]
    elif reason == "derived":
        record["derived_from"] = ["target-reference"]
    else:
        manifest["tasks"]["blind-task"]["excluded_document_ids"].append("indirect-doc")
    evidence = retrieve(safe, hidden, manifest=manifest)
    assert evidence["retrieved_pilot_ids"] == ["public-safe"]


@pytest.mark.parametrize("alteration", ["unknown", "hash", "family", "source", "missing_source"])
def test_unknown_or_contradictory_provenance_fails_before_prompt(alteration):
    row = unit()
    manifest = host_manifest(row)
    if alteration == "unknown": manifest["documents"] = []
    if alteration == "hash": row["semantic_intent"] = "changed content"
    if alteration == "family": manifest["documents"][0]["family_ids"] = ["unrelated"]
    if alteration == "source": manifest["documents"][0]["source_ids"] = ["wrong-source"]
    if alteration == "missing_source": manifest["documents"][0]["source_ids"] = []
    with pytest.raises(ValueError, match="provenance|source|content|family|registered"):
        retrieve(row, manifest=manifest)


def test_atomic_path_works_without_loading_any_full_protocol_catalog():
    with patch("sylph_tr.generation.semantic_action_rag.semantic_rag_catalog", side_effect=AssertionError("oracle access")), \
         patch("sylph_tr.generation.semantic_action_rag.executable_operator_catalog", side_effect=AssertionError("composite loaded")):
        evidence = retrieve(atomic_only=True)
    assert evidence["isolation_status"] == "verified"
    assert evidence["retrieved_units"] == []
    assert evidence["retrieved_executable_operators"] == []
    assert evidence["retrieved_atomic_operators"]
    assert evidence["host_target_skeleton_status"] == "unverified"


@pytest.mark.parametrize("phase", ["cache", "repair", "retry", "context"])
def test_reuse_revalidates_actual_content_not_stored_isolation_boolean(phase):
    api = isolation_api()
    evidence = retrieve(unit())
    evil = unit("target-reference", "target-family")
    evidence["retrieved_units"] = [evil]
    evidence["retrieved_target_family"] = False
    evidence["isolation_status"] = "verified"
    evidence["retrieval_sha256"] = canonical_sha256({key: value for key, value in evidence.items() if key != "retrieval_sha256"})
    with pytest.raises(ValueError, match="provenance|registered|target|forbidden"):
        api.validate_retrieval_for_task(evidence, policy(), phase=phase)


def test_valid_cache_is_revalidated_without_retrieval_or_model_calls():
    api = isolation_api()
    evidence = retrieve(unit())
    result = api.validate_retrieval_for_task(evidence, policy(), phase="cache")
    assert result["isolation_status"] == "verified"
    assert result["document_ids"] == ["public-safe"]


def test_other_task_policy_or_modified_policy_cannot_reuse_old_context():
    api = isolation_api()
    evidence = retrieve(unit())
    other = api.resolve_benchmark_rag_policy("other-task", host_manifest=host_manifest())
    with pytest.raises(ValueError, match="policy|task"):
        api.validate_retrieval_for_task(evidence, other, phase="cache")
    changed = host_manifest()
    changed["policy_version"] = "new"
    with pytest.raises(ValueError, match="policy"):
        api.validate_retrieval_for_task(evidence, policy(changed), phase="context")


def test_cross_round_context_rejects_unattributed_text_and_target_packets():
    api = isolation_api()
    good = retrieve(unit())
    assert api.validate_retrieval_context([good], policy())["isolation_status"] == "verified"
    with pytest.raises(ValueError, match="context|schema|retrieval"):
        api.validate_retrieval_context([{"role": "assistant", "content": "cached reference model"}], policy())


def test_atomic_content_tampering_cannot_reuse_known_operator_id():
    api = isolation_api()
    evidence = retrieve(atomic_only=True)
    evidence["retrieved_atomic_operators"][0]["contract"]["injected"] = "target skeleton"
    evidence["retrieval_sha256"] = canonical_sha256({key: value for key, value in evidence.items() if key != "retrieval_sha256"})
    with pytest.raises(ValueError, match="atomic|content"):
        api.validate_retrieval_for_task(evidence, policy(), phase="context")


def test_benchmark_policy_is_snapshot_not_mutable_manifest_reference():
    manifest = host_manifest()
    frozen = policy(manifest)
    manifest["tasks"]["blind-task"]["target_family_ids"] = ["safe-family"]
    evidence = build_semantic_action_retrieval(natural_language="Signature", benchmark_policy=frozen,
        trusted_catalog=[unit()])
    assert evidence["retrieved_pilot_ids"] == ["public-safe"]


@pytest.mark.parametrize("field", ["schema_version", "policy_version", "tasks"])
def test_missing_or_unknown_policy_identity_fails_closed(field):
    manifest = host_manifest()
    manifest.pop(field)
    with pytest.raises(ValueError): policy(manifest)


def test_alias_cycles_and_duplicate_documents_fail_closed():
    manifest = host_manifest()
    manifest["family_aliases"] = {"a": "b", "b": "a"}
    with pytest.raises(ValueError, match="alias|cycle"): policy(manifest)
    manifest = host_manifest()
    manifest["documents"].append(deepcopy(manifest["documents"][0]))
    with pytest.raises(ValueError, match="duplicate"): policy(manifest)


@pytest.mark.parametrize("field,value", [
    ("cached_reference_model", "Out(secret)"),
    ("retrieved_family_ids", ["forged-target-free"]),
    ("retrieved_pilot_ids", ["a different candidate"]),
    ("retrieved_atomic_operator_ids", ["injected"]),
    ("scores", ["target code"]),
    ("excluded_family_ids", []),
    ("retrieval_scope", "anything"),
    ("authority", "trusted proof authority"),
    ("forbidden_oracle_material_present", True),
])
def test_cache_metadata_cannot_smuggle_untracked_context(field, value):
    api = isolation_api()
    evidence = retrieve(unit())
    evidence[field] = value
    evidence["retrieval_sha256"] = canonical_sha256({key: value for key, value in evidence.items() if key != "retrieval_sha256"})
    with pytest.raises(ValueError): api.validate_retrieval_for_task(evidence, policy(), phase="cache")


def test_cached_nested_audit_is_not_trusted_without_actual_provenance_reconstruction():
    api = isolation_api()
    evidence = retrieve(unit())
    evidence["isolation_audit"]["documents"][0]["source_ids"] = ["attacker-review"]
    evidence["retrieval_sha256"] = canonical_sha256({key: value for key, value in evidence.items() if key != "retrieval_sha256"})
    with pytest.raises(ValueError, match="audit|provenance"):
        api.validate_retrieval_for_task(evidence, policy(), phase="cache")


def test_registry_derivation_cycle_is_unknown_provenance_not_safe():
    one, two = unit("one"), unit("two")
    manifest = host_manifest(one, two)
    manifest["documents"][0]["derived_from"] = ["two"]
    manifest["documents"][1]["derived_from"] = ["one"]
    with pytest.raises(ValueError, match="cycle|provenance"):
        policy(manifest)


def test_explicit_public_composite_is_audited_without_loading_legacy_composites():
    composite = {**unit("public-composite"), "operator_id": "public-signature-guidance",
                 "proof_authority": "none", "semantic_intent": "Signature authentication binds both peers"}
    manifest = host_manifest(composite)
    manifest["documents"][0]["kind"] = "composite_operator"
    with patch("sylph_tr.generation.semantic_action_rag.executable_operator_catalog", side_effect=AssertionError("legacy composite")):
        evidence = retrieve(composite, manifest=manifest)
    assert evidence["retrieved_units"] == []
    assert evidence["retrieved_operator_ids"] == ["public-signature-guidance"]
    assert evidence["isolation_audit"]["documents"][0]["kind"] == "composite_operator"


def test_cache_cannot_relabel_protocol_as_composite_or_drop_selection_collection():
    api = isolation_api()
    evidence = retrieve(unit())
    evidence["retrieved_executable_operators"] = evidence.pop("retrieved_units")
    evidence["retrieved_units"] = []
    evidence["retrieval_sha256"] = canonical_sha256({key: value for key, value in evidence.items() if key != "retrieval_sha256"})
    with pytest.raises(ValueError, match="kind|provenance"):
        api.validate_retrieval_for_task(evidence, policy(), phase="cache")
