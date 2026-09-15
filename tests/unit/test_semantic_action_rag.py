from __future__ import annotations

from copy import deepcopy

from sylph_tr.generation.semantic_action_rag import build_semantic_action_retrieval
from sylph_tr.generation.benchmark_rag_isolation import resolve_benchmark_rag_policy
from sylph_tr.hashing import canonical_sha256

from unit.test_semantic_action_plan import base_environment


def public_test_snapshot():
    """Explicit synthetic public fixtures; never load the hidden-answer catalog."""
    unit = {
        "document_id": "public-synthetic-protocol", "pilot_id": "public-synthetic-protocol",
        "family_id": "public-synthetic-family", "source_ids": ["test:public-synthetic"],
        "semantic_intent": "A signed challenge response binds both identities",
        "forbidden_oracle_material_present": False,
    }
    composite = {
        **unit, "document_id": "public-synthetic-composite", "operator_id": "signed_transcript_authentication",
        "authority": "recommendation_only_host_constructor_is_canonical", "proof_authority": "none",
    }
    manifest = {
        "schema_version": "sylph-tr.benchmark-rag-policy/1.0", "policy_version": "synthetic-tests-1",
        "family_aliases": {}, "tasks": {"public-test": {"target_family_ids": ["needham-schroeder-lowe"]}},
        "documents": [
            {"document_id": row["document_id"], "kind": kind, "family_ids": [row["family_id"]],
             "source_ids": row["source_ids"], "content_sha256": canonical_sha256(row), "derived_from": []}
            for row, kind in ((unit, "protocol_unit"), (composite, "composite_operator"))
        ],
    }
    return {"trusted_catalog": [unit, composite],
            "benchmark_policy": resolve_benchmark_rag_policy("public-test", host_manifest=manifest)}


def test_semantic_action_retrieval_is_deterministic_and_advisory() -> None:
    kwargs = {
        **public_test_snapshot(),
        "natural_language": "A fresh challenge uses sign and verify_signature to bind both identities and prevent replay.",
        "excluded_family_ids": ["needham-schroeder-lowe"],
        "requirement_environment": base_environment(),
    }
    first = build_semantic_action_retrieval(**kwargs)
    second = build_semantic_action_retrieval(**deepcopy(kwargs))
    assert first == second
    assert first["proof_authority"] == "none"
    assert first["retrieved_target_family"] is False
    assert first["forbidden_oracle_material_present"] is False
    assert "needham-schroeder-lowe" not in first["retrieved_family_ids"]
    assert 1 <= len(first["retrieved_units"]) <= 3
    assert 1 <= len(first["retrieved_executable_operators"]) <= 8
    assert "signed_transcript_authentication" in first["retrieved_operator_ids"]
    assert {"fresh", "sign", "verify_signature"} <= set(
        first["retrieved_atomic_operator_ids"]
    )
    assert first["atomic_operator_catalog_sha256"]
    assert all(
        row["proof_authority"] == "none"
        and "semantic_action_plan" not in row
        and "model_spthy" not in row
        for row in first["retrieved_atomic_operators"]
    )
    assert all(
        row["authority"] == "recommendation_only_host_constructor_is_canonical"
        and row["proof_authority"] == "none"
        for row in first["retrieved_executable_operators"]
    )


def test_semantic_action_retrieval_hash_changes_with_verifier_diagnostic() -> None:
    baseline = build_semantic_action_retrieval(
        **public_test_snapshot(),
        natural_language="Mutual authentication protocol",
        excluded_family_ids=["tls13-certificate-handshake"],
    )
    repair = build_semantic_action_retrieval(
        **public_test_snapshot(),
        natural_language="Mutual authentication protocol\nVerifier diagnostic: transcript binding missing",
        excluded_family_ids=["tls13-certificate-handshake"],
    )
    assert baseline["query_sha256"] != repair["query_sha256"]
    assert "tls13-certificate-handshake" not in repair["retrieved_family_ids"]
