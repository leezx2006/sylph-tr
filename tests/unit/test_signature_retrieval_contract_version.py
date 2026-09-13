"""Retrieved primitive advice must match the executable primitive semantics."""

import pytest

from sylph_tr.generation.semantic_action_rag import build_semantic_action_retrieval


@pytest.mark.parametrize("operator,ir_kind", [
    ("derive_public_key", "derive_public_key"),
    ("bind_identity", "bind_identity"),
    ("bind_context", "bind_context"),
])
def test_retrieval_describes_executable_key_and_binding_operations(operator, ir_kind):
    result = build_semantic_action_retrieval(natural_language=operator, atomic_only=True)
    row = next(row for row in result["retrieved_atomic_operators"] if row["operator_id"] == operator)
    assert row["contract"]["ir_operation"] == ir_kind
    assert row["proof_authority"] == "none"


def test_retrieved_advertised_key_verification_requires_trusted_key_pinning():
    result = build_semantic_action_retrieval(natural_language="verify_signature public_key_ref", atomic_only=True)
    row = next(row for row in result["retrieved_atomic_operators"] if row["operator_id"] == "verify_signature")
    assert "public_key_ref" in row["contract"]["inputs"]
    assert any("advertised key equals trusted registered key" in text for text in row["contract"]["preconditions"])


def test_retrieved_verification_distinguishes_registry_only_and_advertised_key_modes():
    result = build_semantic_action_retrieval(natural_language="verify_signature public_key_ref", atomic_only=True)
    row = next(row for row in result["retrieved_atomic_operators"] if row["operator_id"] == "verify_signature")
    assert row["contract"]["ports"]["key_ref"]["optional"] is False
    assert row["contract"]["ports"]["public_key_ref"]["optional"] is True


def test_retrieved_state_creation_does_not_advertise_only_linear_state():
    result = build_semantic_action_retrieval(natural_language="create_state", atomic_only=True)
    row = next(row for row in result["retrieved_atomic_operators"] if row["operator_id"] == "create_state")
    assert row["contract"]["state_effect"] == "create_declared_linear_or_persistent_state"
