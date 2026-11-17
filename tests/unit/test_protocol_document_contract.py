"""Source-bound obligations are structural evidence, not an NL completeness proof."""

from copy import deepcopy
import hashlib
import pytest


SOURCE = "Alice signs the challenge. Bob verifies it before committing."


def document_contract():
    return {
        "schema_version": "sylph-tr.protocol-document-contract/1.0",
        "protocol_id": "SignedChallenge", "task_mode": "synthesize_new",
        "source": {"id": "test-requirement", "revision": "1",
            "sha256": hashlib.sha256(SOURCE.encode()).hexdigest()},
        "obligations": [{
            "id": "roles", "category": "roles_and_identity",
            "source_spans": [{"start": 0, "end": 5, "quote": "Alice"}],
            "target": {"artifact": "requirement_environment", "pointer": "/roles/0/id"},
            "expected": "Alice",
        }],
        "holes": [], "ambiguities": [], "unsupported_requirements": [], "assumptions": [],
    }


def check(contract, artifacts):
    from sylph_tr.generation.protocol_document_contract import check_document_obligations
    return check_document_obligations(contract, source_text=SOURCE, artifacts=artifacts)


def validate(contract, source=SOURCE):
    from sylph_tr.generation.protocol_document_contract import validate_document_contract
    return validate_document_contract(contract, source_text=source)


def test_contract_compares_actual_artifact_not_claimed_pass():
    doc = document_contract()
    report = check(doc, {"requirement_environment": {"roles": [{"id": "Mallory"}]}, "passed": True})
    assert report["constraints_satisfied"] is False
    assert report["obligations"][0]["status"] == "mismatch"
    assert report["obligations"][0]["actual"] == "Mallory"
    assert report["semantic_fidelity_passed"] is False


def test_matching_contract_is_not_a_fidelity_certificate():
    report = check(document_contract(), {"requirement_environment": {"roles": [{"id": "Alice"}]}})
    assert report["constraints_satisfied"] is True
    assert report["semantic_fidelity_passed"] is False
    assert report["source_coverage"] == "requires_independent_review"


@pytest.mark.parametrize("mutation", [
    lambda d: d.update(coverage=1.0),
    lambda d: d["source"].update(sha256="0" * 64),
    lambda d: d["obligations"][0]["source_spans"][0].update(quote="Bob"),
    lambda d: d["obligations"][0]["source_spans"][0].update(start=True),
    lambda d: d["obligations"][0].update(source_spans=[]),
    lambda d: d["obligations"].append(deepcopy(d["obligations"][0])),
    lambda d: d.update(obligations=[]),
    lambda d: d["obligations"][0]["target"].update(pointer="/bad~9field"),
    lambda d: d["obligations"][0]["target"].update(artifact="claimed_verifier_result"),
    lambda d: d["obligations"][0].update(category="invented_semantics"),
    lambda d: d["obligations"][0].update(expected=float("nan")),
])
def test_malformed_or_forged_contract_is_rejected(mutation):
    doc = document_contract()
    mutation(doc)
    with pytest.raises(ValueError):
        validate(doc)


def test_source_revision_cannot_reuse_old_contract():
    with pytest.raises(ValueError, match="source"):
        validate(document_contract(), source=SOURCE + " The message must also be encrypted.")


@pytest.mark.parametrize("field", ["ambiguities", "unsupported_requirements"])
def test_unresolved_requirement_never_passes_even_if_target_matches(field):
    doc = document_contract()
    doc[field] = [{"id": "unresolved", "description": "Inner field could be identity or public key.",
        "source_spans": [{"start": 0, "end": 5, "quote": "Alice"}]}]
    report = check(doc, {"requirement_environment": {"roles": [{"id": "Alice"}]}})
    assert report["constraints_satisfied"] is False
    assert report[field] == doc[field]


@pytest.mark.parametrize("expected,actual", [(True, 1), (1, True), (None, "missing")])
def test_json_types_and_missing_targets_are_distinct(expected, actual):
    doc = document_contract()
    doc["obligations"][0]["expected"] = expected
    report = check(doc, {"requirement_environment": {} if actual == "missing" else {"roles": [{"id": actual}]}})
    assert report["constraints_satisfied"] is False


def test_nested_crypto_structure_is_not_flattened_or_reordered():
    doc = document_contract()
    doc["obligations"][0].update(category="cryptographic_structure", expected={
        "op": "sign", "message": {"op": "encrypt", "message": "payload", "key": "pkB"}, "key": "skA"})
    doc["obligations"][0]["target"] = {"artifact": "protocol_dsl", "pointer": "/message"}
    report = check(doc, {"protocol_dsl": {"message": {
        "op": "encrypt", "message": {"op": "sign", "message": "payload", "key": "skA"}, "key": "pkB"}}})
    assert report["obligations"][0]["status"] == "mismatch"


def test_finite_holes_restrict_choices_without_granting_unrelated_edits():
    doc = document_contract()
    doc["holes"] = [{"id": "owner-choice", "target": {"artifact": "semantic_action_plan", "pointer": "/owner"},
        "allowed_values": ["Alice", "Bob"], "source_spans": [{"start": 0, "end": 5, "quote": "Alice"}]}]
    artifacts = {"requirement_environment": {"roles": [{"id": "Alice"}]}, "semantic_action_plan": {"owner": "Bob"}}
    assert check(doc, artifacts)["constraints_satisfied"] is True
    artifacts["semantic_action_plan"]["owner"] = "Mallory"
    assert check(doc, artifacts)["constraints_satisfied"] is False
    doc["task_mode"] = "model_existing"
    with pytest.raises(ValueError, match="hole"):
        validate(doc)


def test_holes_cannot_overlap_or_relax_a_fixed_obligation():
    doc = document_contract()
    doc["holes"] = [{"id": "erase-roles", "target": {"artifact": "requirement_environment", "pointer": "/roles"},
        "allowed_values": [[]], "source_spans": [{"start": 0, "end": 5, "quote": "Alice"}]}]
    with pytest.raises(ValueError, match="overlap"):
        validate(doc)


def test_validation_preserves_input_and_records_modeling_assumptions():
    doc = document_contract()
    doc["assumptions"] = [{"id": "keys", "description": "Long term keys remain uncompromised.",
        "origin": "modeling", "source_spans": []}]
    before = deepcopy(doc)
    result = validate(doc)
    assert doc == before
    result["assumptions"].clear()
    assert doc["assumptions"] == before["assumptions"]


def test_pipeline_refuses_document_mismatch_before_prover(tmp_path):
    from sylph_tr.benchmark.semantic_action_pipeline import run_semantic_action_pipeline, SemanticActionPipelineConfig
    from unit.test_semantic_action_plan import base_environment, base_plan
    doc = document_contract()
    doc["obligations"][0]["expected"] = "Mallory"
    result = run_semantic_action_pipeline(run_id="doc-mismatch", requirement_environment=base_environment(),
        semantic_action_plan=base_plan(), document_contract=doc, source_text=SOURCE,
        config=SemanticActionPipelineConfig(tamarin="deliberately-unavailable", artifact_dir=tmp_path))
    assert result["status"] == "document_contract_rejected"
    assert result["document_contract_check"]["constraints_satisfied"] is False
    assert result["accepted"] is False
    assert not (tmp_path / "doc-mismatch" / "model.spthy").exists()


@pytest.mark.parametrize("bind_document", [False, True])
def test_legacy_fidelity_signature_cannot_authorize_a_different_document(tmp_path, bind_document, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.benchmark.semantic_action_pipeline import (
        run_semantic_action_pipeline, SemanticActionPipelineConfig,
        semantic_action_fidelity_binding, make_semantic_action_fidelity_evidence,
        REQUIRED_SEMANTIC_FIDELITY_CHECKS,
    )
    from integration.test_semantic_action_pipeline import adapter
    from unit.test_semantic_action_plan import base_environment, base_plan
    # Importing adapter() does not activate the other module's autouse fixture.
    # This test uses the same isolated fake toolchain; production identity gates
    # must still reject an unknown executable before any fidelity decision.
    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint",
                        lambda _: {"verified_identity": True, "runtime": {
                            "tamarin_version": "1.12.0", "maude_version": "3.2.1"}})
    key = Ed25519PrivateKey.generate()
    doc = document_contract()
    def reviewer(environment, projection):
        binding = semantic_action_fidelity_binding(projection)
        if bind_document:
            binding.update(document_contract_sha256=canonical_sha256(doc), source_sha256=doc["source"]["sha256"])
        return make_semantic_action_fidelity_evidence(binding,
            checks={name: True for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS}, evaluator="test-only",
            signing_private_key=key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
            evaluation_report_sha256="a" * 64)
    result = run_semantic_action_pipeline(run_id="doc-binding", requirement_environment=base_environment(),
        semantic_action_plan=base_plan(), document_contract=doc, source_text=SOURCE, fidelity_evaluator=reviewer,
        config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path,
            trusted_fidelity_evaluators={"test-only": key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)}))
    assert result["document_contract_check"]["constraints_satisfied"] is True
    # This fixture supplies no host-frozen properties. Matching document
    # fidelity alone cannot grant full workflow acceptance.
    assert result["accepted"] is False
    assert result["semantic_fidelity_passed"] is bind_document
    assert result["executability_proved"] is True
    assert result["security_goal_proved"] is True
    if not bind_document:
        assert any(row["code"] == "fidelity.binding" for row in result["semantic_fidelity"]["violations"])
