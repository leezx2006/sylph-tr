from __future__ import annotations

import json

import pytest

from sylph_tr.generation.verifier_conditioned_rag import (
    RetrievalScope,
    VerifierConditionedRag,
)


class FakeBackend:
    def __init__(self) -> None:
        self.calls = []

    def retrieve(self, **kwargs):
        self.calls.append(kwargs)
        return {
            "schema_version": "test/1.0",
            "retriever": "fake-hybrid",
            "corpus_hash": "c" * 64,
            "query_sha256": "q" * 64,
            "graph_hash": "g" * 64,
            "graph_context_hash": "h" * 64,
            "governance": {"fail_closed": True},
            "hits": [
                {
                    "chunk_id": "leaked",
                    "context_type": "code_example",
                    "source_path": "benchmarks/autosm18/nsl_case_01/reference.spthy",
                    "source_sha256": "1" * 64,
                    "title": "NSL case 01 reference",
                    "text": "the hidden answer",
                    "governance": {"generation_allowed": True},
                },
                {
                    "chunk_id": "safe-template",
                    "context_type": "property_template",
                    "source_path": "knowledge/templates/authentication.yaml",
                    "source_sha256": "2" * 64,
                    "title": "Transcript-bound commit",
                    "text": "verify the signature and transcript before Commit",
                    "verified": True,
                    "governance": {"generation_allowed": True},
                },
            ],
        }


def test_online_retrieval_is_constraint_conditioned_and_leakage_filtered() -> None:
    backend = FakeBackend()
    rag = VerifierConditionedRag(backend)
    evidence = rag.retrieve_online_action(
        requirement="Authenticate the responder and bind the transcript",
        state={
            "state_sha256": "s" * 64,
            "fact_signatures": [{"name": "Commit"}],
            "draft_rule": {"name": "ResponderFinish"},
        },
        constraints={
            "allowed_operations": ["AddPremise", "AddAction"],
            "blocking_obligations": ["peer_evidence"],
            "provisional_diagnostics": [
                {"code": "authentication.commit_before_peer_evidence"}
            ],
        },
        last_feedback={
            "reason": "Commit is premature",
            "diagnostics": [
                {"code": "authentication.commit_before_peer_evidence"}
            ],
        },
        recommended_operation="AddPremise",
        scope=RetrievalScope(evaluation_case_id="autosm18-nsl-case-01"),
    )
    query = backend.calls[0]["query"]
    assert "authentication.commit_before_peer_evidence" in query
    assert "AddPremise" in query
    assert evidence["selected_unit_count"] == 1
    assert evidence["knowledge_units"][0]["unit_id"] == "safe-template"
    assert evidence["knowledge_units"][0]["authority"] == "retrieval_guidance_only"
    assert evidence["leakage_filter"]["rejections"][0]["reason"] == "same_evaluation_case"
    assert evidence["binding"]["state_sha256"] == "s" * 64


def test_benchmark_scope_fails_closed_without_exact_oracle_hashes() -> None:
    with pytest.raises(ValueError, match="evaluation_case_id"):
        RetrievalScope(benchmark_isolation_required=True)
    with pytest.raises(ValueError, match="excluded source hashes"):
        RetrievalScope(
            evaluation_case_id="autosm18-nsl-case-01",
            benchmark_isolation_required=True,
        )
    scope = RetrievalScope(
        evaluation_case_id="autosm18-nsl-case-01",
        excluded_source_sha256=("1" * 64,),
        benchmark_isolation_required=True,
    )
    assert scope.to_data()["isolation_ready"] is True


def test_property_template_requires_explicit_machine_verification() -> None:
    backend = FakeBackend()
    backend.retrieve = lambda **kwargs: {
        "schema_version": "test/1.0",
        "retriever": "fake-hybrid",
        "corpus_hash": "c" * 64,
        "hits": [
            {
                "chunk_id": "unattested",
                "context_type": "property_template",
                "source_path": "knowledge/templates/unattested.yaml",
                "source_sha256": "3" * 64,
                "title": "Unattested",
                "text": "a template with no verification field",
                "governance": {"generation_allowed": True},
            }
        ],
    }
    evidence = VerifierConditionedRag(backend).retrieve_online_action(
        requirement="test",
        state={"state_sha256": "s" * 64, "fact_signatures": [], "draft_rule": None},
        constraints={"allowed_operations": [], "blocking_obligations": [], "provisional_diagnostics": []},
        last_feedback=None,
        recommended_operation=None,
    )
    assert evidence["knowledge_units"][0]["evidence"]["verification_status"] == "governed_reference"


def test_repair_retrieval_binds_failed_lemma_attack_slice_and_frozen_property() -> None:
    backend = FakeBackend()
    rag = VerifierConditionedRag(backend)
    protocol = {"theory_name": "P", "rules": [{"name": "ResponderFinish"}]}
    properties = {
        "properties": [
            {"kind": "authentication", "lemma_name": "injective_agreement"}
        ]
    }
    result = {
        "status": "falsified",
        "proofs": [
            {
                "lemma": "injective_agreement",
                "status": "falsified",
                "constraints": [{"code": "auth.transcript_unbound"}],
                "attack_trace": {"rule_sequence": ["ResponderFinish", "Replay"]},
            }
        ],
        "causal_analyses": [
            {
                "backward_slice": {"rule_names": ["ResponderFinish"]},
                "rollback": {"rule_name": "ResponderFinish", "action_id": "a17"},
            }
        ],
    }
    evidence = rag.retrieve_security_repair(
        protocol_ast=protocol,
        property_ast=properties,
        result=result,
    )
    query = backend.calls[0]["query"]
    assert "injective_agreement" in query
    assert "ResponderFinish Replay" in query
    assert "auth.transcript_unbound" in query
    assert backend.calls[0]["property_families"] == ("authentication",)
    assert evidence["binding"]["property_ast_sha256"]
    assert evidence["prompt_context"]["claim_boundary"].startswith(
        "These units are proposal guidance"
    )
    json.dumps(evidence, sort_keys=True)
