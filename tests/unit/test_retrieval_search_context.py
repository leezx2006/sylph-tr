"""One advisory context for retrieval, proposal, and local repair; no providers."""
from copy import deepcopy
import importlib
import importlib.util
import json

import pytest

from sylph_tr.hashing import canonical_sha256
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_semantic_action_rag import public_test_snapshot


def api():
    name = "sylph_tr.generation.retrieval_search"
    assert importlib.util.find_spec(name) is not None, "shared retrieval/search context is not implemented"
    return importlib.import_module(name)


def prepare(**changes):
    kwargs = dict(natural_language="Alice signs a challenge for Bob.",
                  requirement_environment=base_environment(), candidate_id="public:initial",
                  phase="initial", rag_enabled=True, atomic_only=False,
                  **public_test_snapshot())
    kwargs.update(changes)
    return api().prepare_retrieval_search_context(**kwargs)


def test_one_binding_covers_retrieved_ranked_and_delivered_material():
    context = prepare()
    assert context == prepare()
    assert context["binding"]["candidate_id"] == "public:initial"
    assert context["binding"]["phase"] == "initial"
    assert context["binding"]["policy_sha256"] == context["retrieval"]["policy_sha256"]
    prompt = context["prompt_context"]
    assert prompt["atomic_guidance"]["retrieval_sha256"] == context["retrieval"]["retrieval_sha256"]
    assert prompt["dependency_context"]["candidate_id"] == "public:initial"
    assert prompt["retrieved_cross_family_semantics"] == context["retrieval"]["retrieved_units"]
    assert context["context_sha256"] == canonical_sha256({k: v for k, v in context.items() if k != "context_sha256"})
    assert context["proof_authority"] == "none"


def test_disabled_rag_neither_delivers_nor_prioritizes_retrieved_knowledge():
    context = prepare(rag_enabled=False)
    assert context["retrieval"]["retrieval_scope"] == "atomic_only"
    assert context["prompt_context"]["atomic_guidance"]["operators"] == []
    assert context["prompt_context"]["retrieved_cross_family_semantics"] == []
    assert context["prompt_context"]["retrieved_executable_operators"] == []
    assert context["operator_priority"] == []
    assert context["prompt_context"]["dependency_context"]["proof_authority"] == "none"


def test_private_goal_changes_do_not_change_retrieval_query_or_prompt():
    before = prepare()
    environment = base_environment()
    # Valid goal IDs are scorer-owned, and should not become retrieval tokens.
    for goal in environment["security_goals"]:
        goal["id"] = "SecretHiddenGoal" + goal["id"]
    after = prepare(requirement_environment=environment)
    assert before["retrieval"] == after["retrieval"]
    assert before["prompt_context"] == after["prompt_context"]
    assert "SecretHiddenGoal" not in json.dumps(after)


def test_repair_query_uses_current_candidate_dependencies_not_freeform_private_feedback():
    plan = base_plan()
    bad = deepcopy(plan)
    step = next(s for s in bad["steps"] if any(o["kind"] == "sign_registered" for o in s["operations"]))
    op = next(o for o in step["operations"] if o["kind"] == "sign_registered")
    op["key_ref"] = next(k["id"] for k in base_environment()["keys"] if k["kind"] == "verification_public")
    repaired_context = prepare(phase="repair", plan=bad, candidate_id="public:repair", failed_step_id=step["step_id"])
    assert repaired_context["binding"]["candidate_sha256"] == canonical_sha256(bad)
    assert repaired_context["prompt_context"]["dependency_context"]["candidate_status"] == "failed_candidate"
    assert repaired_context["retrieval"]["query_sha256"] != prepare()["retrieval"]["query_sha256"]
    assert "sign_registered" in repaired_context["query_context"]["operation_kinds"]
    assert repaired_context["query_context"]["provenance"] == "host_dependency_analysis"


def test_search_cannot_accept_a_tampered_or_cross_candidate_context():
    context = prepare()
    context["operator_priority"] = ["emit_commit"]
    with pytest.raises(ValueError, match="context.*checksum"):
        api().search_with_retrieval_context(base_environment(), context=context)
    other = base_environment()
    other["protocol_id"] = "AnotherCandidate"
    with pytest.raises(ValueError, match="public requirement"):
        api().search_with_retrieval_context(other, context=prepare(),
            benchmark_policy=public_test_snapshot()["benchmark_policy"])


def test_search_is_advisory_and_records_exact_budget_and_context():
    from unit.test_signature_operator_search import _renamed_signature_environment
    environment = _renamed_signature_environment()
    context = prepare(requirement_environment=environment, atomic_only=True)
    output = api().search_with_retrieval_context(environment, context=context, max_candidates=3,
        benchmark_policy=public_test_snapshot()["benchmark_policy"])
    assert output["composition"]["supported"] is True
    receipt = output["search_receipt"]
    assert receipt["context_sha256"] == context["context_sha256"]
    assert receipt["input_sha256"] == canonical_sha256(environment)
    assert receipt["native_budget"]["max_candidates"] == 3
    assert receipt["strict_acceptance_granted"] is False
    assert receipt["proof_authority"] == "none"
    assert "accepted" not in output


@pytest.mark.parametrize("mutation", ["digest", "packet", "selected"])
def test_ranking_audit_cannot_diverge_even_with_rehashed_context(mutation):
    context = prepare()
    if mutation == "digest":
        context["ranking"]["ranking_sha256"] = "0" * 64
    else:
        if mutation == "packet":
            context["ranking"]["retrieval_sha256"] = "0" * 64
        else:
            context["ranking"]["collections"]["atomic_operators"]["selected_ids"] = []
        context["ranking"]["ranking_sha256"] = canonical_sha256({k: v for k, v in context["ranking"].items() if k != "ranking_sha256"})
    context["context_sha256"] = canonical_sha256({k: v for k, v in context.items() if k != "context_sha256"})
    with pytest.raises(ValueError, match="ranking"):
        api().validate_retrieval_search_context(context, benchmark_policy=public_test_snapshot()["benchmark_policy"])


def test_repair_prompt_does_not_hash_hidden_ir_or_goal_identifiers():
    environment = base_environment()
    before = prepare(plan=base_plan(), phase="repair")
    environment["security_goals"][0]["id"] = "HiddenGoalCanary"
    after = prepare(plan=base_plan(), phase="repair", requirement_environment=environment)
    assert before["prompt_context"] == after["prompt_context"]


def test_public_documents_are_bounded_by_whole_rows_and_omissions_are_audited():
    snapshot = public_test_snapshot()
    snapshot["trusted_catalog"][0]["semantic_intent"] = "signed challenge " * 10000
    manifest = snapshot["benchmark_policy"].manifest
    manifest["documents"][0]["content_sha256"] = canonical_sha256(snapshot["trusted_catalog"][0])
    from sylph_tr.generation.benchmark_rag_isolation import resolve_benchmark_rag_policy
    snapshot["benchmark_policy"] = resolve_benchmark_rag_policy("public-test", host_manifest=manifest)
    context = prepare(**snapshot)
    assert len(json.dumps(context["prompt_context"], ensure_ascii=False, sort_keys=True)) <= 60000
    assert context["delivery"]["omitted_document_ids"] == ["public-synthetic-protocol"]
    assert context["prompt_context"]["retrieved_cross_family_semantics"] == []
    api().validate_retrieval_search_context(context, benchmark_policy=snapshot["benchmark_policy"])


def test_additional_exclusions_strengthen_the_same_host_policy_binding():
    context = prepare(excluded_family_ids=["another-target"])
    assert "another-target" in context["retrieval"]["excluded_family_ids"]
    assert context["binding"]["policy_sha256"] == context["retrieval"]["policy_sha256"]
    api().validate_retrieval_search_context(context, benchmark_policy=public_test_snapshot()["benchmark_policy"])
