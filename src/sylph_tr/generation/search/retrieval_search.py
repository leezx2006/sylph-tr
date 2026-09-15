"""Shared advisory boundary for the canonical semantic-action workflow.

Retrieval ranks public knowledge, while existing search proposes typed action
plans. Neither can certify a candidate. This module deliberately does not load
the legacy full-corpus retriever, frozen properties, or reference protocols.
The caller owns task authorization and must supply the host-resolved policy.
"""
from copy import deepcopy
import json
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.ranking import RANKING_SCHEMA, LEGACY_RANKING_SCHEMA, analyzer_identity
from sylph_tr.rag.benchmark_rag_isolation import TrustedRagPolicy
from sylph_tr.rag.benchmark_rag_isolation import validate_retrieval_for_task
from sylph_tr.generation.planning.semantic_action_context import dependency_context
from sylph_tr.generation.planning.semantic_action_context import public_requirement_environment
from sylph_tr.rag.semantic_action_rag import atomic_prompt_guidance
from sylph_tr.rag.semantic_action_rag import build_ranked_semantic_action_retrieval
from sylph_tr.generation.search.signature_operator_search import synthesize_signature_operator_graph
from sylph_tr.generation.search.search_budget import SearchBudget

CONTEXT_VERSION = "sylph-tr.retrieval-search-context/1.0"
SEARCH_VERSION = "sylph-tr.retrieval-guided-search-receipt/1.0"
PROMPT_CONTEXT_MAX_CHARS = 60000


def _prompt_projection(retrieval, *, enabled, dependencies):
    prompt = {"atomic_guidance": atomic_prompt_guidance(retrieval, enabled=enabled),
              "retrieved_cross_family_semantics": [], "retrieved_executable_operators": []}
    if dependencies is not None:
        prompt["dependency_context"] = deepcopy(dependencies)
    omitted = []
    if len(json.dumps(prompt, ensure_ascii=False, sort_keys=True)) > PROMPT_CONTEXT_MAX_CHARS:
        raise ValueError("public dependency and operator context exceeds fixed budget")
    for prompt_key, source_key in (("retrieved_cross_family_semantics", "retrieved_units"),
                                    ("retrieved_executable_operators", "retrieved_executable_operators")):
        for row in retrieval[source_key] if enabled else []:
            prompt[prompt_key].append(deepcopy(row))
            if len(json.dumps(prompt, ensure_ascii=False, sort_keys=True)) > PROMPT_CONTEXT_MAX_CHARS:
                prompt[prompt_key].pop()
                omitted.append(row["document_id"])
    return prompt, {"max_chars": PROMPT_CONTEXT_MAX_CHARS,
                    "actual_chars": len(json.dumps(prompt, ensure_ascii=False, sort_keys=True)),
                    "omitted_document_ids": omitted, "truncation": "whole_public_documents_only",
                    "prompt_context_sha256": canonical_sha256(prompt)}


def prepare_retrieval_search_context(
    *, natural_language: str, candidate_id: str, phase: str,
    rag_enabled: bool, requirement_environment=None, plan=None,
    failed_step_id: str | None = None, atomic_only: bool = False,
    related_step_ids: Sequence[str] = (), search_root: Mapping[str, Any] | None = None,
    excluded_family_ids: Sequence[str] = (),
    benchmark_policy: TrustedRagPolicy | None = None,
    trusted_catalog: Sequence[Mapping[str, Any]] | None = None,
    ranking_mode: str = "bm25_rrf",
    public_contract_sha256: str | None = None,
) -> dict[str, Any]:
    """One public projection feeds ranking, prompts and search tie-breaks.

    Feedback is reconstructed from the current candidate by the host, not
    accepted as free-form text that might contain hidden goals or proof hints.
    A diagnostic class is advisory; only the verifier caller may block graphs.
    """
    if phase not in {"initial", "retry", "repair"} or type(rag_enabled) is not bool:
        raise ValueError("invalid retrieval/search phase or RAG switch")
    if not isinstance(candidate_id, str) or not candidate_id or len(candidate_id) > 256:
        raise ValueError("candidate identity is required and bounded")
    if plan is not None and not requirement_environment:
        raise ValueError("candidate context requires its requirement environment")
    if benchmark_policy is not None:
        benchmark_policy = benchmark_policy.adding_exclusions(excluded_family_ids)
    public, dependencies = None, None
    if requirement_environment:
        public = public_requirement_environment(requirement_environment)
        # Public analysis is advisory, not the full candidate acceptance gate.
        # Do not expose a private-goal-dependent IR or schedule hash to LLMs.
        analysis_input = {**public, "security_goals": []}
        # Bounded profiles constrain complete security-goal sets. Their
        # acceptance gate cannot be evaluated on a goal-free public view.
        analysis_input.pop("translation_profile", None)
        dependencies = dependency_context(analysis_input, plan=plan,
            candidate_id=candidate_id, failed_step_id=failed_step_id,
            public_contract_sha256=public_contract_sha256)
        dependencies["analysis_scope"] = "public_interface_only_not_full_candidate_acceptance"
        dependencies["declared_public_requirement_sha256"] = canonical_sha256(public)
        dependencies["excluded_from_advisory_analysis"] = ["security_goals", "translation_profile"]
    if not isinstance(related_step_ids, (tuple, list)) or any(not isinstance(s, str) for s in related_step_ids):
        raise ValueError("related steps must be an explicit candidate-local list")
    related = set(related_step_ids)
    available_steps = {s.get("step_id") for s in (plan or {}).get("steps", []) if isinstance(s, Mapping)}
    if related - available_steps:
        raise ValueError("related scope contains a step outside the current candidate")
    kinds = sorted({row["kind"] for rows in (dependencies or {}).get("relations", {}).values()
                    for row in rows if isinstance(row.get("kind"), str)
                    and (not related or row.get("step_id") in related)
                    and (failed_step_id is None or row.get("step_id") == failed_step_id)})
    query_context = {"phase": phase, "operation_kinds": kinds,
                     "related_step_ids": sorted(related),
                     "provenance": "host_dependency_analysis"}
    query = natural_language
    if plan is not None:
        # No raw failure message, goal name, formula, attack text or reference
        # answer is admitted into the shared retriever's query.
        query += "\nCurrent public operations: " + " ".join(kinds)
    ranked = build_ranked_semantic_action_retrieval(
        natural_language=query, requirement_environment=public,
        atomic_only=atomic_only or not rag_enabled or trusted_catalog == [],
        excluded_family_ids=excluded_family_ids, benchmark_policy=benchmark_policy,
        trusted_catalog=trusted_catalog,
        phase=phase,
        retrieval_enabled=rag_enabled,
        ranking_mode=ranking_mode if rag_enabled else "overlap",
    )
    retrieval = ranked["retrieval"]
    prompt, delivery = _prompt_projection(retrieval, enabled=rag_enabled, dependencies=dependencies)
    binding = {"candidate_id": candidate_id, "candidate_sha256": canonical_sha256(plan) if plan is not None else None,
               "phase": phase, "natural_language_sha256": canonical_sha256(natural_language),
               "public_requirement_sha256": canonical_sha256(public) if public is not None else None,
               "public_contract_sha256": public_contract_sha256,
               "search_root_sha256": canonical_sha256(search_root) if search_root is not None else None,
               "policy_sha256": benchmark_policy.policy_sha256 if benchmark_policy else None,
               "additional_excluded_family_ids": list(excluded_family_ids),
               "rag_enabled": rag_enabled}
    body = {"schema_version": CONTEXT_VERSION, "binding": binding,
            "query_context": query_context, "retrieval": retrieval,
            "ranking": ranked["ranking"], "prompt_context": prompt, "delivery": delivery,
            "operator_priority": [r["operator_id"] for r in prompt["atomic_guidance"]["operators"]],
            "proof_authority": "none"}
    return {**body, "context_sha256": canonical_sha256(body)}


def validate_retrieval_search_context(context, *, benchmark_policy=None):
    if not isinstance(context, Mapping) or context.get("schema_version") != CONTEXT_VERSION:
        raise ValueError("unknown retrieval/search context version")
    if context.get("context_sha256") != canonical_sha256({k: v for k, v in context.items() if k != "context_sha256"}):
        raise ValueError("retrieval/search context checksum mismatch")
    packet = context["retrieval"]
    if packet.get("retrieval_sha256") != canonical_sha256({k: v for k, v in packet.items() if k != "retrieval_sha256"}):
        raise ValueError("retrieval packet checksum mismatch")
    ranking = context.get("ranking", {})
    mode = ranking.get("mode")
    expected_version = "sylph-tr.semantic-action-ranking/1.0" if mode == "overlap" else "sylph-tr.semantic-action-ranking/2.0"
    if mode not in {"overlap", "bm25_rrf"} or ranking.get("schema_version") != expected_version or ranking.get("ranking_sha256") != canonical_sha256({k: v for k, v in ranking.items() if k != "ranking_sha256"}):
        raise ValueError("ranking checksum or version mismatch")
    if any(ranking.get(key) != packet.get(key) for key in ("query_sha256", "retrieval_sha256", "policy_sha256")):
        raise ValueError("ranking belongs to a different retrieval packet")
    for collection, field, key in (("units", "retrieved_units", "document_id"),
                                    ("operators", "retrieved_executable_operators", "document_id"),
                                    ("atomic_operators", "retrieved_atomic_operators", "operator_id")):
        collection_ranking = ranking.get("collections", {}).get(collection, {})
        if collection_ranking.get("mode") != mode or collection_ranking.get("schema_version") != (LEGACY_RANKING_SCHEMA if mode == "overlap" else RANKING_SCHEMA):
            raise ValueError("ranking collection mode or version mismatch")
        if mode == "bm25_rrf" and collection_ranking.get("analyzer") != analyzer_identity():
            raise ValueError("ranking analyzer identity is missing or unsupported; rerank current public input")
        if collection_ranking.get("selected_ids") != [r[key] for r in packet[field]]:
            raise ValueError("ranking selection differs from retrieved material")
    if benchmark_policy is not None:
        benchmark_policy = benchmark_policy.adding_exclusions(context["binding"]["additional_excluded_family_ids"])
        if context["binding"]["policy_sha256"] != benchmark_policy.policy_sha256:
            raise ValueError("retrieval/search context belongs to another host policy")
        validate_retrieval_for_task(packet, benchmark_policy, phase=context["binding"]["phase"])
    elif context["binding"]["policy_sha256"] is not None or packet.get("retrieval_scope") != "atomic_only":
        raise ValueError("host policy is required to reuse this retrieval/search context")
    enabled = context["binding"]["rag_enabled"]
    guide = atomic_prompt_guidance(packet, enabled=enabled)
    if context["prompt_context"]["atomic_guidance"] != guide or context["operator_priority"] != [r["operator_id"] for r in guide["operators"]]:
        raise ValueError("search priority differs from delivered code-owned guidance")
    expected_prompt, delivery = _prompt_projection(packet, enabled=enabled,
        dependencies=context["prompt_context"].get("dependency_context"))
    if context["prompt_context"] != expected_prompt or context["delivery"] != delivery:
        raise ValueError("prompt content differs from bounded host-validated retrieval")
    if context["proof_authority"] != "none":
        raise ValueError("retrieval/search cannot grant proof authority")


def search_with_retrieval_context(
    search_input: Mapping[str, Any], *, context: Mapping[str, Any] | None = None,
    benchmark_policy: TrustedRagPolicy | None = None,
    max_candidates: int = 128, synthesis_constraints: Mapping[str, Any] | None = None,
    search_budget: SearchBudget | None = None,
) -> dict[str, Any]:
    """Dispatch existing goal/environment search without a fallback algorithm.

    A context-free call is the explicit structural-admission path: no retrieval
    is performed and no guidance is invented. Native search budgets are passed
    unchanged. Retrieval never supplies counterexample blocking constraints.
    """
    if type(max_candidates) is not int or max_candidates < 1:
        raise ValueError("max_candidates must be a positive integer")
    priority = []
    if context is not None:
        validate_retrieval_search_context(context, benchmark_policy=benchmark_policy)
        root_hash = context["binding"].get("search_root_sha256")
        if root_hash is not None:
            if root_hash != canonical_sha256(search_input):
                raise ValueError("search input differs from frozen search root")
        elif not str(search_input.get("schema_version", "")).startswith("sylph-tr.signature-goal/"):
            public_hash = canonical_sha256(public_requirement_environment(search_input))
            if context["binding"]["public_requirement_sha256"] != public_hash:
                raise ValueError("search input differs from context public requirement")
        priority = list(context["operator_priority"])
    budget = search_budget if search_budget is not None else SearchBudget.for_candidates(max_candidates)
    composition = synthesize_signature_operator_graph(search_input, max_candidates=max_candidates,
        synthesis_constraints=deepcopy(synthesis_constraints), operator_priority=priority, search_budget=budget)
    receipt = {"schema_version": SEARCH_VERSION,
        "strategy": "signature_goal" if str(search_input.get("schema_version", "")).startswith("sylph-tr.signature-goal/") else "signature_environment",
        "input_sha256": canonical_sha256(search_input),
        "synthesis_constraints_sha256": canonical_sha256(synthesis_constraints or {}),
        "context_sha256": context["context_sha256"] if context is not None else None,
        "retrieval_sha256": context["retrieval"]["retrieval_sha256"] if context is not None else None,
        "native_budget": {"max_candidates": max_candidates, "unit": "existing strategy-native candidate budget; not LLM calls or Tamarin seconds"},
        "operator_priority": priority, "composition_sha256": canonical_sha256(composition),
        "supported": composition.get("supported") is True,
        "budget_report": budget.report(),
        "strict_acceptance_granted": False, "proof_authority": "none"}
    return {"composition": composition, "search_receipt": {**receipt, "receipt_sha256": canonical_sha256(receipt)}}
