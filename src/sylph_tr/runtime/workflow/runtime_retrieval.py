"""Retrieval policy, search guidance and durable search resource accounting.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
import threading
from copy import deepcopy
from typing import Any, Mapping
from sylph_tr.rag.benchmark_rag_isolation import resolve_public_rag_policy


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    RAG_RUNTIME_ERRORS: Any
    RagNotReadyError: Any
    ResourceSearchBudget: Any
    STOP_STATUSES: Any
    SearchStopped: Any
    _atomic_write_json: Any
    _bounded_int: Any
    _canonical_hash: Any
    _rag_blocker: Any
    _sha256_text: Any
    canonical_sha256: Any
    prepare_retrieval_search_context: Any
    rerank_with_protocol_semantic_graph: Any
    resolve_benchmark_rag_policy: Any
    retrieval_query_from_workflow: Any
    search_with_retrieval_context: Any
    text_sha256: Any
    validate_retrieval_context: Any
    validate_retrieval_for_task: Any
    validate_retrieval_search_context: Any


def _planned_retrieval_context(
    self,
    *,
    requirement_analysis: Mapping[str, Any],
    base_context: Mapping[str, Any],
    graph_enabled: bool = True,
    channel_mode: str = 'hybrid',
    _ports: Dependencies,
) -> dict[str, Any]:
    if str(base_context.get("retriever", "")).startswith(
        "structured-cot-planned-hybrid"
    ):
        return dict(base_context)
    hits: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add_hit(hit: Mapping[str, Any], *, purpose: str, query_index: int) -> None:
        identity = str(
            hit.get("doc_id")
            or hit.get("chunk_id")
            or hit.get("model_id")
            or hit.get("template_id")
            or f"{hit.get('source_path')}::{hit.get('title')}"
        )
        if identity in seen or len(hits) >= 8:
            return
        seen.add(identity)
        row = dict(hit)
        if isinstance(row.get("text"), str):
            row["text"] = row["text"][:1_800]
        row["planned_retrieval"] = {
            "purpose": purpose,
            "query_index": query_index,
        }
        hits.append(row)

    base_hits = base_context.get("hits", [])
    if isinstance(base_hits, list):
        for hit in base_hits:
            if isinstance(hit, Mapping):
                add_hit(hit, purpose="base_obligation_retrieval", query_index=0)

    executions: list[dict[str, Any]] = []
    graph_hashes: set[str] = set()
    base_graph_hash = base_context.get("graph_hash")
    if isinstance(base_graph_hash, str):
        graph_hashes.add(base_graph_hash)
    plan = requirement_analysis.get("retrieval_plan", [])
    if isinstance(plan, list):
        for index, item in enumerate(plan, start=1):
            if not isinstance(item, Mapping):
                continue
            query = str(item.get("query", ""))
            obligation_ids = [
                value for value in item.get("obligation_ids", [])
                if isinstance(value, str)
            ]
            result = self.rag.retrieve(
                query=query,
                obligation_ids=obligation_ids or ["O_proof"],
                top_k_per_obligation=1,
                max_total_hits=4,
                graph_enabled=graph_enabled,
                channel_mode=channel_mode,
            )
            executions.append(
                {
                    "query_index": index,
                    "purpose": item.get("purpose"),
                    "query_sha256": result.get("query_sha256"),
                    "obligation_ids": obligation_ids,
                    "hit_count": len(result.get("hits", [])),
                    "graph_hash": result.get("graph_hash"),
                    "graph_path_count": (
                        result.get("graph", {}).get("path_count")
                        if isinstance(result.get("graph"), Mapping)
                        else 0
                    ),
                }
            )
            if isinstance(result.get("graph_hash"), str):
                graph_hashes.add(str(result["graph_hash"]))
            for hit in result.get("hits", []):
                if isinstance(hit, Mapping):
                    add_hit(
                        hit,
                        purpose=str(item.get("purpose", "unknown")),
                        query_index=index,
                    )
    return {
        "schema_version": "1.0",
        "retriever": "structured-cot-planned-hybrid-v1",
        "corpus_hash": self.rag.corpus_hash,
        "obligation_ids": list(base_context.get("obligation_ids", [])),
        "routed": [
            dict(item)
            for item in base_context.get("routed", [])
            if isinstance(item, Mapping)
        ],
        "channels": (
            dict(base_context.get("channels", {}))
            if isinstance(base_context.get("channels"), Mapping)
            else {}
        ),
        "graph_hash": (
            next(iter(graph_hashes)) if len(graph_hashes) == 1 else _ports._canonical_hash(sorted(graph_hashes))
            if graph_hashes
            else None
        ),
        "graph_hashes": sorted(graph_hashes),
        "planned_queries": executions,
        "hits": hits,
    }


def rag_payload(self, *, _ports: Dependencies) -> dict[str, Any]:
    try:
        stats = self.rag.stats()
        from sylph_tr.rag.readiness import cached_retrieval_probe
        probe = cached_retrieval_probe(self)
        hit_count = len(probe.get("hits", [])) if isinstance(probe.get("hits"), list) else 0
        if hit_count < 1:
            raise RuntimeError("RAG probe returned no results")
        from sylph_tr.rag.readiness import public_snapshot_readiness
        return {**stats, "probe": {"passed": True, "hit_count": hit_count},
                "canonical_public": public_snapshot_readiness(self.trusted_public_rag_catalog, self.public_rag_manifest)}
    except _ports.RAG_RUNTIME_ERRORS as exc:
        blocker = _ports._rag_blocker(exc)
        raise _ports.RagNotReadyError("RAG runtime is not ready", blockers=[blocker]) from exc


def retrieve_rag(self, payload: Mapping[str, Any], *, _ports: Dependencies) -> dict[str, Any]:
    query = payload.get("query")
    if not isinstance(query, str) or not query.strip():
        raise ValueError("query must be a non-empty string")
    if len(query) > 40_000:
        raise ValueError("query is too long")
    raw_obligations = payload.get("obligation_ids", ["O_proof"])
    if isinstance(raw_obligations, str):
        obligation_ids = [raw_obligations]
    elif isinstance(raw_obligations, list) and all(
        isinstance(item, str) for item in raw_obligations
    ):
        obligation_ids = raw_obligations
    else:
        raise ValueError("obligation_ids must be a string or string list")
    if not obligation_ids:
        obligation_ids = ["O_proof"]
    raw_categories = payload.get("categories", [])
    if isinstance(raw_categories, str):
        categories = [raw_categories]
    elif isinstance(raw_categories, list) and all(
        isinstance(item, str) for item in raw_categories
    ):
        categories = raw_categories
    else:
        raise ValueError("categories must be a string or string list")
    raw_families = payload.get("property_families", [])
    if isinstance(raw_families, str):
        property_families = [raw_families]
    elif isinstance(raw_families, list) and all(
        isinstance(item, str) for item in raw_families
    ):
        property_families = raw_families
    else:
        raise ValueError("property_families must be a string or string list")
    top_k_per_obligation = _ports._bounded_int(
        payload.get("top_k_per_obligation"),
        default=3,
        minimum=1,
        maximum=8,
    )
    max_total_hits = _ports._bounded_int(
        payload.get("max_total_hits"),
        default=12,
        minimum=1,
        maximum=30,
    )
    graph_enabled = payload.get("graph_enabled")
    if "graph_enabled" in payload and not isinstance(graph_enabled, bool):
        raise ValueError("graph_enabled must be a boolean")
    graph_rerank = payload.get("graph_rerank", True)
    if not isinstance(graph_rerank, bool):
        raise ValueError("graph_rerank must be a boolean")
    channel_mode = payload.get("channel_mode", "hybrid")
    if type(channel_mode) is not str or channel_mode not in {"hybrid", "bm25_only", "vector_only", "chunk_only"}:
        raise ValueError("channel_mode must be hybrid, bm25_only, vector_only, or chunk_only")
    model_first_enabled = payload.get("model_first_enabled", True)
    if type(model_first_enabled) is not bool:
        raise ValueError("model_first_enabled must be a boolean")
    paper_references_enabled = payload.get("paper_references_enabled", True)
    if type(paper_references_enabled) is not bool:
        raise ValueError("paper_references_enabled must be a boolean")
    resource_controls = {}
    for field, default, maximum in (("context_token_budget", 6000, 120000), ("max_chunks_per_model", 2, 30)):
        value = payload.get(field, default)
        # Missing controls keep the historical defaults. Explicit null, bool,
        # float and numeric strings are invalid rather than silently coerced.
        if type(value) is not int or not 0 <= value <= maximum:
            raise ValueError(f"{field} must be an integer between 0 and {maximum}")
        resource_controls[field] = value
    try:
        if graph_enabled is None:
            graph_enabled = getattr(self.rag, "default_graph_enabled", True)
        return self.rag.retrieve(
            query=query.strip(), obligation_ids=obligation_ids,
            categories=categories, property_families=property_families,
            top_k_per_obligation=top_k_per_obligation,
            max_total_hits=max_total_hits,
            graph_enabled=graph_enabled,
            graph_rerank=graph_rerank,
            channel_mode=channel_mode,
            paper_references_enabled=paper_references_enabled,
            model_first_enabled=model_first_enabled,
            **resource_controls,
        )
    except _ports.RAG_RUNTIME_ERRORS as exc:
        blocker = _ports._rag_blocker(exc)
        raise _ports.RagNotReadyError("RAG query runtime is not ready", blockers=[blocker]) from exc


def _workflow_retriever(
    self,
    payload: Mapping[str, Any],
    *,
    _ports: Dependencies,
) -> Mapping[str, Any]:
    feedback_rows = [
        dict(row)
        for row in payload.get("feedback", [])
        if isinstance(row, Mapping)
    ]
    retrieval_mode = "repair_retrieval" if feedback_rows else "design_retrieval"
    # Retrieval is also used by diagnostics and offline trajectory replay,
    # where no model-call thread context exists.  Production defaults must
    # remain full governed hybrid retrieval in that case.
    model_call_context = getattr(self, "_model_call_context", None)
    evaluation_mode = str(
        getattr(model_call_context, "retrieval_mode", "hybrid")
    )
    trajectory_retrieval_enabled = bool(
        getattr(model_call_context, "trajectory_retrieval_enabled", True)
    )
    query, obligation_ids = _ports.retrieval_query_from_workflow(payload)
    if evaluation_mode == "closed_book":
        result = {
            "schema_version": "5.0",
            "retriever": "closed-book-workflow-ablation-v1",
            "corpus_hash": self.rag.corpus_hash,
            "query_sha256": _ports._sha256_text(query),
            "obligation_ids": obligation_ids,
            "channels": {}, "routed": [], "hits": [],
            "graph": {"enabled": False, "path_count": 0},
            "graph_hash": None, "knowledge_graph_hash": None,
        }
    else:
        channel_mode = (
            evaluation_mode
            if evaluation_mode in {"bm25_only", "vector_only", "chunk_only"}
            else "hybrid"
        )
        result = self.rag.retrieve(
            query=query,
            obligation_ids=obligation_ids,
            top_k_per_obligation=2,
            max_total_hits=8,
            graph_enabled=evaluation_mode == "hybrid",
            channel_mode=channel_mode,
            model_first_enabled=evaluation_mode != "chunk_only",
        )
    requirement_analysis = payload.get("requirement_analysis")
    if (
        evaluation_mode != "closed_book"
        and isinstance(requirement_analysis, Mapping)
        and requirement_analysis
    ):
        result = self._planned_retrieval_context(
            requirement_analysis=requirement_analysis,
            base_context=result,
            graph_enabled=evaluation_mode == "hybrid",
            channel_mode=channel_mode,
        )
    result = dict(result)
    result["evaluation_retrieval_mode"] = evaluation_mode
    semantic_graph = payload.get("protocol_semantic_graph")
    if retrieval_mode == "repair_retrieval" and isinstance(semantic_graph, Mapping) and semantic_graph:
        semantic_signals = [
            str(row.get("code") or row.get("obligation_id") or "")
            for row in feedback_rows
        ]
        for report_name in ("knowledge_flow", "state_lifecycle"):
            report = payload.get(report_name)
            if isinstance(report, Mapping):
                semantic_signals.extend(
                    str(row.get("code", ""))
                    for row in report.get("violations", [])
                    if isinstance(row, Mapping)
                )
        semantic_rerank = _ports.rerank_with_protocol_semantic_graph(
            [row for row in result.get("hits", []) if isinstance(row, Mapping)],
            semantic_graph,
            failure_signals=semantic_signals,
            enabled=True,
        )
        result = dict(result)
        result["hits"] = semantic_rerank["hits"]
        result["protocol_semantic_rerank"] = semantic_rerank
        result["protocol_semantic_graph_hash"] = semantic_rerank.get("protocol_semantic_graph_hash")
    proof = payload.get("proof_state")
    failure_codes = [
        str(item)
        for item in (proof.get("failure_codes", []) if isinstance(proof, Mapping) else [])
        if isinstance(item, str)
    ]
    trajectory_hits = (
        []
        if evaluation_mode == "closed_book" or not trajectory_retrieval_enabled
        else self._vost_store.search_trajectories(
            query,
            obligation_ids=obligation_ids,
            failure_codes=failure_codes,
            top_k=4,
        )
    )
    if not trajectory_hits:
        result = dict(result)
        result["trajectory_retrieval"] = {
            "enabled": trajectory_retrieval_enabled
            and evaluation_mode != "closed_book",
            "failure_codes": failure_codes,
            "hit_count": 0,
            "policy": (
                "disabled_by_ablation"
                if not trajectory_retrieval_enabled
                else "closed_book"
                if evaluation_mode == "closed_book"
                else "no_matching_trajectories"
            ),
        }
        result["retrieval_mode"] = retrieval_mode
        result[retrieval_mode] = {
            "query_sha256": result.get("query_sha256"),
            "obligation_ids": obligation_ids,
            "failure_codes": failure_codes,
            "proof_state_sha256": (
                _ports._canonical_hash(proof) if isinstance(proof, Mapping) else None
            ),
            "previous_failed_signatures": list(
                payload.get("failed_patch_signatures", [])
            ),
            "hit_ids": [
                row.get("chunk_id")
                for row in result.get("hits", [])
                if isinstance(row, Mapping)
            ],
            "rerank_target": (
                "protocol_intent_and_dsl_context"
                if retrieval_mode == "design_retrieval"
                else "repair_option_ranking"
            ),
        }
        return result
    existing_hits = [
        dict(item) for item in result.get("hits", []) if isinstance(item, Mapping)
    ]
    result = dict(result)
    result["schema_version"] = "4.0"
    result["retriever"] = f"{result.get('retriever', 'hybrid-tamarin-rag-v3-model-first')}+vost-trajectories"
    result["hits"] = [*trajectory_hits, *existing_hits][:12]
    channels = dict(result.get("channels", {}))
    channels["repair_trajectory"] = len(trajectory_hits)
    result["channels"] = channels
    result["trajectory_retrieval"] = {
        "enabled": True,
        "failure_codes": failure_codes,
        "hit_count": len(trajectory_hits),
        "policy": "improved trajectories first; regressed trajectories are labeled anti-patterns",
    }
    result["retrieval_mode"] = retrieval_mode
    result[retrieval_mode] = {
        "query_sha256": result.get("query_sha256"),
        "obligation_ids": obligation_ids,
        "failure_codes": failure_codes,
        "proof_state_sha256": (
            _ports._canonical_hash(proof) if isinstance(proof, Mapping) else None
        ),
        "previous_failed_signatures": list(
            payload.get("failed_patch_signatures", [])
        ),
        "hit_ids": [
            row.get("chunk_id")
            for row in result.get("hits", [])
            if isinstance(row, Mapping)
        ],
        "rerank_target": (
            "protocol_intent_and_dsl_context"
            if retrieval_mode == "design_retrieval"
            else "repair_option_ranking"
        ),
    }
    return result


def _rag_policy(self, job, *, include_paper_references=True, _ports: Dependencies):
    from sylph_tr.rag.deployment import assert_release_unchanged
    assert_release_unchanged(getattr(self, "repository_root", None), getattr(self, "_rag_release", None))
    # The pinned paper collection grants explanatory delivery only. Its family
    # taxonomy is incomplete, so do not extend frozen benchmarks or a task
    # with family exclusions. Existing host source/content exclusions remain.
    if type(include_paper_references) is not bool:
        raise ValueError("paper reference policy switch must be a host boolean")
    paper_index = None
    if (include_paper_references and not job.benchmark_mode and not job.excluded_family_ids
            and job.text_rag_enabled and job.retrieval_scope == "public_and_atomic"):
        from sylph_tr.rag.paper_reference_runtime import paper_index_for_host
        paper_index = paper_index_for_host(self)
    policy = self._rag_policies.get(job.workflow_id)
    if policy is None and job.benchmark_mode:
        contract = self._contract_store.load(job.workflow_id)
        if contract is None:
            raise ValueError("benchmark requires a frozen host task")
        if "benchmark_rag_manifest" not in contract:
            raise ValueError("legacy benchmark policy requires revalidation")
        policy = _ports.resolve_benchmark_rag_policy(contract["task_id"], host_manifest=contract["benchmark_rag_manifest"],
                                              additional_excluded_family_ids=job.excluded_family_ids)
        self._rag_policies[job.workflow_id] = policy
    elif policy is None and not job.benchmark_mode and (self.public_rag_manifest or paper_index is not None):
        manifest = paper_index.merge_ordinary_manifest(self.public_rag_manifest) if paper_index is not None else self.public_rag_manifest
        policy = resolve_public_rag_policy(host_manifest=manifest,
            additional_excluded_family_ids=job.excluded_family_ids)
        self._rag_policies[job.workflow_id] = policy
    return policy


def _validate_workflow_rag(self, job, result, *, _ports: Dependencies):
    policy = self._rag_policy(job)
    packets = result.get("retrieval_audit_packets", [])
    if not isinstance(packets, list):
        raise ValueError("retrieval audit packets missing")
    if result.get("retrieval") and not packets:
        raise ValueError("retrieval cannot be accepted without actual lineage")
    audit = _ports.validate_retrieval_context(packets, policy)
    return {**audit, "passed": audit.get("isolation_status") == "verified",
            "retrieval_performed": bool(packets),
            "host_target_skeleton_status": policy.host_target_skeleton_status}


def _build_workflow_retrieval(self, job, *, phase, _ports: Dependencies, **kwargs):
    from sylph_tr.requirements.requirement_clarification import public_document_constraints
    suppress = kwargs.pop("suppress_retrieval", False)
    if type(suppress) is not bool:
        raise ValueError("suppress_retrieval must be a host boolean")
    policy = self._rag_policy(job, include_paper_references=False) if suppress else self._rag_policy(job)
    constraints = public_document_constraints(job.document_contract)
    catalog = self.trusted_public_rag_catalog
    paper_recall = {}
    if (not job.benchmark_mode and not job.excluded_family_ids and job.text_rag_enabled
            and not suppress and job.retrieval_scope == "public_and_atomic"):
        from sylph_tr.rag.paper_reference_runtime import paper_index_for_host
        paper_index = paper_index_for_host(self)
        if paper_index is not None:
            catalog = paper_index.select_public_catalog(kwargs["natural_language"], catalog, policy,
                phase=phase, environment=kwargs.get("requirement_environment"), plan=kwargs.get("plan"),
                selection_trace=paper_recall)
    context = _ports.prepare_retrieval_search_context(
        **kwargs, phase=phase,
        retrieval_scope=job.retrieval_scope,
        public_contract_sha256=constraints["document_contract_sha256"] if constraints else None,
        candidate_id=f"{job.workflow_id}:{phase}:{len(self._retrieval_search_audit.get(job.workflow_id, []))}",
        rag_enabled=job.text_rag_enabled and not suppress, benchmark_policy=policy,
        trusted_catalog=catalog,
    )
    packet = context["retrieval"]
    if paper_recall:
        if paper_recall.get("context_unit") == "mechanism":
            paper_recall["context_binding"] = {key: context["binding"][key] for key in
                ("candidate_id", "candidate_sha256", "phase", "natural_language_sha256", "public_requirement_sha256")}
            paper_recall["prepared_mechanism_ids"] = [row["document_id"] for row in
                context["prompt_context"]["retrieved_cross_family_semantics"]
                if row["document_id"].startswith("paper-mechanism:")]
            paper_recall["wire_delivery"] = "requires_provider_transport_evidence"
        context["query_context"]["paper_recall"] = paper_recall
        context["context_sha256"] = _ports.canonical_sha256({key: value for key, value in context.items() if key != "context_sha256"})
    if policy is not None:
        _ports.validate_retrieval_for_task(packet, policy, phase=phase)
        previous = self._retrieval_packets.get(job.workflow_id, [])
        _ports.validate_retrieval_context([*previous, packet], policy)
    self._retrieval_packets.setdefault(job.workflow_id, []).append(deepcopy(packet))
    self._retrieval_search_audit.setdefault(job.workflow_id, []).append(deepcopy(context))
    # Strong references avoid ID reuse and distinguish equal query packets
    # that describe different candidate plans.
    self._retrieval_search_handles.setdefault(job.workflow_id, {})[id(packet)] = (packet, deepcopy(context))
    return packet


def _workflow_retrieval_context(self, job, packet, *, _ports: Dependencies):
    # Only contexts made during this execution are eligible. Persisted
    # historical audit rows never become a cache or a trust root.
    handle = self._retrieval_search_handles.get(job.workflow_id, {}).get(id(packet))
    if handle is not None and handle[0] is packet and handle[1]["retrieval"] == packet:
        policy = (self._rag_policy(job) if handle[1]["binding"]["rag_enabled"] else
                  self._rag_policy(job, include_paper_references=False))
        _ports.validate_retrieval_search_context(handle[1], benchmark_policy=policy)
        return deepcopy(handle[1])
    raise ValueError("retrieval packet has no current workflow context")


def _workflow_prompt_guidance(self, job, packet, *, _ports: Dependencies):
    from sylph_tr.requirements.requirement_clarification import public_document_constraints
    from sylph_tr.generation.planning.semantic_action_context import protocol_requirement_brief
    context = self._workflow_retrieval_context(job, packet)
    constraints = public_document_constraints(job.document_contract)
    if context["binding"].get("public_contract_sha256") != (constraints["document_contract_sha256"] if constraints else None):
        raise ValueError("retrieval context belongs to a different document contract")
    brief = protocol_requirement_brief(context["prompt_context"].get("dependency_context"),
        document_constraints=constraints, task_mode=job.task_mode,
        source_sha256=context["binding"]["natural_language_sha256"],
        candidate_id=context["binding"]["candidate_id"])
    return {"protocol_requirement_brief": brief,
        **deepcopy(context["prompt_context"]), **({"document_constraints": constraints} if constraints is not None else {}), "retrieval_search_binding": {
        # Whole contexts can bind private search roots; expose only a
        # public projection digest, plus an opaque candidate identifier.
        "prompt_context_sha256": context["delivery"]["prompt_context_sha256"],
        "phase": context["binding"]["phase"],
        "candidate_id": context["binding"]["candidate_id"],
        **({"paper_recall_sha256": _ports.canonical_sha256(context["query_context"]["paper_recall"])}
           if "paper_recall" in context["query_context"] else {}),
        "proof_authority": "none",
    }}


def _workflow_search_budget(self, job, *, _ports: Dependencies):
    """Resolve one host-owned allowance for the entire retry lineage.

        The digest detects corruption, not authorization. Only host filesystem
        records and server-created retry links may select the owner ledger.
        Missing or interrupted ledgers require a new task; no heap restoration
        or fresh allowance is inferred from an old presentation snapshot.
        """
    failure = "search budget ledger cannot be continued; start a new task"
    owner = self._workflow_search_budget_owners.get(job.workflow_id)
    cursor, visited = job, set()
    while cursor.retry_of:
        if cursor.workflow_id in visited:
            raise ValueError(failure)
        visited.add(cursor.workflow_id)
        cursor = self._workflow_jobs.get(cursor.retry_of)
        if cursor is None or cursor.workflow_kind != "semantic_action":
            raise ValueError(failure)
    if owner != cursor.workflow_id or job.natural_language != cursor.natural_language:
        raise ValueError(failure)
    self._acquire_workflow_search_budget_lease(owner)
    if owner in self._workflow_search_budgets:
        return self._workflow_search_budgets[owner]
    try:
        path = self._workflow_job_dir(owner) / "search-budget.json"
        if path.is_symlink():
            raise ValueError("linked budget ledger")
        ledger = json.loads(path.read_text(encoding="utf-8"))
        contract = self._contract_store.load(owner)
        binding = {"owner_workflow_id": owner,
                   "natural_language_sha256": _ports.text_sha256(cursor.natural_language),
                   "host_task_id": contract["task_id"] if contract else None}
        if (not isinstance(ledger, Mapping)
            or set(ledger) != {"schema_version", "binding", "budget", "sha256"}
            or ledger["schema_version"] != "sylph-tr.workflow-search-budget/1.0"
            or ledger["binding"] != binding
            or ledger["sha256"] != _ports.canonical_sha256({k: v for k, v in ledger.items() if k != "sha256"})):
            raise ValueError("invalid budget identity or checksum")
        budget = _ports.ResourceSearchBudget.restore(ledger["budget"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ValueError(failure) from exc
    self._workflow_search_budget_bindings[owner] = binding
    self._workflow_search_budgets[owner] = budget
    return budget


def _acquire_workflow_search_budget_lease(self, owner, *, _ports: Dependencies):
    """Hold exclusive ownership until runtime close, including idle caches."""
    # An existing process lease needs no blocking lock acquisition. Leave
    # contention to the search entry's explicit nonblocking owner gate.
    if owner in self._workflow_search_budget_leases:
        return
    with self._workflow_search_budget_locks.setdefault(owner, threading.RLock()):
        if owner in self._workflow_search_budget_leases:
            return
        directory = self._workflow_job_dir(owner)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / ".search-budget.lock"
        if path.is_symlink():
            raise ValueError("search budget lease cannot use a linked path")
        handle = path.open("a+b")
        try:
            if handle.tell() == 0:
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            raise ValueError("search budget owner is busy; another runtime holds the lease") from exc
        self._workflow_search_budget_leases[owner] = handle


def _persist_workflow_search_budget(self, owner, *, _ports: Dependencies):
    with self._workflow_search_budget_locks.setdefault(owner, threading.RLock()):
        self._acquire_workflow_search_budget_lease(owner)
        body = {"schema_version": "sylph-tr.workflow-search-budget/1.0",
                "binding": deepcopy(self._workflow_search_budget_bindings[owner]),
                "budget": self._workflow_search_budgets[owner].snapshot()}
        _ports._atomic_write_json(self._workflow_job_dir(owner) / "search-budget.json",
                           {**body, "sha256": _ports.canonical_sha256(body)})


def _run_workflow_search(
    self,
    workflow_id,
    search_input,
    *,
    audit_retrieval = False,
    _ports: Dependencies,
    **kwargs,
):
    owner = self._workflow_search_budget_owners[workflow_id]
    # Keep the final ledger write ordered before another search can write
    # its in-flight marker. The filesystem is part of the host TCB.
    owner_lock = self._workflow_search_budget_locks.setdefault(owner, threading.RLock())
    if not owner_lock.acquire(blocking=False):
        raise ValueError("concurrent search for one task allowance is unsupported")
    try:
        self._acquire_workflow_search_budget_lease(owner)
        budget = self._workflow_search_budgets[owner]
        try:
            with budget.run():
                # A crash after this write cannot restore an old allowance.
                # Full partial-frontier recovery is intentionally unsupported.
                self._persist_workflow_search_budget(owner)
                contract = self._contract_store.load(owner)
                # Only the host enables and binds certificate authority. A
                # development task still has a lineage-bound search contract;
                # this does not turn it into an authenticated acceptance task.
                kernel_context = {
                    "canonical_kernel_check": True,
                    "canonical_contract_sha256": _ports.canonical_sha256(contract if contract is not None else {
                        "scope": "development_search_only", "owner_workflow_id": owner,
                        "search_input": search_input,
                    }),
                    "canonical_branch_id": workflow_id,
                    "canonical_cancelled": budget.cancelled,
                }
                proposal = _ports.search_with_retrieval_context(
                    search_input, search_budget=budget, **{**kwargs, **kernel_context})
                if audit_retrieval:
                    self._retrieval_search_audit.setdefault(workflow_id, []).append(proposal["search_receipt"])
                budget.check()
                composition = proposal["composition"]
                if composition.get("decision") in _ports.STOP_STATUSES:
                    diagnostics = composition.get("diagnostics", [])
                    reason = (diagnostics[0].get("message", "native search limit")
                              if diagnostics else "native search limit")
                    raise _ports.SearchStopped(composition["decision"], str(reason))
                return composition
        finally:
            self._persist_workflow_search_budget(owner)
    finally:
        owner_lock.release()


def _search_workflow_candidate(
    self,
    job,
    search_input,
    *,
    retrieval,
    synthesis_constraints,
    _ports: Dependencies,
):
    context = self._workflow_retrieval_context(job, retrieval)
    self._workflow_search_budget(job)
    try:
        return self._run_workflow_search(job.workflow_id, search_input, context=context,
            benchmark_policy=self._rag_policy(job), synthesis_constraints=synthesis_constraints,
            audit_retrieval=True)
    finally:
        self._update_workflow_job(job.workflow_id, result=dict(job.result or {}))
