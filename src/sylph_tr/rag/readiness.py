"""Report public candidate availability separately from full-corpus engines."""
from contextlib import nullcontext
from copy import deepcopy
from collections import Counter
import time
import threading

from .benchmark_rag_isolation import resolve_public_rag_policy, filter_public_documents


def lightweight_rag_state(runtime):
    """Observe existing state only; never initialize, hash or query an index."""
    retriever = getattr(runtime, "_rag", None)
    lock = getattr(runtime, "_rag_lock", None)
    initializing = bool(lock is not None and lock.locked())
    closed = bool(retriever is not None and getattr(retriever, "_closed", False))
    return {"state": "closed" if closed else "initializing" if initializing else "loaded" if retriever is not None else "not_initialized",
            "loaded_release_sha256": (getattr(retriever, "_deployment", None) or {}).get("release_sha256"),
            "encoder_loaded": bool(not closed and retriever is not None and getattr(retriever, "neural", None) is not None),
            "retrieval_readiness_attested": False, "public_catalog_readiness_attested": False,
            "actual_model_delivery_attested": False,
            "scope": "in-process state only; use the explicit readiness probe for an actual query"}


class AsyncRetrievalProbe:
    """Single-flight explicit warmup; status reads never initialize an encoder.

    A running native query is not force-cancelled. Closing prevents new work
    and suppresses a late ready result; the retriever owns query cleanup.
    """
    def __init__(self, *, ttl_seconds=60):
        self._lock = threading.Lock()
        self._thread = None
        self._closed = False
        self._finished = None
        self._ttl = ttl_seconds
        self._result = {"state": "not_initialized", "ready": False}

    def status(self, runtime, *, start=False):
        from .deployment import assert_release_unchanged
        retriever = getattr(runtime, "_rag", None)
        release = getattr(retriever, "_deployment", None) if retriever is not None else getattr(runtime, "_rag_release", None)
        try:
            assert_release_unchanged(getattr(runtime, "repository_root", None), release)
        except (OSError, ValueError):
            return {"state": "failed", "ready": False, "error": "rag_release_changed",
                    "actual_model_delivery_attested": False}
        with self._lock:
            if self._closed:
                return {"state": "closed", "ready": False, "actual_model_delivery_attested": False}
            active = self._thread is not None and self._thread.is_alive()
            stale = self._finished is not None and time.monotonic()-self._finished >= self._ttl
            if start and not active and (self._finished is None or stale):
                self._result = {"state": "initializing", "ready": False}
                self._thread = threading.Thread(target=self._run, args=(runtime,), daemon=True,
                                                name="sylph-rag-readiness")
                self._thread.start()
            result = deepcopy(self._result)
            if stale and not start and not active:
                result.update(state="stale", ready=False)
            return {**result, "actual_model_delivery_attested": False,
                    "scope": "explicit local retrieval warmup; not task compatibility or generation evidence"}

    def _run(self, runtime):
        try:
            probe = cached_retrieval_probe(runtime)
            if not probe.get("hits"):
                raise RuntimeError("empty retrieval probe")
            result = {"state": "ready", "ready": True, "probe_hit_count": len(probe["hits"]),
                "loaded_release_sha256": (getattr(runtime.rag, "_deployment", None) or {}).get("release_sha256"),
                "public_catalog": public_snapshot_readiness(
                    getattr(runtime, "trusted_public_rag_catalog", None), getattr(runtime, "public_rag_manifest", None))}
        except Exception as exc:
            result = {"state": "failed", "ready": False, "error_type": type(exc).__name__}
        with self._lock:
            self._finished = time.monotonic()
            if not self._closed:
                self._result = result

    def close(self, *, wait=False):
        with self._lock:
            self._closed = True
            thread = self._thread
        if wait and thread is not None and thread is not threading.current_thread():
            thread.join()


_ASYNC_CREATION_LOCK = threading.Lock()


def asynchronous_retrieval_probe(runtime, *, start=False):
    with _ASYNC_CREATION_LOCK:
        if getattr(runtime, "_rag_async_probe", None) is None:
            runtime._rag_async_probe = AsyncRetrievalProbe()
        manager = runtime._rag_async_probe
    return manager.status(runtime, start=start)


def cached_retrieval_probe(runtime, *, ttl_seconds=60):
    """One bounded, version-bound probe shared by health and the RAG panel."""
    retriever = runtime.rag
    from .deployment import assert_release_unchanged
    assert_release_unchanged(getattr(runtime, "repository_root", None), getattr(retriever, "_deployment", None))
    key = (id(retriever), retriever.corpus_hash)
    with getattr(runtime, "_rag_probe_lock", nullcontext()):
        previous = getattr(runtime, "_rag_probe_cache", None)
        if previous and previous[0] == key and time.monotonic() - previous[1] < ttl_seconds:
            return deepcopy(previous[2])
        probe = retriever.retrieve(query="Tamarin executable trace", obligation_ids=["O_proof"],
            top_k_per_obligation=1, max_total_hits=2, graph_enabled=False)
        runtime._rag_probe_cache = (key, time.monotonic(), deepcopy(probe))
        return probe


def public_snapshot_readiness(catalog, manifest):
    blockers = []
    if catalog is None:
        blockers.append("trusted_public_catalog_not_configured")
    if not manifest:
        blockers.append("host_public_source_policy_not_configured")
    count = 0
    roles, permissions = {}, {}
    if not blockers:
        try:
            policy = resolve_public_rag_policy(host_manifest=manifest)
            rows, _ = filter_public_documents(catalog, policy)
            count = len(rows)
            roles = dict(Counter(row.get("knowledge", {}).get("reference_role", "legacy") for row in rows))
            permissions = {phase: sum(phase in row.get("knowledge", {}).get("allowed_uses", []) for row in rows)
                           for phase in ("generation", "repair", "explanation")}
            if count == 0:
                blockers.append("trusted_public_catalog_empty")
        except (ValueError, KeyError, TypeError):
            blockers.append("trusted_public_snapshot_invalid")
    return {"configured": catalog is not None and bool(manifest), "ready": not blockers,
            "document_count": count, "blockers": blockers,
            "reference_roles": roles, "explicit_metadata_phase_permissions": permissions,
            "target_compatibility_attested": False, "mechanism_adoption_approved": False,
            "compatibility": "checked per target before ranking; unknown mechanisms excluded; explicit explanation references remain advisory",
            "delivery_status": "not_attested_by_health; inspect actual model-call receipts",
            "proof_authority": "none"}
