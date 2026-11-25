"""Shared cooperative search accounting; not an RSS or hard CPU sandbox.

Reservations precede logical candidate construction, including candidates
discarded after duplicate checks. Queue slots are released, cumulative work
is never refunded. A snapshot records consumption, NOT a resumable frontier.
The host must authenticate/bind snapshots; the digest only detects corruption.
"""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import math
import threading
import time
from typing import Callable, Mapping

from sylph_tr.hashing import canonical_sha256

SCHEMA_VERSION = "sylph-tr.search-resource-budget/1.0"
STOP_STATUSES = frozenset({"budget_exhausted", "cancelled", "timeout"})
_COUNTERS = ("expanded_nodes", "generated_nodes", "branch_attempts", "queued_nodes", "peak_queue_nodes")
_SCOPE = "cooperative_search_only_not_hard_memory_limit_or_frontier_checkpoint"


@dataclass(frozen=True)
class SearchLimits:
    max_expanded_nodes: int = 4096
    max_generated_nodes: int = 100_000
    max_branch_attempts: int = 1_000_000
    max_queue_nodes: int = 8192
    timeout_seconds: float = 30.0

    def __post_init__(self):
        for key, value in asdict(self).items():
            if key == "timeout_seconds":
                if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                    raise ValueError("search timeout must be finite and positive")
            elif type(value) is not int or value < (0 if key == "max_branch_attempts" else 1):
                raise ValueError(f"invalid bounded integer {key}")


class SearchStopped(RuntimeError):
    def __init__(self, status: str, reason: str):
        if status not in STOP_STATUSES:
            raise ValueError("unsupported search stop status")
        self.status, self.reason = status, reason
        super().__init__(f"{status}: {reason}")


class SearchBudget:
    def __init__(self, limits: SearchLimits | None = None, *,
                 cancelled: Callable[[], bool] | None = None, clock: Callable[[], float] | None = None):
        self.limits = limits if limits is not None else SearchLimits()
        if not isinstance(self.limits, SearchLimits):
            raise ValueError("search limits must be validated SearchLimits")
        self._lock = threading.RLock()
        self._clock = clock or time.monotonic
        self._usage = dict.fromkeys(_COUNTERS, 0)
        self._elapsed = 0.0
        self._started = None
        self._owner = None
        self._depth = 0
        self._stopped = None
        self.cancelled = cancelled

    @property
    def cancelled(self):
        return self._cancelled

    @cancelled.setter
    def cancelled(self, callback):
        if callback is not None and not callable(callback):
            raise ValueError("cancellation must be a host callback")
        with self._lock:
            if self._depth and self._owner != threading.get_ident():
                raise ValueError("concurrent search cannot replace cancellation ownership")
            self._cancelled = callback

    @classmethod
    def for_nodes(cls, max_nodes: int, *, cancelled=None):
        if type(max_nodes) is not int or max_nodes < 1:
            raise ValueError("node budget must be a positive integer")
        return cls(SearchLimits(max_expanded_nodes=max_nodes,
                                max_generated_nodes=min(100_000, 32 * max_nodes),
                                max_branch_attempts=min(1_000_000, 256 * max_nodes),
                                max_queue_nodes=min(8192, 32 * max_nodes)), cancelled=cancelled)

    @classmethod
    def for_candidates(cls, count: int, *, cancelled=None):
        if type(count) is not int or count < 1:
            raise ValueError("candidate budget must be a positive integer")
        return cls.for_nodes(min(524_288, count * count * 32), cancelled=cancelled)

    def _elapsed_now(self):
        return self._elapsed + (max(0.0, self._clock() - self._started) if self._started is not None else 0.0)

    def _stop(self, status, reason):
        self._stopped = self._stopped or SearchStopped(status, reason)
        raise self._stopped

    def check(self):
        with self._lock:
            if self._depth and self._owner != threading.get_ident():
                raise ValueError("concurrent use of a search budget is unsupported")
            if self._stopped is not None:
                raise self._stopped
            if self._cancelled is not None and self._cancelled():
                self._stop("cancelled", "cancelled")
            if self._elapsed_now() >= self.limits.timeout_seconds:
                self._stop("timeout", "timeout_seconds")

    def remaining_seconds(self):
        """Clamp nested kernel work to the same cumulative search deadline."""
        with self._lock:
            self.check()
            return self.limits.timeout_seconds - self._elapsed_now()

    @contextmanager
    def run(self):
        with self._lock:
            owner = threading.get_ident()
            if self._depth and self._owner != owner:
                raise ValueError("concurrent search budget use is unsupported")
            if not self._depth:
                self._started, self._owner = self._clock(), owner
            self._depth += 1
        try:
            self.check()
            yield self
        finally:
            with self._lock:
                self._depth -= 1
                if not self._depth:
                    self._elapsed = self._elapsed_now()
                    self._started, self._owner = None, None

    def _consume(self, name):
        with self._lock:
            self.check()
            limit_name = "max_" + name
            if self._usage[name] >= getattr(self.limits, limit_name):
                self._stop("budget_exhausted", limit_name)
            self._usage[name] += 1

    def attempt(self):
        self._consume("branch_attempts")

    def expand(self):
        self._consume("expanded_nodes")

    def reserve_node(self):
        """Reserve candidate work AND its possible queue slot before allocation."""
        with self._lock:
            self.check()
            if self._usage["generated_nodes"] >= self.limits.max_generated_nodes:
                self._stop("budget_exhausted", "max_generated_nodes")
            if self._usage["queued_nodes"] >= self.limits.max_queue_nodes:
                self._stop("budget_exhausted", "max_queue_nodes")
            self._usage["generated_nodes"] += 1
            self._usage["queued_nodes"] += 1
            self._usage["peak_queue_nodes"] = max(self._usage["peak_queue_nodes"], self._usage["queued_nodes"])

    def release_nodes(self, count=1):
        # Cleanup must remain possible after a stop, without refunding work.
        with self._lock:
            if type(count) is not int or not 0 <= count <= self._usage["queued_nodes"]:
                raise ValueError("invalid search queue reservation release")
            self._usage["queued_nodes"] -= count

    def report(self):
        """Stable audit fields do not perturb deterministic witness identities."""
        with self._lock:
            return {"schema_version": SCHEMA_VERSION, "limits": asdict(self.limits),
                    "usage": dict(self._usage), "scope": _SCOPE,
                    "status": self._stopped.status if self._stopped else "available",
                    "stop_reason": self._stopped.reason if self._stopped else None}

    def snapshot(self):
        with self._lock:
            body = {**self.report(), "elapsed_seconds": self._elapsed_now(), "in_flight": self._depth > 0}
            return {**body, "snapshot_sha256": canonical_sha256(body)}

    @classmethod
    def restore(cls, snapshot: Mapping, *, cancelled=None, clock=None):
        if (not isinstance(snapshot, Mapping) or set(snapshot) != {
            "schema_version", "limits", "usage", "scope", "status", "stop_reason",
            "elapsed_seconds", "in_flight", "snapshot_sha256",
        } or snapshot.get("schema_version") != SCHEMA_VERSION or snapshot.get("scope") != _SCOPE):
            raise ValueError("unknown or incomplete search budget snapshot")
        body = {key: value for key, value in snapshot.items() if key != "snapshot_sha256"}
        if canonical_sha256(body) != snapshot["snapshot_sha256"]:
            raise ValueError("search budget snapshot digest mismatch; not an authenticity check")
        if snapshot["in_flight"] is not False:
            raise ValueError("in-flight search has no restorable frontier/complete usage ledger")
        limits = snapshot["limits"]
        if not isinstance(limits, Mapping) or set(limits) != set(asdict(SearchLimits())):
            raise ValueError("invalid search resource limits")
        result = cls(SearchLimits(**limits), cancelled=cancelled, clock=clock)
        usage = snapshot["usage"]
        if (not isinstance(usage, Mapping) or set(usage) != set(_COUNTERS)
                or any(type(n) is not int or n < 0 for n in usage.values())
                or usage["queued_nodes"] != 0
                or any(usage[key] > getattr(result.limits, "max_" + key)
                       for key in ("expanded_nodes", "generated_nodes", "branch_attempts"))
                or usage["peak_queue_nodes"] > min(result.limits.max_queue_nodes, usage["generated_nodes"])):
            raise ValueError("invalid or unreleased search budget consumption")
        elapsed = snapshot["elapsed_seconds"]
        if type(elapsed) not in (int, float) or not math.isfinite(elapsed) or elapsed < 0:
            raise ValueError("invalid cumulative active search time")
        status, reason = snapshot["status"], snapshot["stop_reason"]
        reasons = {"budget_exhausted": {"max_expanded_nodes", "max_generated_nodes", "max_branch_attempts", "max_queue_nodes"},
                   "cancelled": {"cancelled"}, "timeout": {"timeout_seconds"}}
        if not (status == "available" and reason is None):
            if status not in reasons or reason not in reasons[status]:
                raise ValueError("unknown search stop status/reason")
            result._stopped = SearchStopped(status, reason)
        result._usage, result._elapsed = dict(usage), float(elapsed)
        return result
