"""Shared monotonic budgets for a workflow and its enclosing experiment.

Counts are host invocations, including retries, not unobservable sampling inside
a provider CLI. Token usage is observed separately and cannot be a billing cap.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import math
import threading
import time
from typing import Callable, Iterator


class ExecutionBudgetExceeded(RuntimeError):
    """Raised before starting more work, or when a call crosses its deadline."""


@dataclass
class ExecutionBudget:
    name: str
    max_wall_seconds: float
    max_model_calls: int
    max_tamarin_calls: int
    clock: Callable[[], float] = field(default=time.monotonic, repr=False)
    max_observed_tokens: int | None = None
    checkpoint: Callable[[], None] | None = field(default=None, repr=False)
    model_calls: int = field(default=0, init=False)
    tamarin_calls: int = field(default=0, init=False)
    observed_tokens: int = field(default=0, init=False)
    usage_missing_calls: int = field(default=0, init=False)
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)
    previous_elapsed_seconds: float = field(default=0.0, init=False)
    _prior_counts: tuple[int, int, int, int] = field(default=(0, 0, 0, 0), init=False, repr=False)

    def __post_init__(self) -> None:
        if (isinstance(self.max_wall_seconds, bool) or not isinstance(self.max_wall_seconds, (int, float))
                or not math.isfinite(self.max_wall_seconds) or self.max_wall_seconds <= 0):
            raise ValueError("max_wall_seconds must be finite and positive")
        for name in ("max_model_calls", "max_tamarin_calls"):
            if type(getattr(self, name)) is not int or getattr(self, name) < 0:
                raise ValueError(f"{name} must be a nonnegative integer")
        if self.max_observed_tokens is not None and (type(self.max_observed_tokens) is not int or self.max_observed_tokens < 0):
            raise ValueError("max_observed_tokens must be a nonnegative integer or None")
        self.started = self.clock()
        self.deadline = self.started + self.max_wall_seconds

    def remaining(self) -> float:
        remaining = self.deadline - self.clock()
        if remaining <= 0:
            raise ExecutionBudgetExceeded(f"{self.name}: total wall deadline exhausted")
        return remaining

    def report(self) -> dict:
        return {"name": self.name, "elapsed_seconds": self.previous_elapsed_seconds + max(0, self.clock() - self.started),
                "max_wall_seconds": self.max_wall_seconds,
                "host_model_calls": self.model_calls, "max_host_model_calls": self.max_model_calls,
                "tamarin_calls": self.tamarin_calls, "max_tamarin_calls": self.max_tamarin_calls,
                "observed_provider_tokens": self.observed_tokens,
                "max_observed_provider_tokens": self.max_observed_tokens,
                "usage_missing_host_calls": self.usage_missing_calls,
                "invocation_host_model_calls": self.model_calls - self._prior_counts[0],
                "invocation_tamarin_calls": self.tamarin_calls - self._prior_counts[1],
                "invocation_observed_provider_tokens": self.observed_tokens - self._prior_counts[2],
                "invocation_usage_missing_host_calls": self.usage_missing_calls - self._prior_counts[3],
                "invocation_elapsed_seconds": max(0, self.clock() - self.started),
                "exact_token_usage_available": self.usage_missing_calls == 0,
                "provider_internal_retries_hard_bounded": False,
                "token_accounting": "provider_observed_when_available; estimates_are_not_exact_or_a_billing_cap"}

    def restore(self, *, model_calls: int, tamarin_calls: int, elapsed_seconds: float,
                observed_tokens: int = 0, usage_missing_calls: int = 0) -> None:
        """Resume a sealed serialized experiment without replenishing its caps."""
        for value in (model_calls, tamarin_calls, observed_tokens, usage_missing_calls):
            if type(value) is not int or value < 0:
                raise ValueError("invalid persisted execution counters")
        if (isinstance(elapsed_seconds, bool) or not isinstance(elapsed_seconds, (int, float))
                or not math.isfinite(elapsed_seconds) or elapsed_seconds < 0):
            raise ValueError("invalid persisted wall usage")
        self.model_calls, self.tamarin_calls = model_calls, tamarin_calls
        self.observed_tokens, self.usage_missing_calls = observed_tokens, usage_missing_calls
        self._prior_counts = (model_calls, tamarin_calls, observed_tokens, usage_missing_calls)
        self.previous_elapsed_seconds = elapsed_seconds
        self.deadline -= elapsed_seconds


_ACTIVE: ContextVar[tuple[ExecutionBudget, ...]] = ContextVar("sylph_execution_budgets", default=())


@contextmanager
def execution_budget_scope(budget: ExecutionBudget) -> Iterator[ExecutionBudget]:
    active = _ACTIVE.get()
    token = _ACTIVE.set(active if any(item is budget for item in active) else (*active, budget))
    try:
        check_execution_deadline()
        yield budget
        # Final local processing also belongs to the total budget. This runs
        # only after a normal body return, so an original exception is preserved.
        check_execution_deadline()
    finally:
        _ACTIVE.reset(token)


def check_execution_deadline(timeout_seconds: float | None = None) -> float | None:
    """Clamp every atomic timeout to all active total deadlines."""
    remaining = [budget.remaining() for budget in _ACTIVE.get()]
    if timeout_seconds is not None:
        remaining.append(timeout_seconds)
    return min(remaining) if remaining else None


def current_budget_reports() -> list[dict]:
    return [budget.report() for budget in _ACTIVE.get()]


def experiment_budgets(budget: dict, workflow_count: int) -> tuple[ExecutionBudget, dict]:
    """Validate the declared contract before constructing providers or outputs.

    Historical manifests lack global limits; their explicit ceiling is the
    full registered matrix times the per-workflow caps, never a fresh allowance
    for each scheduling filter. A stricter optional global_budget is supported.
    """
    if type(workflow_count) is not int or workflow_count < 1:
        raise ValueError("workflow_count must be a positive integer")
    required = {"max_wall_seconds_per_workflow", "max_model_calls_per_workflow", "max_tamarin_calls_per_workflow"}
    if not required <= budget.keys():
        raise ValueError(f"missing execution budget fields: {sorted(required - budget.keys())}")
    workflow = {"max_wall_seconds": budget["max_wall_seconds_per_workflow"],
                "max_model_calls": budget["max_model_calls_per_workflow"],
                "max_tamarin_calls": budget["max_tamarin_calls_per_workflow"]}
    if "max_total_tokens_per_workflow" in budget:
        workflow["max_observed_tokens"] = budget["max_total_tokens_per_workflow"]
    ExecutionBudget("budget-validation", **workflow)
    global_values = {key: value * workflow_count for key, value in workflow.items()}
    override = budget.get("global_budget", {})
    if not isinstance(override, dict) or set(override) - set(global_values):
        raise ValueError("global_budget contains unknown limits")
    global_values.update(override)
    return ExecutionBudget("experiment", **global_values), workflow


def reserve_execution_call(kind: str, timeout_seconds: float) -> float:
    """Atomically reserve once at the actual host call boundary, not its wrapper."""
    if kind not in {"model", "tamarin"}:
        raise ValueError("unknown execution call kind")
    budgets = _ACTIVE.get()
    # Consistent ordering also supports explicitly propagated parallel workers.
    ordered = sorted(budgets, key=id)
    for budget in ordered:
        budget._lock.acquire()
    try:
        timeout = check_execution_deadline(timeout_seconds)
        for budget in budgets:
            if getattr(budget, f"{kind}_calls") >= getattr(budget, f"max_{kind}_calls"):
                raise ExecutionBudgetExceeded(f"{budget.name}: total {kind} call budget exhausted")
            if (kind == "model" and budget.max_observed_tokens is not None
                    and budget.observed_tokens >= budget.max_observed_tokens):
                raise ExecutionBudgetExceeded(f"{budget.name}: observed provider token ceiling exhausted")
        for budget in budgets:
            setattr(budget, f"{kind}_calls", getattr(budget, f"{kind}_calls") + 1)
        for budget in budgets:
            if budget.checkpoint is not None:
                budget.checkpoint()
        return float(timeout)
    finally:
        for budget in reversed(ordered):
            budget._lock.release()


def observe_execution_tokens(total_tokens: int | None) -> None:
    """Retain known usage even when one indivisible call exceeds the ceiling."""
    if total_tokens is not None and (type(total_tokens) is not int or total_tokens < 0):
        total_tokens = None
    overrun = None
    for budget in _ACTIVE.get():
        with budget._lock:
            if total_tokens is None:
                budget.usage_missing_calls += 1
            else:
                budget.observed_tokens += total_tokens
            if budget.max_observed_tokens is not None and budget.observed_tokens > budget.max_observed_tokens:
                overrun = budget.name
    for budget in _ACTIVE.get():
        if budget.checkpoint is not None:
            budget.checkpoint()
    if overrun:
        raise ExecutionBudgetExceeded(f"{overrun}: atomic call crossed observed provider token ceiling; this is not a pre-call billing cap")


def budgeted_retry_sleep(seconds: float) -> None:
    """Backoff must not sleep past the total deadline then start another call."""
    remaining = check_execution_deadline(seconds)
    time.sleep(float(remaining))
    check_execution_deadline()
