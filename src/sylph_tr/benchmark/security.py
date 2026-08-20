"""Security policy for the local Sylph-TR HTTP service.

The browser-facing console token is deliberately separate from the trusted
checker and agent callback tokens.  A client label or CORS Origin is not an
authentication mechanism.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
import hmac
import ipaddress
import os
import threading
import time
from typing import Callable


DEFAULT_RATE_LIMIT_PER_MINUTE = 600
DEFAULT_HEAVY_RATE_LIMIT_PER_MINUTE = 60
DEFAULT_MAX_MODEL_CALLS_PER_WORKFLOW = 24


def _bounded_environment_int(
    name: str,
    *,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def is_loopback_host(host: str) -> bool:
    """Return whether an HTTP bind host is restricted to the local machine."""

    normalized = host.strip().strip("[]").lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def validate_bind_security(host: str, console_token: str | None) -> None:
    """Fail closed when a network-visible listener has no authentication."""

    if not is_loopback_host(host) and not (console_token or "").strip():
        raise ValueError(
            "SYLPH_TR_CONSOLE_TOKEN is required when the API listens on a "
            "non-loopback address"
        )


@dataclass
class SlidingWindowRateLimiter:
    """Thread-safe fixed-window admission with bounded in-memory state."""

    limit: int
    window_seconds: float = 60.0
    max_keys: int = 10_000
    clock: Callable[[], float] = time.monotonic
    _events: dict[str, deque[float]] = field(
        default_factory=lambda: defaultdict(deque), init=False, repr=False
    )
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def admit(self, key: str) -> tuple[bool, int]:
        now = self.clock()
        cutoff = now - self.window_seconds
        with self._lock:
            for stale_key, stale_events in list(self._events.items()):
                while stale_events and stale_events[0] <= cutoff:
                    stale_events.popleft()
                if not stale_events:
                    self._events.pop(stale_key, None)
            if key not in self._events and len(self._events) >= self.max_keys:
                return False, max(1, int(self.window_seconds))
            events = self._events[key]
            if len(events) >= self.limit:
                retry_after = max(1, int(self.window_seconds - (now - events[0])) + 1)
                return False, retry_after
            events.append(now)
            return True, 0


@dataclass
class ApiSecurityPolicy:
    console_token: str | None = None
    rate_limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE
    heavy_rate_limit_per_minute: int = DEFAULT_HEAVY_RATE_LIMIT_PER_MINUTE
    max_model_calls_per_workflow: int = DEFAULT_MAX_MODEL_CALLS_PER_WORKFLOW
    _general_limiter: SlidingWindowRateLimiter = field(init=False, repr=False)
    _heavy_limiter: SlidingWindowRateLimiter = field(init=False, repr=False)

    def __post_init__(self) -> None:
        token = (self.console_token or "").strip()
        self.console_token = token or None
        if self.rate_limit_per_minute < 1:
            raise ValueError("rate_limit_per_minute must be positive")
        if self.heavy_rate_limit_per_minute < 1:
            raise ValueError("heavy_rate_limit_per_minute must be positive")
        if self.max_model_calls_per_workflow < 1:
            raise ValueError("max_model_calls_per_workflow must be positive")
        self._general_limiter = SlidingWindowRateLimiter(self.rate_limit_per_minute)
        self._heavy_limiter = SlidingWindowRateLimiter(self.heavy_rate_limit_per_minute)

    @classmethod
    def from_environment(cls, console_token: str | None = None) -> "ApiSecurityPolicy":
        return cls(
            console_token=console_token or os.environ.get("SYLPH_TR_CONSOLE_TOKEN"),
            rate_limit_per_minute=_bounded_environment_int(
                "SYLPH_TR_RATE_LIMIT_PER_MINUTE",
                default=DEFAULT_RATE_LIMIT_PER_MINUTE,
                minimum=1,
                maximum=100_000,
            ),
            heavy_rate_limit_per_minute=_bounded_environment_int(
                "SYLPH_TR_HEAVY_RATE_LIMIT_PER_MINUTE",
                default=DEFAULT_HEAVY_RATE_LIMIT_PER_MINUTE,
                minimum=1,
                maximum=10_000,
            ),
            max_model_calls_per_workflow=_bounded_environment_int(
                "SYLPH_TR_MAX_MODEL_CALLS_PER_WORKFLOW",
                default=DEFAULT_MAX_MODEL_CALLS_PER_WORKFLOW,
                minimum=1,
                maximum=1_000,
            ),
        )

    @property
    def authentication_required(self) -> bool:
        return self.console_token is not None

    def authorize(self, authorization: str | None) -> bool:
        if self.console_token is None:
            return True
        if not authorization or not authorization.startswith("Bearer "):
            return False
        presented = authorization[len("Bearer ") :].strip()
        return bool(presented) and hmac.compare_digest(presented, self.console_token)

    def admit(self, client: str, *, heavy: bool) -> tuple[bool, int]:
        limiter = self._heavy_limiter if heavy else self._general_limiter
        scope = "heavy" if heavy else "general"
        return limiter.admit(f"{scope}:{client}")

    def public_dict(self) -> dict[str, object]:
        return {
            "mode": "bearer_token" if self.authentication_required else "local_development",
            "authentication_required": self.authentication_required,
            "public_endpoints": ["/api/health"],
            "trusted_callback_authentication": {
                "agent": "X-Sylph-TR-Agent-Token",
                "checker": "X-Sylph-TR-Checker-Token",
            },
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "heavy_rate_limit_per_minute": self.heavy_rate_limit_per_minute,
            "max_model_calls_per_workflow": self.max_model_calls_per_workflow,
        }


__all__ = [
    "ApiSecurityPolicy",
    "SlidingWindowRateLimiter",
    "is_loopback_host",
    "validate_bind_security",
]
