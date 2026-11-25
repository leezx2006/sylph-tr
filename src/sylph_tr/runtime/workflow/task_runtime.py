"""Bounded in-process task execution with observable cancellation controls."""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
import os
import threading
from typing import Any, Callable


class TaskQueueFullError(RuntimeError):
    def __init__(self, message: str, *, task_id: str | None = None) -> None:
        super().__init__(message)
        self.task_id = task_id


from sylph_tr.execution.control import TaskCancelledError


def _environment_int(name: str, default: int, minimum: int, maximum: int) -> int:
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


@dataclass
class TaskControl:
    key: str
    cancel_event: threading.Event = field(default_factory=threading.Event)
    started: threading.Event = field(default_factory=threading.Event)
    future: Future[None] | None = None
    capacity_released: bool = False
    public_metadata: dict[str, Any] = field(default_factory=dict)


class BoundedTaskExecutor:
    def __init__(self, *, max_workers: int, max_queue: int) -> None:
        if max_workers < 1 or max_queue < 0:
            raise ValueError("task executor bounds are invalid")
        self.max_workers = max_workers
        self.max_queue = max_queue
        self._slots = threading.BoundedSemaphore(max_workers + max_queue)
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="sylph-task"
        )
        self._controls: dict[str, TaskControl] = {}
        self._lock = threading.Lock()
        self._closed = False
        self._local = threading.local()

    @classmethod
    def from_environment(cls) -> "BoundedTaskExecutor":
        return cls(
            max_workers=_environment_int("SYLPH_TR_TASK_WORKERS", 1, 1, 16),
            max_queue=_environment_int("SYLPH_TR_TASK_QUEUE_CAPACITY", 32, 0, 10_000),
        )

    def submit(self, key: str, work: Callable[[threading.Event], None], *, public_metadata=None, on_complete=None) -> TaskControl:
        if not self._slots.acquire(blocking=False):
            raise TaskQueueFullError("bounded task queue is full")
        with self._lock:
            if self._closed:
                self._slots.release()
                raise RuntimeError("task executor is closed")
            if key in self._controls:
                self._slots.release()
                raise ValueError("task key is already registered")
            control = TaskControl(key=key, public_metadata=dict(public_metadata or {}))
            self._controls[key] = control

        def run() -> None:
            control.started.set()
            self._local.control = control
            try:
                work(control.cancel_event)
            finally:
                self._local.control = None

        try:
            control.future = self._executor.submit(run)
        except BaseException:
            self._finish(control)
            raise
        # Future callbacks also run for shutdown-cancelled queued work, and
        # may execute synchronously. Never register/cancel under self._lock.
        def completed(future):
            try:
                if on_complete is not None:
                    on_complete(future)
            finally:
                self._finish(control)
        control.future.add_done_callback(completed)
        if control.cancel_event.is_set():
            control.future.cancel()
        return control

    def _finish(self, control: TaskControl) -> None:
        """Return this submission's capacity exactly once, regardless of exit."""
        with self._lock:
            if not control.capacity_released:
                control.capacity_released = True
                self._slots.release()
            if self._controls.get(control.key) is control:
                self._controls.pop(control.key)

    def cancel(self, key: str) -> str | None:
        with self._lock:
            control = self._controls.get(key)
        if control is None:
            return None
        control.cancel_event.set()
        future = control.future
        if future is not None and future.cancel():
            return "cancelled"
        return "cancelling" if future is None or not future.done() else "finished"

    def raise_if_cancelled(self, key: str) -> None:
        with self._lock:
            control = self._controls.get(key)
        if control is not None and control.cancel_event.is_set():
            raise TaskCancelledError("task cancellation requested")

    def current_cancel_event(self) -> threading.Event | None:
        """Borrow the cancellation token of the existing worker submission."""
        control = getattr(self._local, "control", None)
        return control.cancel_event if control is not None else None

    def task_snapshot(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            control = self._controls.get(key)
            if control is None:
                return None
            return {**control.public_metadata, "state": "cancelling" if control.cancel_event.is_set()
                    else "running" if control.started.is_set() else "queued"}

    def is_cancel_requested(self, key: str) -> bool:
        with self._lock:
            control = self._controls.get(key)
        return bool(control and control.cancel_event.is_set())

    def is_active(self, key: str) -> bool:
        """Include registration before Future assignment; it is not an orphan."""
        with self._lock:
            control = self._controls.get(key)
            return control is not None and (control.future is None or not control.future.done())

    def stats(self) -> dict[str, int | bool]:
        with self._lock:
            controls = list(self._controls.values())
            closed = self._closed
        active = [row for row in controls if row.future is not None and not row.future.done()]
        running = sum(row.started.is_set() for row in active)
        return {
            "max_workers": self.max_workers,
            "queue_capacity": self.max_queue,
            "running": running,
            "queued": len(active) - running,
            "tracked": len(controls),
            "closed": closed,
        }

    def close(self) -> None:
        with self._lock:
            self._closed = True
            controls = list(self._controls.values())
        for control in controls:
            control.cancel_event.set()
        # The runtime owns artifact directories used by these tasks.  Returning
        # before a running task exits lets it race server teardown and write
        # into a directory that is already being removed (especially visible
        # on Windows).  Cooperative cancellation is signalled first; shutdown
        # then forms the lifecycle barrier before callers release resources.
        self._executor.shutdown(wait=True, cancel_futures=True)


__all__ = [
    "BoundedTaskExecutor",
    "TaskCancelledError",
    "TaskQueueFullError",
]
