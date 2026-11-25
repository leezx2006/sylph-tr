"""Shared cancellation identity; the runtime compatibility export is the same class."""

class TaskCancelledError(RuntimeError):
    pass
