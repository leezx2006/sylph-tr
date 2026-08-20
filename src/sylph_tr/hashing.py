"""Canonical artifact hashing shared by workflow, API, and certificates."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_sha256(value: Any) -> str:
    """Hash JSON-compatible data using the repository-wide canonical encoding."""

    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def text_sha256(value: str) -> str:
    """Hash an exact UTF-8 text artifact."""

    return hashlib.sha256(value.encode("utf-8")).hexdigest()


__all__ = ["canonical_sha256", "text_sha256"]
