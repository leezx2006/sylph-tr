"""Reproducible Tamarin toolchain fingerprinting."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path
from typing import Any


def _command_output(command: list[str], timeout_seconds: float = 15.0) -> str:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return f"unavailable ({type(exc).__name__}: {exc})"
    return "\n".join(
        part.strip() for part in (completed.stdout, completed.stderr) if part.strip()
    ) or f"no output (return code {completed.returncode})"


def _sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def collect_toolchain_fingerprint(tamarin: str) -> dict[str, Any]:
    binary = Path(tamarin).expanduser()
    if binary.is_file():
        resolved = binary.resolve()
    else:
        located = shutil.which(tamarin)
        resolved = Path(located).resolve() if located else binary
    maude = shutil.which("maude")
    dot = shutil.which("dot")
    return {
        "tamarin_binary": str(resolved),
        "tamarin_binary_sha256": _sha256(resolved),
        "tamarin_version_full": _command_output([tamarin, "--version"]),
        "maude_binary": maude,
        "maude_version": _command_output([maude, "--version"]) if maude else "unavailable",
        "graphviz_dot_binary": dot,
        "graphviz_version": _command_output([dot, "-V"]) if dot else "unavailable",
    }
