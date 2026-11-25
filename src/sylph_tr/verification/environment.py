"""Reproducible Tamarin toolchain fingerprinting."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any
from .wsl_config import distribution_name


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


# These are the audited tools/environment adapter bodies, with CRLF normalized
# to LF. A filename alone cannot establish what an arbitrary wrapper executes.
# Actual byte hashes (including line endings) are separately identity-bound.
_WSL_ADAPTER_SHA256 = {
    "tamarin-wsl.cmd": "d68cb40bf525e306e3af0b1a3b60f6be0ec103db0da29697f3c67d110f81fea0",
    "tamarin-wsl.ps1": "74eb109d88bcf2455bcfb9d6ae7d38b41bbb973f62ba7e04b31af4911a40dafc",
}
_NATIVE_MAGIC = {b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"}
_VERSION = r"\d+\.\d+(?:\.\d+)?"


def _resolved_executable(value: str) -> Path:
    candidate = Path(value).expanduser()
    if not candidate.is_file():
        located = shutil.which(value)
        if not located:
            raise ValueError(f"executable unavailable: {value}")
        candidate = Path(located)
    return candidate.resolve(strict=True)


def _native_file(path: Path) -> bool:
    with path.open("rb") as handle:
        magic = handle.read(4)
    return magic.startswith(b"MZ") or magic in _NATIVE_MAGIC


def _proof_probe(command: list[str]) -> tuple[str, str]:
    completed = subprocess.run(
        command, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=15.0, check=False,
    )
    if completed.returncode != 0:
        raise ValueError(f"runtime probe failed with return code {completed.returncode}: {command[0]}")
    return completed.stdout.strip(), completed.stderr.strip()


def parse_tamarin_version(stdout: str) -> str:
    """The same product/version grammar for readiness and proof identity."""
    versions = re.findall(rf"^tamarin-prover ({_VERSION})(?=\s|,|$)", stdout, re.MULTILINE)
    if len(versions) != 1:
        raise ValueError("unknown Tamarin runtime version")
    return versions[0]


def _proof_versions(tamarin_output: tuple[str, str], maude_output: tuple[str, str]) -> tuple[str, str]:
    stdout, stderr = tamarin_output
    tamarin_version = parse_tamarin_version(stdout)
    maude_version = maude_output[0].strip()
    if not re.fullmatch(_VERSION, maude_version):
        raise ValueError("unknown Maude runtime version")
    checks = stdout + "\n" + stderr
    checked_versions = re.findall(rf"checking version:\s*({_VERSION})\.\s*OK\.", checks)
    if checked_versions != [maude_version] or "checking installation: OK." not in checks:
        raise ValueError("Maude runtime version or installation does not match Tamarin's successful check")
    if not re.search(r"maude tool:\s*['\"]maude['\"]", checks):
        raise ValueError("Tamarin's selected Maude executable is unknown")
    return tamarin_version, maude_version


def _local_chain_entry(path: Path) -> dict[str, str]:
    sha256 = _sha256(path)
    if sha256 is None:
        raise ValueError(f"executable hash unavailable: {path}")
    return {"path": str(path), "sha256": sha256}


def _wsl_proof_runtime(launcher: Path, fingerprint: dict[str, Any]) -> dict[str, str]:
    if os.name != "nt":
        raise ValueError("the audited WSL adapter requires Windows")
    for name, expected in _WSL_ADAPTER_SHA256.items():
        path = launcher.with_name(name)
        normalized = path.read_bytes().replace(b"\r\n", b"\n")
        if hashlib.sha256(normalized).hexdigest() != expected:
            raise ValueError(f"unrecognized WSL adapter body: {name}")
        fingerprint["launcher_chain"].append(_local_chain_entry(path.resolve(strict=True)))
    hosts: dict[str, Path] = {}
    for name in ("cmd.exe", "powershell.exe", "wsl.exe"):
        selected = os.environ.get("COMSPEC", name) if name == "cmd.exe" else name
        path = _resolved_executable(selected)
        if not _native_file(path):
            raise ValueError(f"unrecognized WSL host wrapper: {name}")
        hosts[name] = path
        fingerprint["launcher_chain"].append(_local_chain_entry(path))
    current_dir = str(Path.cwd())
    if not re.match(r"^[A-Za-z]:[\\/]", current_dir):
        raise ValueError("the audited WSL adapter requires a drive-qualified working directory")
    wsl_dir = "/mnt/" + current_dir[0].lower() + "/" + current_dir[3:].replace("\\", "/")
    fingerprint['wsl_distribution'] = distribution_name()
    prefix = [str(hosts["wsl.exe"]), "-d", fingerprint['wsl_distribution'], "--cd", wsl_dir, "--"]

    def probe(*args: str) -> tuple[str, str]:
        return _proof_probe(prefix + list(args))

    def resolve_remote(path: str) -> str:
        resolved = probe("/usr/bin/readlink", "-f", path)[0]
        if not resolved.startswith("/") or "\n" in resolved or "\x00" in resolved:
            raise ValueError(f"unknown WSL runtime executable path: {path}")
        magic = probe("/usr/bin/od", "-An", "-tx1", "-N4", resolved)[0]
        if " ".join(magic.split()) != "7f 45 4c 46":
            raise ValueError(f"unrecognized WSL runtime wrapper: {resolved}")
        return resolved

    def remote_sha256(path: str) -> str:
        output = probe("/usr/bin/sha256sum", path)[0]
        match = re.fullmatch(r"([0-9a-f]{64}) [ *]" + re.escape(path), output)
        if match is None:
            raise ValueError(f"unknown WSL runtime executable hash: {path}")
        return match.group(1)

    tamarin_path = resolve_remote("/usr/local/bin/tamarin-prover")
    selected_maude = probe("/bin/sh", "-c", "command -v maude")[0]
    if not selected_maude.startswith("/") or "\n" in selected_maude:
        raise ValueError("unknown active WSL Maude executable")
    maude_path = resolve_remote(selected_maude)
    tamarin_hash, maude_hash = remote_sha256(tamarin_path), remote_sha256(maude_path)
    versions = _proof_versions(
        probe("/usr/local/bin/tamarin-prover", "--version"),
        probe(maude_path, "--version"),
    )
    if remote_sha256(tamarin_path) != tamarin_hash or remote_sha256(maude_path) != maude_hash:
        raise ValueError("WSL runtime executable changed during fingerprint collection")
    return {
        "tamarin_binary": tamarin_path, "tamarin_binary_sha256": tamarin_hash,
        "tamarin_version": versions[0], "maude_binary": maude_path,
        "maude_binary_sha256": maude_hash, "maude_version": versions[1],
    }


def collect_proof_toolchain_fingerprint(tamarin: str) -> dict[str, Any]:
    """Identify the active executables for reuse of positive proof evidence.

    Unlike the legacy reporting fingerprint, this never promotes unavailable
    version/hash fields to an identity. Only native executables and the audited
    Windows WSL adapter are supported. It describes the *default* Maude runtime;
    callers must reject proof arguments that select a different executable.
    Graphviz does not affect the proof engine and is intentionally excluded.
    The stable result can be hashed and compared before/after a proof attempt.
    It records executable identity, not upstream release trust or cleanliness.
    """
    fingerprint: dict[str, Any] = {
        "schema_version": "sylph-tr.proof-toolchain-fingerprint/1.0",
        "verified_identity": False, "adapter": "unknown",
        "launcher_chain": [], "runtime": {}, "diagnostics": [],
    }
    try:
        executable = _resolved_executable(tamarin)
        if executable.name.lower() == "tamarin-wsl.cmd":
            fingerprint["adapter"] = "wsl-ubuntu-24.04"
            runtime = _wsl_proof_runtime(executable, fingerprint)
        else:
            if not _native_file(executable):
                raise ValueError("unrecognized Tamarin wrapper; runtime identity cannot be established")
            fingerprint["adapter"] = "direct"
            fingerprint["launcher_chain"].append(_local_chain_entry(executable))
            selected_maude = shutil.which("maude")
            if not selected_maude:
                raise ValueError("active Maude executable is unavailable on PATH")
            maude = _resolved_executable(selected_maude)
            if not _native_file(maude):
                raise ValueError("unrecognized Maude wrapper; runtime identity cannot be established")
            maude_hash = _local_chain_entry(maude)["sha256"]
            versions = _proof_versions(
                _proof_probe([str(executable), "--version"]),
                _proof_probe([str(maude), "--version"]),
            )
            if _sha256(maude) != maude_hash:
                raise ValueError("Maude executable changed during fingerprint collection")
            runtime = {
                "tamarin_binary": str(executable),
                "tamarin_binary_sha256": fingerprint["launcher_chain"][0]["sha256"],
                "tamarin_version": versions[0], "maude_binary": str(maude),
                "maude_binary_sha256": maude_hash, "maude_version": versions[1],
            }
        for entry in fingerprint["launcher_chain"]:
            if _sha256(Path(entry["path"])) != entry["sha256"]:
                raise ValueError("launcher changed during fingerprint collection")
        fingerprint["runtime"] = runtime
        fingerprint["verified_identity"] = True
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        fingerprint["diagnostics"].append(f"{type(exc).__name__}: {exc}")
    return fingerprint
