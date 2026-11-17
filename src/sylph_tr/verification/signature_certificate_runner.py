"""Run bounded signature certificates in a fresh, isolated real Lean build.

This opt-in evaluator never calls a model or Tamarin and never unlocks production
acceptance. A checked fragment is not a whole-protocol refinement certificate.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from typing import Any

from sylph_tr.verification.signature_result_certificate import (
    prepare_signature_certificate,
    render_signature_certificate,
)


ROOT = Path(__file__).resolve().parents[3]
KERNEL_MODULES = (
    "SignatureCryptoTerms", "SignatureBlock", "SignatureStateFrames",
    "SignatureStateMatching", "SignatureStateMachine", "VerifiedStateFlow",
    "TypedSignatureConstruction", "SemanticScheduleCertificate",
    "SignatureCompilationCertificate",
)
ALLOWED_AXIOMS = frozenset({"propext", "Quot.sound", "Classical.choice"})
COMMAND_TIMEOUT_SECONDS = 60


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_json(path: Path, value: Any) -> None:
    # Authentication relations currently have last-wins iteration semantics.
    # Preserve the supplied object order in replayable evidence; a canonical
    # hash alone must not justify silently sorting this semantic input.
    path.write_bytes((json.dumps(value, ensure_ascii=False, sort_keys=False,
                                 indent=2) + "\n").encode("utf-8"))


def _fresh_directory(path: str | Path) -> Path:
    result = Path(path).resolve()
    result.mkdir(parents=True, exist_ok=False)
    return result


def _python_sources() -> list[dict[str, str]]:
    """Record actually imported local Python sources, without claiming refinement."""
    paths = set()
    for name, module in tuple(sys.modules.items()):
        raw = getattr(module, "__file__", None)
        if name.startswith("sylph_tr.") and raw:
            path = Path(raw).resolve()
            if path.suffix == ".py" and path.is_file():
                paths.add(path)
    return [{"path": str(path), "sha256": _sha(path.read_bytes())}
            for path in sorted(paths)]


def _sources_unchanged(rows: list[dict[str, str]]) -> bool:
    return all(Path(row["path"]).is_file() and
               _sha(Path(row["path"]).read_bytes()) == row["sha256"] for row in rows)


def _text(value: str | bytes | None) -> str:
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else (value or "")


def _execute(command: list[str], build_dir: Path, log_dir: Path, label: str,
             *, require_axiom_audit: bool = False) -> dict[str, Any]:
    """Run one real process, preserving failure output and auditing proof axioms."""
    environment = os.environ.copy()
    environment["LEAN_PATH"] = str(build_dir)
    environment.pop("LEAN_OPTS", None)
    environment["ELAN_TOOLCHAIN"] = (build_dir / "lean-toolchain").read_text(
        encoding="utf-8").strip()
    start = time.monotonic()
    record: dict[str, Any] = {
        "argv": command, "cwd": str(build_dir), "timeout_seconds": COMMAND_TIMEOUT_SECONDS,
        "returncode": None, "timed_out": False, "stdout": "", "stderr": "",
    }
    try:
        process = subprocess.run(command, cwd=build_dir, env=environment,
                                 capture_output=True, text=True, encoding="utf-8",
                                 errors="replace", timeout=COMMAND_TIMEOUT_SECONDS,
                                 check=False)
        record.update(returncode=process.returncode, stdout=process.stdout, stderr=process.stderr)
    except subprocess.TimeoutExpired as exc:
        record.update(timed_out=True, stdout=_text(exc.stdout), stderr=_text(exc.stderr))
    except OSError as exc:
        record["stderr"] = str(exc)
    output = record["stdout"] + "\n" + record["stderr"]
    audits = re.findall(r"depends on axioms:\s*\[([^\]]*)\]", output, flags=re.DOTALL)
    axiom_names = sorted({name.strip() for group in audits for name in group.split(",")
                          if name.strip()})
    empty_audits = len(re.findall(r"does not depend on any axioms", output))
    forbidden = sorted(set(axiom_names) - ALLOWED_AXIOMS)
    sorry = bool(re.search(r"\bsorry(?:Ax)?\b|\badmitted\b", output))
    record.update(
        elapsed_seconds=round(time.monotonic() - start, 6), axioms=axiom_names,
        axiom_audit_count=len(audits) + empty_audits, forbidden_axioms=forbidden,
        sorry_detected=sorry, require_axiom_audit=require_axiom_audit,
        accepted=(record["returncode"] == 0 and not record["timed_out"] and
                  not forbidden and not sorry and
                  (not require_axiom_audit or bool(audits) or bool(empty_audits))),
    )
    _write_json(log_dir / f"{label}.json", record)
    return record


def build_signature_kernel(output_dir: str | Path,
                           lean: str | Path | None = None) -> dict[str, Any]:
    """Copy and compile a fixed dependency closure and its tests from source.

    `output_dir` must not exist. The returned build directory can be reused to
    test additional generated witnesses; previous source/evidence is immutable.
    Source snapshots, the selected toolchain, every command and stdout are saved.
    """
    output = _fresh_directory(output_dir)
    build_dir = output / "build"
    log_dir = output / "commands"
    build_dir.mkdir()
    log_dir.mkdir()
    result: dict[str, Any] = {
        "schema_version": "sylph-tr.signature-certificate-kernel/1.0",
        "status": "kernel_rejected", "build_dir": str(build_dir),
        "lean_executable": None, "lean_version": None, "sources": [], "commands": [],
        "full_refinement_proved": False, "certification_unlocked": False,
    }
    try:
        selected = os.fspath(lean) if lean is not None else "lean"
        resolved = shutil.which(selected)
        if resolved is None:
            raise FileNotFoundError(f"Lean executable is unavailable: {selected}")
        executable = str(Path(resolved).resolve())
        result["lean_executable"] = executable
        names = [name + suffix + ".lean" for name in KERNEL_MODULES for suffix in ("", "Tests")]
        for name in names:
            origin = ROOT / "formal" / "experimental" / name
            data = origin.read_bytes()
            target = build_dir / name
            target.write_bytes(data)
            result["sources"].append({"name": name, "origin": str(origin),
                                      "path": str(target), "sha256": _sha(data)})
        toolchain = (ROOT / "formal" / "lean-toolchain").read_bytes()
        (build_dir / "lean-toolchain").write_bytes(toolchain)
        result["sources"].append({"name": "lean-toolchain", "path": str(build_dir / "lean-toolchain"),
                                  "origin": str(ROOT / "formal" / "lean-toolchain"), "sha256": _sha(toolchain)})
        result["lean_executable_sha256"] = _sha(Path(executable).read_bytes())
        version = _execute([executable, "--version"], build_dir, log_dir, "00-version")
        result["commands"].append(version)
        if not version["accepted"]:
            raise RuntimeError("Lean version command failed")
        result["lean_version"] = version["stdout"].strip()
        for index, name in enumerate(KERNEL_MODULES, 1):
            for suffix in ("", "Tests"):
                module = name + suffix
                record = _execute([executable, "-o", str(build_dir / f"{module}.olean"),
                                   str(build_dir / f"{module}.lean")], build_dir, log_dir,
                                  f"{index:02d}-{module}", require_axiom_audit=bool(suffix))
                result["commands"].append(record)
                if not record["accepted"]:
                    raise RuntimeError(f"Lean compilation or axiom audit rejected {module}")
        if not _sources_unchanged(result["sources"]):
            raise RuntimeError("isolated source snapshot changed during kernel compilation")
        result["status"] = "built_fragment_kernel"
    except (OSError, RuntimeError, ValueError) as exc:
        result["diagnostic"] = {"type": type(exc).__name__, "message": str(exc)}
    _write_json(output / "summary.json", result)
    return result


def run_signature_certificate(requirement: dict, plan: dict, compiled: dict,
                              output_dir: str | Path,
                              lean: str | Path | None = None) -> dict[str, Any]:
    """Check one freshly prepared result; only complete execution gets checked_fragment."""
    output = _fresh_directory(output_dir)
    result: dict[str, Any] = {
        "schema_version": "sylph-tr.signature-certificate-run/1.0",
        "status": "preparation_rejected", "lean_executed": False, "commands": [],
        "full_refinement_proved": False, "certification_unlocked": False,
        "model_calls": 0, "tamarin_calls": 0, "output_dir": str(output),
    }
    phase = "preparation"
    try:
        snapshots = {"requirement.json": deepcopy(requirement), "plan.json": deepcopy(plan),
                     "compiled.json": deepcopy(compiled)}
        for name, value in snapshots.items():
            _write_json(output / name, value)
        requirement, plan, compiled = (snapshots["requirement.json"], snapshots["plan.json"],
                                        snapshots["compiled.json"])
        model = compiled.get("model_spthy")
        if not isinstance(model, str):
            raise ValueError("compiled model_spthy must be an exact text string")
        (output / "model.spthy").write_bytes(model.encode("utf-8"))
        prepared = prepare_signature_certificate(requirement, plan, compiled)
        result["coverage"] = deepcopy(prepared["coverage"])
        _write_json(output / "certificate.json", prepared)
        _write_json(output / "certificate-payload.json", prepared["payload"])
        witness = render_signature_certificate(prepared["payload"])
        witness_path = output / "ResultCertificate.lean"
        witness_path.write_bytes(witness.encode("utf-8"))
        result["python_sources"] = _python_sources()
        bound_files = [*snapshots, "model.spthy", "certificate.json", "certificate-payload.json",
                       "ResultCertificate.lean"]
        result["inputs"] = [{"name": name, "path": str(output / name),
                              "sha256": _sha((output / name).read_bytes())} for name in bound_files]
        phase = "kernel"
        result["status"] = "kernel_rejected"
        kernel = build_signature_kernel(output / "kernel", lean=lean)
        result["kernel"] = kernel
        result["lean_version"] = kernel["lean_version"]
        result["sources"] = deepcopy(kernel["sources"])
        result["commands"].extend(kernel["commands"])
        result["lean_executed"] = bool(kernel["commands"])
        if kernel["status"] != "built_fragment_kernel":
            raise RuntimeError(kernel.get("diagnostic", {}).get("message", "kernel build rejected"))
        phase = "certificate"
        result["status"] = "certificate_rejected"
        build_dir = Path(kernel["build_dir"])
        # Lean's object-output mode requires the input module to reside inside
        # its compilation root. Compile an exact second copy and bind both;
        # never substitute a regenerated or independently normalized witness.
        build_witness = build_dir / "ResultCertificate.lean"
        witness_bytes = witness_path.read_bytes()
        build_witness.write_bytes(witness_bytes)
        result["inputs"].append({"name": "kernel/build/ResultCertificate.lean",
                                 "path": str(build_witness), "sha256": _sha(witness_bytes)})
        record = _execute([kernel["lean_executable"], "-o", str(build_dir / "ResultCertificate.olean"),
                           str(build_witness)], build_dir, output, "certificate-check",
                          require_axiom_audit=True)
        result["commands"].append(record)
        if not record["accepted"]:
            raise RuntimeError("generated certificate failed Lean checking or its axiom audit")
        if not all(_sources_unchanged(result[key]) for key in ("inputs", "sources", "python_sources")):
            raise RuntimeError("bound source, input or generated witness changed during checking")
        result["status"] = "checked_fragment"
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
        result["diagnostic"] = {"phase": phase, "type": type(exc).__name__, "message": str(exc)}
    _write_json(output / "summary.json", result)
    return result


__all__ = ["build_signature_kernel", "run_signature_certificate"]
