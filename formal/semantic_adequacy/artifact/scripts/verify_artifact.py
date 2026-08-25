#!/usr/bin/env python3
"""Reproduce and audit the Paper A Lean proof artifact."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Any


SCRIPT = Path(__file__).resolve()
CORE = SCRIPT.parents[2]
REPOSITORY = SCRIPT.parents[4]
ARTIFACT = CORE / "artifact"
EXPECTED_LEAN_VERSION = "4.33.0"
EXPECTED_AUDIT = {
    "total": 90,
    "axiom_free": 54,
    "propext_only": 31,
    "propext_quot_sound": 4,
    "propext_classical_choice_quot_sound": 1,
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def find_executable(name: str) -> str | None:
    discovered = shutil.which(name)
    if discovered:
        return discovered
    configured = os.environ.get("LEAN4_BIN")
    suffix = ".exe" if os.name == "nt" else ""
    if configured:
        candidate = Path(configured) / f"{name}{suffix}"
        if candidate.is_file():
            return str(candidate)
    if os.name == "nt":
        candidate = Path(r"D:\Lean4\lean\bin") / f"{name}.exe"
        if candidate.is_file():
            return str(candidate)
    return None


def run_command(command: list[str], cwd: Path, timeout: int = 600) -> dict[str, Any]:
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            cwd=cwd,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        return {
            "command": command,
            "return_code": completed.returncode,
            "duration_seconds": round(time.monotonic() - started, 3),
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "command": command,
            "return_code": None,
            "duration_seconds": round(time.monotonic() - started, 3),
            "stdout": exc.stdout or "",
            "stderr": exc.stderr or "",
            "timeout": True,
        }


def parse_checksum_file(path: Path) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"([0-9a-fA-F]{64})\s+\*?(.+)", line)
        if not match:
            raise ValueError(f"malformed checksum row: {raw}")
        rows.append((match.group(1).lower(), match.group(2).replace("\\", "/")))
    return rows


def verify_source_hashes() -> dict[str, Any]:
    checksum_path = ARTIFACT / "SOURCE_SHA256SUMS"
    mismatches: list[dict[str, Any]] = []
    rows = parse_checksum_file(checksum_path)
    for expected, relative in rows:
        candidate = (CORE / relative).resolve()
        try:
            candidate.relative_to(CORE.resolve())
        except ValueError:
            mismatches.append({"path": relative, "reason": "path escapes proof root"})
            continue
        if not candidate.is_file():
            mismatches.append({"path": relative, "reason": "missing"})
            continue
        actual = sha256_file(candidate)
        if actual != expected:
            mismatches.append({"path": relative, "expected": expected, "actual": actual})
    return {"checked": len(rows), "mismatches": mismatches, "passed": bool(rows) and not mismatches}


def scan_proof_sources() -> dict[str, Any]:
    forbidden = re.compile(r"\b(sorry|admit|unsafe|native_decide)\b|^\s*axiom\b", re.MULTILINE)
    findings: list[dict[str, Any]] = []
    for source in sorted(CORE.glob("*.lean")):
        text = source.read_text(encoding="utf-8")
        for match in forbidden.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            findings.append({"path": source.name, "line": line, "token": match.group(0).strip()})
    return {"files": len(list(CORE.glob("*.lean"))), "findings": findings, "passed": not findings}


def parse_audit_output(output: str) -> list[dict[str, Any]]:
    pattern = re.compile(
        r"'([^']+)'\s+(does not depend on any axioms|depends on axioms:\s*\[(.*?)\])",
        re.DOTALL,
    )
    rows: list[dict[str, Any]] = []
    for name, phrase, body in pattern.findall(output):
        axioms: list[str]
        if phrase.startswith("does not"):
            axioms = []
        else:
            axioms = [item.strip() for item in body.replace("\n", " ").split(",") if item.strip()]
        rows.append({"theorem": name, "axioms": axioms})
    return rows


def classify_audit(rows: list[dict[str, Any]]) -> dict[str, int]:
    counts = {
        "total": len(rows),
        "axiom_free": 0,
        "propext_only": 0,
        "propext_quot_sound": 0,
        "propext_classical_choice_quot_sound": 0,
        "unexpected": 0,
    }
    for row in rows:
        axioms = set(row["axioms"])
        if not axioms:
            counts["axiom_free"] += 1
        elif axioms == {"propext"}:
            counts["propext_only"] += 1
        elif axioms == {"propext", "Quot.sound"}:
            counts["propext_quot_sound"] += 1
        elif axioms == {"propext", "Classical.choice", "Quot.sound"}:
            counts["propext_classical_choice_quot_sound"] += 1
        else:
            counts["unexpected"] += 1
    return counts


def expected_audit_names() -> list[str]:
    text = (CORE / "SemanticAdequacyAudit.lean").read_text(encoding="utf-8")
    return re.findall(r"^#print axioms\s+(\S+)\s*$", text, re.MULTILINE)


def theorem_locations(names: list[str]) -> dict[str, dict[str, Any]]:
    declarations: dict[str, list[dict[str, Any]]] = {}
    declaration = re.compile(r"^\s*(?:theorem|lemma)\s+([A-Za-z0-9_']+)", re.MULTILINE)
    for source in sorted(CORE.glob("*.lean")):
        text = source.read_text(encoding="utf-8")
        for match in declaration.finditer(text):
            short = match.group(1)
            declarations.setdefault(short, []).append(
                {"path": source.name, "line": text.count("\n", 0, match.start()) + 1}
            )
    located: dict[str, dict[str, Any]] = {}
    for full_name in names:
        short = full_name.rsplit(".", 1)[-1]
        candidates = declarations.get(short, [])
        located[full_name] = candidates[0] if len(candidates) == 1 else {"candidates": candidates}
    return located


def verify_manifest(audit_names: set[str]) -> dict[str, Any]:
    manifest = json.loads((CORE / "proof-manifest.json").read_text(encoding="utf-8"))
    declared: list[str] = []
    obligation_ids: list[str] = []
    for obligation in manifest.get("obligations", []):
        obligation_ids.append(str(obligation.get("id")))
        declared.extend(str(name) for name in obligation.get("theorems", []))
    missing = sorted(set(declared) - audit_names)
    expected_ids = [f"T{index}" for index in range(1, 12)]
    return {
        "obligations": obligation_ids,
        "expected_obligations": expected_ids,
        "missing_audit_theorems": missing,
        "passed": obligation_ids == expected_ids and not missing,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("smoke", "full"), default="smoke")
    parser.add_argument("--repository-tests", action="store_true")
    parser.add_argument("--real-tamarin", action="store_true")
    parser.add_argument(
        "--output",
        type=Path,
        default=ARTIFACT / "results" / "latest-verification.json",
    )
    args = parser.parse_args()

    failures: list[str] = []
    commands: list[dict[str, Any]] = []
    lake = find_executable("lake")
    lean = find_executable("lean")
    if not lake or not lean:
        print("FAIL: could not locate both lake and lean; set LEAN4_BIN", file=sys.stderr)
        return 2

    lean_version = run_command([lean, "--version"], CORE, timeout=30)
    lake_version = run_command([lake, "--version"], CORE, timeout=30)
    commands.extend([lean_version, lake_version])
    if lean_version["return_code"] != 0 or EXPECTED_LEAN_VERSION not in lean_version["stdout"]:
        failures.append("pinned Lean version mismatch")

    source_integrity = verify_source_hashes()
    if not source_integrity["passed"]:
        failures.append("source integrity check failed")

    source_scan = scan_proof_sources()
    if not source_scan["passed"]:
        failures.append("proof placeholder or custom axiom found")

    if args.mode == "full":
        clean = run_command([lake, "clean"], CORE)
        commands.append(clean)
        if clean["return_code"] != 0:
            failures.append("lake clean failed")

    # A smoke test must also work from a freshly extracted archive with no
    # `_build` cache.  `lake build` is incremental in smoke mode and clean in
    # full mode because of the preceding `lake clean`.
    build = run_command([lake, "build"], CORE)
    commands.append(build)
    if build["return_code"] != 0:
        failures.append("lake build failed")

    audit = run_command([lake, "env", "lean", "SemanticAdequacyAudit.lean"], CORE)
    commands.append(audit)
    combined_audit = str(audit["stdout"]) + "\n" + str(audit["stderr"])
    audit_rows = parse_audit_output(combined_audit)
    audit_counts = classify_audit(audit_rows)
    expected_names = expected_audit_names()
    observed_names = [row["theorem"] for row in audit_rows]
    missing_names = sorted(set(expected_names) - set(observed_names))
    unexpected_names = sorted(set(observed_names) - set(expected_names))
    if audit["return_code"] != 0:
        failures.append("Lean axiom audit failed")
    if any(audit_counts.get(key) != value for key, value in EXPECTED_AUDIT.items()):
        failures.append("axiom audit counts differ from the reviewed package")
    if audit_counts["unexpected"]:
        failures.append("unexpected Lean axiom dependency class")
    if missing_names or unexpected_names:
        failures.append("axiom audit theorem set mismatch")

    manifest = verify_manifest(set(observed_names))
    if not manifest["passed"]:
        failures.append("proof manifest is inconsistent with audit")

    repository_tests: list[dict[str, Any]] = []
    if args.repository_tests:
        environment = os.environ.copy()
        existing_pythonpath = environment.get("PYTHONPATH", "")
        environment["PYTHONPATH"] = str(REPOSITORY / "src") + (
            os.pathsep + existing_pythonpath if existing_pythonpath else ""
        )
        test_command = [
            sys.executable,
            "-m",
            "unittest",
            "-v",
            "tests.test_semantic_adequacy",
            "tests.test_natural_drift_audit",
            "tests.test_verified_tamarin_bridge",
            "tests.test_semantic_firewall",
        ]
        started = time.monotonic()
        completed = subprocess.run(
            test_command,
            cwd=REPOSITORY,
            env=environment,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=900,
            check=False,
        )
        test_result = {
            "command": test_command,
            "return_code": completed.returncode,
            "duration_seconds": round(time.monotonic() - started, 3),
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "evidence_class": "implementation_test_not_proof",
        }
        repository_tests.append(test_result)
        if completed.returncode != 0:
            failures.append("deterministic repository tests failed")

        if args.real_tamarin:
            environment["RUN_REAL_TAMARIN_BRIDGE"] = "1"
            real_command = [
                sys.executable,
                "-m",
                "unittest",
                "-v",
                "tests.test_real_verified_tamarin_bridge",
            ]
            started = time.monotonic()
            completed = subprocess.run(
                real_command,
                cwd=REPOSITORY,
                env=environment,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=900,
                check=False,
            )
            real_result = {
                "command": real_command,
                "return_code": completed.returncode,
                "duration_seconds": round(time.monotonic() - started, 3),
                "stdout": completed.stdout,
                "stderr": completed.stderr,
                "evidence_class": "external_tool_integration_test_not_lean_proof",
            }
            repository_tests.append(real_result)
            if completed.returncode != 0:
                failures.append("real Tamarin integration test failed")
    elif args.real_tamarin:
        failures.append("--real-tamarin requires --repository-tests")

    report = {
        "schema_version": 1,
        "artifact_id": "paper-a-formal-proof-artifact",
        "artifact_version": "0.1.0",
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": args.mode,
        "overall_status": "pass" if not failures else "fail",
        "failures": failures,
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version,
            "lean_executable": lean,
            "lake_executable": lake,
            "lean_version": lean_version["stdout"].strip(),
            "lake_version": lake_version["stdout"].strip(),
        },
        "source_integrity": source_integrity,
        "source_scan": source_scan,
        "audit": {
            "expected_counts": EXPECTED_AUDIT,
            "observed_counts": audit_counts,
            "missing_names": missing_names,
            "unexpected_names": unexpected_names,
            "results": audit_rows,
            "locations": theorem_locations(observed_names),
        },
        "manifest": manifest,
        "commands": commands,
        "repository_tests": repository_tests,
        "claim_boundary": {
            "unconditional": "declared abstract definitions and finite reference fragment",
            "conditional": "unrestricted Tamarin composition requires universal verifier soundness",
            "not_proved": [
                "natural-language-to-contract completeness",
                "full raw .spthy semantic preservation",
                "symbolic-model-to-implementation refinement",
                "natural-error prevalence or intervention effectiveness",
            ],
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"Paper A proof artifact: {report['overall_status'].upper()}")
    print(f"Mode: {args.mode}")
    print(f"Lean audit: {audit_counts['total']}/{EXPECTED_AUDIT['total']} results")
    print(
        "Axiom classes: "
        f"{audit_counts['axiom_free']} axiom-free; "
        f"{audit_counts['propext_only']} propext; "
        f"{audit_counts['propext_quot_sound']} propext+Quot.sound; "
        f"{audit_counts['propext_classical_choice_quot_sound']} timed specialization"
    )
    print(f"Report: {args.output}")
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
