#!/usr/bin/env python3
"""Run final regressions and freeze the Paper-A native development artifact."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any
import zipfile


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.adequacy.native_ir import canonical_hash  # noqa: E402


OUTPUT = ROOT / "artifacts/research/native-development-v1"
LOGS = OUTPUT / "verification-logs"
DIST = ROOT / "dist"


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run(name: str, command: list[str], *, env: dict[str, str] | None = None, timeout: int = 900) -> dict[str, Any]:
    completed = subprocess.run(
        command, cwd=ROOT, text=True, encoding="utf-8", errors="replace",
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=timeout, check=False,
    )
    payload = (
        "COMMAND\n" + json.dumps(command, ensure_ascii=False) +
        "\n\nSTDOUT\n" + completed.stdout + "\n\nSTDERR\n" + completed.stderr
    )
    path = LOGS / f"{name}.log"
    path.write_text(payload, encoding="utf-8")
    combined = completed.stdout + "\n" + completed.stderr
    ran = re.search(r"Ran\s+(\d+)\s+tests?", combined)
    skipped = re.search(r"skipped=(\d+)", combined)
    return {
        "name": name,
        "command": command,
        "return_code": completed.returncode,
        "passed": completed.returncode == 0 and "FAILED" not in combined,
        "tests_run": None if ran is None else int(ran.group(1)),
        "skipped": 0 if skipped is None else int(skipped.group(1)),
        "log_path": path.relative_to(ROOT).as_posix(),
        "log_sha256": _hash(path),
        "stdout_sha256": hashlib.sha256(completed.stdout.encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256(completed.stderr.encode("utf-8")).hexdigest(),
    }


def main() -> int:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    DIST.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["TAMARIN_PROVER"] = str((ROOT / "tools/environment/tamarin-wsl.cmd").resolve())
    env["RUN_REAL_TAMARIN_BRIDGE"] = "1"
    results = [
        _run("core", [sys.executable, "tools/testing/run_test_group.py", "core"]),
        _run("real-tamarin", [sys.executable, "tools/testing/run_test_group.py", "real-tamarin"], env=env),
        _run("lean-full", [sys.executable, "formal/semantic_adequacy/artifact/scripts/verify_artifact.py", "--mode", "full"]),
    ]
    required_files = [
        "benchmarks/semantic-drift/native-fragment-v1.json",
        "src/sylph_tr/adequacy/native_ir.py",
        "src/sylph_tr/adequacy/native_syntax.py",
        "src/sylph_tr/adequacy/trace_formula.py",
        "src/sylph_tr/adequacy/include_resolver.py",
        "src/sylph_tr/adequacy/equational_profile.py",
        "src/sylph_tr/adequacy/state_graph.py",
        "src/sylph_tr/adequacy/binding_graph.py",
        "src/sylph_tr/adequacy/native_frontend.py",
        "src/sylph_tr/adequacy/native_obligations.py",
        "src/sylph_tr/adequacy/tamarin_attestation.py",
        "src/sylph_tr/adequacy/gate.py",
        "tests/test_native_fragment_v1.py",
        "tools/environment/tamarin_wsl.py",
        "tools/environment/tamarin-wsl.cmd",
        "tools/research/audit_native_fragment_coverage.py",
        "tools/research/run_native_fragment_tamarin_differential.py",
        "tools/research/build_native_mutation_suite_v1.py",
        "tools/research/build_native_development_report_v1.py",
        "formal/semantic_adequacy/ObserverExtensionLogic.lean",
        "formal/semantic_adequacy/artifact/results/latest-verification.json",
        "docs/research/native-fragment-v1-development-experiment-report.md",
        "artifacts/research/paper-a-main-experiment-v1/SYSTEM-INTEGRATION.md",
        "artifacts/research/native-fragment-v1-coverage/coverage-report.json",
        "artifacts/research/native-fragment-v1-coverage/coverage-report.md",
        "artifacts/research/native-fragment-v1-tamarin-differential/differential-report.json",
        "artifacts/research/native-fragment-v1-tamarin-differential/differential-report.md",
        "artifacts/research/native-mutation-suite-v1/mutation-suite-report.json",
        "artifacts/research/native-mutation-suite-v1/mutation-suite-report.md",
        "artifacts/research/native-development-v1/development-report.json",
        "artifacts/research/native-development-v1/development-report.md",
    ]
    missing = [path for path in required_files if not (ROOT / path).is_file()]
    if missing:
        raise SystemExit(f"missing freeze inputs: {missing}")
    files = [
        {"path": path, "bytes": (ROOT / path).stat().st_size, "sha256": _hash(ROOT / path)}
        for path in required_files
    ]
    # Include every immutable candidate, certificate, contract, and transcript
    # produced by the controlled suite and differential validation.
    artifact_roots = [
        ROOT / "artifacts/research/native-fragment-v1-tamarin-differential",
        ROOT / "artifacts/research/native-mutation-suite-v1",
        ROOT / "artifacts/research/native-fragment-v1-coverage",
        ROOT / "artifacts/research/paper-a-native-adequacy-pilot-v1",
        ROOT / "artifacts/research/paper-a-native-factorial-v1",
    ]
    artifact_paths = sorted(
        {
            path.relative_to(ROOT).as_posix()
            for base in artifact_roots
            for path in base.rglob("*")
            if path.is_file()
        }
    )
    all_paths = sorted(set(required_files + artifact_paths + [row["log_path"] for row in results]))
    manifest = {
        "schema_version": "sylph-tr.native-development-freeze/1.0",
        "status": "development_complete_confirmatory_blocked",
        "verification": results,
        "verification_passed": all(row["passed"] and row["skipped"] == 0 for row in results),
        "tamarin": {
            "version": "1.12.0",
            "executable_sha256": "9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9",
            "maude": "3.2",
            "maude_boundary": "operational but reported unsupported by Tamarin 1.12.0",
        },
        "lean": {"theorem_results": 87, "latest_verification_sha256": _hash(ROOT / "formal/semantic_adequacy/artifact/results/latest-verification.json")},
        "headline": {
            "differential_corpus": 297,
            "structurally_supported": 185,
            "certification_supported": 82,
            "post_attestation_false_supported": 0,
            "controlled_mutation_candidates": 32,
            "controlled_semantic_families": 8,
            "controlled_mutation_recall": "24/24",
            "control_false_rejection": "0/8",
            "natural_development_candidates": 6,
        },
        "files": [
            {"path": path, "bytes": (ROOT / path).stat().st_size, "sha256": _hash(ROOT / path)}
            for path in all_paths
        ],
        "confirmatory_readiness": {
            "status": "blocked_not_run",
            "missing": [
                "128 complete dual-annotator adjudicated confirmatory/OOD oracle chains",
                "four immutable production model/version endpoints with formal budgets",
                "one-shot execution after oracle and model freeze",
            ],
            "prohibited_inference": "development and controlled-mutation measurements must not be reported as confirmatory prevalence or OOD effectiveness",
        },
    }
    manifest["manifest_sha256"] = canonical_hash(manifest)
    manifest_path = OUTPUT / "FREEZE-MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    all_paths.append(manifest_path.relative_to(ROOT).as_posix())
    zip_path = DIST / "paper-a-native-development-v1.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for relative in sorted(set(all_paths)):
            archive.write(ROOT / relative, arcname=relative)
    zip_hash = _hash(zip_path)
    summary = {
        "schema_version": "sylph-tr.native-development-package/1.0",
        "zip_path": zip_path.relative_to(ROOT).as_posix(),
        "zip_bytes": zip_path.stat().st_size,
        "zip_sha256": zip_hash,
        "manifest_path": manifest_path.relative_to(ROOT).as_posix(),
        "manifest_sha256": manifest["manifest_sha256"],
        "verification_passed": manifest["verification_passed"],
        "confirmatory_status": "blocked_not_run",
    }
    (OUTPUT / "PACKAGE-SUMMARY.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if manifest["verification_passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
