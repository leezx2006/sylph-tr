#!/usr/bin/env python3
"""Run fail-closed semantic preflight for every Phase-4 reference and mutant."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any, Mapping

from sylph_tr.benchmark.semantic import parse_semantic_model
from sylph_tr.verification.bounded_process import DEFAULT_MAX_MEMORY_BYTES, run_bounded, execution_runtime_identity
from sylph_tr.verification.source_snapshot import bound_source_snapshot
from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint
from sylph_tr.verification.checker import resolve_tamarin_binary, classify_result, CheckStatus
from sylph_tr.verification.proofs import classify_proof_output
from sylph_tr.hashing import canonical_sha256
from sylph_tr.evaluation.execution_budget import ExecutionBudget, execution_budget_scope, reserve_execution_call, check_execution_deadline


ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "benchmarks/effectiveness/verifier-search-repair-v1.json"
DEFAULT_OUTPUT = ROOT / "artifacts/phase4-benchmark-preflight.json"
PARSE_FAILURE = re.compile(
    r"parse error|unexpected token|unexpected [`'\"]|unexpected end|unexpected eof|at line .* column",
    re.IGNORECASE,
)


def _runner():
    path = ROOT / "tools/generation/run_phase4_ablation.py"
    spec = importlib.util.spec_from_file_location("phase4_ablation_preflight_runner", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load Phase-4 runner")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()




def _lemma_results(output: str, return_code: int = 0, stderr: str = "") -> dict[str, str]:
    if classify_result(return_code, output, stderr)[0] != CheckStatus.PASSED:
        return {}
    results = {}
    for name, quantifier in re.findall(
            r"(?m)^\s*([A-Za-z][A-Za-z0-9_]*)\s+\((exists-trace|all-traces)\)\s*:", output + "\n" + stderr):
        verdict = classify_proof_output(name, quantifier, return_code, output, stderr)[0].value
        if verdict in {"verified", "falsified"}:
            results[name] = verdict
    return results


def _action_fact_mismatches(source: str) -> list[str]:
    model = parse_semantic_model([source])
    emitted = {fact.name for rule in model.rules for fact in rule.actions}
    lemma_blocks = re.findall(
        r"(?ims)^\s*lemma\s+[^:\n]+:\s*(.*?)"
        r"(?=^\s*(?:lemma|rule|restriction|equations|end)\b|\Z)", source,
    )
    referenced = {
        name for block in lemma_blocks
        for name in re.findall(r"\b([A-Z][A-Za-z0-9_]*)\s*\(", block)
        if name not in {"K"}
    }
    return sorted(referenced - emitted)


def _classify(
    task: Mapping[str, Any], source: str, *, return_code: int,
    output: str, results: Mapping[str, str],
) -> tuple[list[str], dict[str, Any]]:
    codes: set[str] = set()
    lower = output.lower()
    has_summary = "summary of summaries" in lower
    parse_failed = return_code != 0 and not has_summary and bool(PARSE_FAILURE.search(output))
    if parse_failed:
        codes.add("parse_error")
    if "unsupported_equational_theory" in task["expected_failure_codes"] and return_code != 0:
        codes.add("unsupported_equational_theory")
    if "unbound" in lower or "free variables" in lower:
        codes.update({"missing_source", "well_formedness_error"})
    if "wellformedness errors" in lower or "well-formedness errors" in lower:
        codes.add("well_formedness_error")
    if task["repair_mutation"] == "remove_first_rule" and "well_formedness_error" in codes:
        codes.add("missing_message_rule")
    mismatches = _action_fact_mismatches(source) if not parse_failed else []
    if mismatches:
        codes.add("action_fact_mismatch")
    obligations = [row for row in task["verification_obligations"] if row.get("mandatory", True)]
    failed = [
        row for row in obligations
        if results.get(str(row["lemma"])) != str(row["expected"])
    ]
    if has_summary:
        if any(row["category"] == "executability" for row in failed):
            codes.add("executability_failure")
        if any(row["category"] == "authentication" for row in failed):
            codes.add("authentication_failure")
    if task["repair_mutation"] == "remove_exists_trace_lemma" and any(
        row["category"] == "executability" and str(row["lemma"]) not in results
        for row in obligations
    ):
        codes.add("missing_honest_trace")
    if task["repair_mutation"] == "remove_signed_dh_share_binding" and any(
        row["category"] == "authentication" for row in failed
    ):
        codes.add("hash_binding_failure")
    return sorted(codes), {
        "parse_failed": parse_failed, "analysis_summary_present": has_summary,
        "action_fact_mismatches": mismatches,
        "failed_obligations": [str(row["id"]) for row in failed],
    }


def _evaluate(
    task: Mapping[str, Any], variant: str, source: str,
    completed: subprocess.CompletedProcess[bytes], command_shape: list[str],
) -> dict[str, Any]:
    stdout = completed.stdout.decode("utf-8", errors="replace")
    stderr = completed.stderr.decode("utf-8", errors="replace")
    output = stdout + "\n" + stderr
    results = _lemma_results(stdout, completed.returncode, stderr)
    observed_codes, diagnostic = _classify(
        task, source, return_code=completed.returncode, output=output, results=results,
    )
    obligations = [row for row in task["verification_obligations"] if row.get("mandatory", True)]
    obligation_matches = all(
        results.get(str(row["lemma"])) == str(row["expected"])
        for row in obligations
    )
    timed_out = completed.returncode == 124
    stopped = bool(getattr(completed, "bound_evidence", {}).get("stop_reason"))
    diagnostic["timed_out"] = timed_out
    diagnostic["invocation_stopped"] = stopped
    if variant == "reference":
        passed = completed.returncode == 0 and obligation_matches and not diagnostic["parse_failed"] and not timed_out and not stopped
        reasons = [] if passed else ["reference_verification_contract_failed"]
    else:
        expected_codes = set(str(code) for code in task["expected_failure_codes"])
        observed = set(observed_codes)
        syntax_task = expected_codes == {"parse_error"} or "unsupported_equational_theory" in expected_codes
        unexpected_parse = diagnostic["parse_failed"] and not syntax_task
        verdict_failure_codes = {
            "executability_failure", "authentication_failure",
            "hash_binding_failure", "missing_honest_trace",
        }
        requires_oracle_mismatch = bool(expected_codes & verdict_failure_codes)
        verification_contract_broken = (
            not obligation_matches
            or ("action_fact_mismatch" in expected_codes and "action_fact_mismatch" in observed)
            or not requires_oracle_mismatch
        )
        passed = expected_codes <= observed and not unexpected_parse and verification_contract_broken and not timed_out and not stopped
        reasons = []
        if not expected_codes <= observed:
            reasons.append("expected_failure_code_missing")
        if unexpected_parse:
            reasons.append("non_syntax_mutant_did_not_parse")
        if timed_out:
            reasons.append("tamarin_timeout")
        if stopped:
            reasons.append("bounded_invocation_stopped")
        if not verification_contract_broken:
            reasons.append("mutant_did_not_break_verification_contract")
    return {
        "task_id": task["task_id"], "variant": variant, "passed": passed,
        "source_sha256": _digest(source.encode("utf-8")),
        "return_code": completed.returncode, "command_shape": command_shape,
        "bound_execution": getattr(completed, "bound_evidence", None),
        "lemma_results": results, "obligation_matches_reference_oracle": obligation_matches,
        "expected_failure_codes": list(task["expected_failure_codes"]) if variant == "mutant" else [],
        "observed_failure_codes": observed_codes, "diagnostic": diagnostic,
        "failure_reasons": reasons,
        "stdout_sha256": _digest(completed.stdout), "stderr_sha256": _digest(completed.stderr),
        "diagnostic_tail": "\n".join(output.splitlines()[-16:]),
    }


def _bound_identity(tamarin: str) -> tuple[dict[str, Any], dict[str, Any]]:
    fingerprint = collect_proof_toolchain_fingerprint(tamarin)
    if fingerprint.get("verified_identity") is not True:
        raise ValueError("preflight requires a verified Tamarin/Maude toolchain identity")
    runtime = execution_runtime_identity(tamarin)
    if runtime.get("memory_limit_enforced") is not True:
        raise ValueError("preflight requires a supported hard memory supervisor; raw local execution is forbidden")
    return fingerprint, runtime


def _run_local(
    tamarin: str, workdir: Path, files: list[Path], timeout: int,
    *, max_memory_bytes: int = DEFAULT_MAX_MEMORY_BYTES, cancelled=None,
) -> list[subprocess.CompletedProcess[bytes]]:
    fingerprint, runtime = _bound_identity(tamarin)
    identity_hash = canonical_sha256(fingerprint)
    results = []
    for path in files:
        if cancelled and cancelled():
            raise RuntimeError("preflight cancelled before next proof")
        if canonical_sha256(_bound_identity(tamarin)[0]) != identity_hash:
            raise ValueError("preflight toolchain identity changed")
        command = [tamarin, path.name, "--quit-on-warning", "--prove"]
        with bound_source_snapshot(path) as snapshot:
            actual_timeout = reserve_execution_call("tamarin", timeout)
            execution = run_bounded(command, cwd=snapshot.path.parent,
                timeout_seconds=actual_timeout, max_output_bytes=1_000_000,
                max_memory_bytes=max_memory_bytes, cancelled=cancelled)
            check_execution_deadline()
        if canonical_sha256(_bound_identity(tamarin)[0]) != identity_hash or execution.runtime_identity != runtime:
            raise ValueError("preflight execution identity does not match the bound toolchain")
        code = execution.return_code
        if execution.stop_reason:
            code = 124 if execution.stop_reason == "timeout" else 125
        completed = subprocess.CompletedProcess(command, code,
            execution.stdout.encode("utf-8"), execution.stderr.encode("utf-8"))
        completed.bound_evidence = {"source_sha256": snapshot.sha256,
            "toolchain_sha256": identity_hash, "runtime_identity": runtime,
            "execution_command": list(execution.execution_command), "stop_reason": execution.stop_reason,
            "max_memory_bytes": max_memory_bytes, "timeout_seconds": actual_timeout}
        results.append(completed)
    return results


def _run_vm(workdir: Path, files: list[Path], timeout: int):
    raise ValueError("SSH preflight unsupported: no identity-bound hard-memory/cancellation transport is implemented; configure the supported local supervisor")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DATASET)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--tamarin-prover", default="tamarin-prover")
    parser.add_argument("--vm", action="store_true", help="Unsupported until an identity-bound resource supervisor transport is implemented")
    parser.add_argument("--timeout-seconds", type=int, default=90)
    args = parser.parse_args()
    if args.vm:
        parser.error("--vm is unsupported: no bounded SSH transport; no connection was attempted")
    if args.timeout_seconds <= 0:
        parser.error("--timeout-seconds must be positive")
    dataset = json.loads(args.dataset.resolve().read_text(encoding="utf-8"))
    runner = _runner()
    cases: list[tuple[Mapping[str, Any], str, str]] = []
    with tempfile.TemporaryDirectory(prefix="sylph-tr-phase4-preflight-") as directory:
        workdir = Path(directory)
        files: list[Path] = []
        for task in dataset["tasks"]:
            controlled = runner.task_input(task)
            for variant, key in (
                ("reference", "reference_verification_source"),
                ("mutant", "mutant_verification_source"),
            ):
                source = controlled[key]
                path = workdir / f"{task['task_id']}--{variant}.spthy"
                path.write_text(source, encoding="utf-8", newline="\n")
                files.append(path)
                cases.append((task, variant, source))
        tamarin = resolve_tamarin_binary(args.tamarin_prover)
        fingerprint, _ = _bound_identity(tamarin)
        tamarin_version = str(fingerprint["runtime"]["tamarin_version"])
        total_budget = ExecutionBudget("phase4-preflight", max(1, len(files)) * args.timeout_seconds,
                                       max_model_calls=0, max_tamarin_calls=len(files))
        with execution_budget_scope(total_budget):
            completed = _run_local(tamarin, workdir, files, args.timeout_seconds)
        command_shape = [tamarin, "MODEL", "--quit-on-warning", "--prove"]
        environment = "local bounded supervisor"
        results = [
            _evaluate(task, variant, source, result, command_shape)
            for (task, variant, source), result in zip(cases, completed, strict=True)
        ]
    references = [row for row in results if row["variant"] == "reference"]
    mutants = [row for row in results if row["variant"] == "mutant"]
    report = {
        "schema_version": "sylph-tr.phase4-benchmark-preflight/1.0",
        "executed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "dataset_sha256": dataset["dataset_sha256"], "environment": environment,
        "tamarin_version": tamarin_version, "task_count": len(dataset["tasks"]),
        "reference_passed": sum(row["passed"] for row in references),
        "mutant_passed": sum(row["passed"] for row in mutants),
        "non_syntax_parse_failures": sum(
            row["diagnostic"]["parse_failed"]
            and "parse_error" not in row["expected_failure_codes"]
            and "unsupported_equational_theory" not in row["expected_failure_codes"]
            for row in mutants
        ),
        "timeout_count": sum(row["diagnostic"]["timed_out"] for row in results),
        "results": results,
    }
    report["passed"] = (
        report["reference_passed"] == 15
        and report["mutant_passed"] == 15
        and report["non_syntax_parse_failures"] == 0
        and report["timeout_count"] == 0
    )
    report["content_sha256"] = _digest(json.dumps(
        report, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8"))
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({
        "output": str(output), "passed": report["passed"],
        "reference_passed": report["reference_passed"],
        "mutant_passed": report["mutant_passed"],
        "non_syntax_parse_failures": report["non_syntax_parse_failures"],
        "timeout_count": report["timeout_count"],
        "failed": [f"{row['task_id']}:{row['variant']}" for row in results if not row["passed"]],
    }, ensure_ascii=False, indent=2))
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
