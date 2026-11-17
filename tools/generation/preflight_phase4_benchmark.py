#!/usr/bin/env python3
"""Run fail-closed semantic preflight for every Phase-4 reference and mutant."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any, Mapping
import uuid

from sylph_tr.benchmark.semantic import parse_semantic_model


ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "benchmarks/effectiveness/verifier-search-repair-v1.json"
DEFAULT_OUTPUT = ROOT / "artifacts/phase4-benchmark-preflight.json"
IDENTITY = ROOT / ".vm_tamarin_ed25519"
REMOTE = "leezx@127.0.0.1"
PORT = "2222"
VM_TAMARIN = "/home/leezx/.local/opt/tamarin-1.12.0/tamarin-prover"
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


def _completed(command: list[str], timeout: int) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, check=False,
    )


def _lemma_results(output: str) -> dict[str, str]:
    return {
        name: verdict.lower()
        for name, verdict in re.findall(
            r"(?m)^\s*([A-Za-z][A-Za-z0-9_]*)\s+.*?:\s*(verified|falsified)\b",
            output,
        )
    }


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
    # Tamarin prints the analyzed file path even for successful proofs.  Task
    # ids such as ``shared_key_unbound`` must not be mistaken for diagnostics.
    if return_code != 0 and ("unbound" in lower or "free variables" in lower):
        codes.update({"missing_source", "well_formedness_error"})
    if return_code != 0 and (
        "wellformedness errors" in lower or "well-formedness errors" in lower
    ):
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
    results = _lemma_results(output)
    observed_codes, diagnostic = _classify(
        task, source, return_code=completed.returncode, output=output, results=results,
    )
    obligations = [row for row in task["verification_obligations"] if row.get("mandatory", True)]
    obligation_matches = all(
        results.get(str(row["lemma"])) == str(row["expected"])
        for row in obligations
    )
    timed_out = completed.returncode == 124
    diagnostic["timed_out"] = timed_out
    if variant == "reference":
        passed = completed.returncode == 0 and obligation_matches and not diagnostic["parse_failed"] and not timed_out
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
        passed = expected_codes <= observed and not unexpected_parse and verification_contract_broken and not timed_out
        reasons = []
        if not expected_codes <= observed:
            reasons.append("expected_failure_code_missing")
        if unexpected_parse:
            reasons.append("non_syntax_mutant_did_not_parse")
        if timed_out:
            reasons.append("tamarin_timeout")
        if not verification_contract_broken:
            reasons.append("mutant_did_not_break_verification_contract")
    return {
        "task_id": task["task_id"], "variant": variant, "passed": passed,
        "source_sha256": _digest(source.encode("utf-8")),
        "return_code": completed.returncode, "command_shape": command_shape,
        "lemma_results": results, "obligation_matches_reference_oracle": obligation_matches,
        "expected_failure_codes": list(task["expected_failure_codes"]) if variant == "mutant" else [],
        "observed_failure_codes": observed_codes, "diagnostic": diagnostic,
        "failure_reasons": reasons,
        "stdout_sha256": _digest(completed.stdout), "stderr_sha256": _digest(completed.stderr),
        "diagnostic_tail": "\n".join(output.splitlines()[-16:]),
    }


def _run_local(
    tamarin: str, workdir: Path, files: list[Path], timeout: int,
) -> list[subprocess.CompletedProcess[bytes]]:
    def run(path: Path) -> subprocess.CompletedProcess[bytes]:
        return _completed(
            [tamarin, str(path), "--quit-on-warning", "--prove"], timeout
        )
    with ThreadPoolExecutor(max_workers=4) as executor:
        return list(executor.map(run, files))


def _run_vm(
    workdir: Path, files: list[Path], timeout: int,
) -> tuple[list[subprocess.CompletedProcess[bytes]], str]:
    task_id = "phase4-preflight-" + uuid.uuid4().hex[:12]
    remote_dir = f"/home/leezx/.local/state/sylph-tr/{task_id}"
    common = ["-i", str(IDENTITY), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new"]
    setup = _completed(
        ["ssh", *common, "-p", PORT, REMOTE, f"mkdir -p {remote_dir} && {VM_TAMARIN} --version | head -n 1"],
        timeout,
    )
    if setup.returncode:
        raise RuntimeError(setup.stderr.decode("utf-8", errors="replace"))
    copied = _completed(
        ["scp", *common, "-P", PORT, *[str(path) for path in files], f"{REMOTE}:{remote_dir}/"],
        timeout,
    )
    if copied.returncode:
        raise RuntimeError(copied.stderr.decode("utf-8", errors="replace"))

    def run(path: Path) -> subprocess.CompletedProcess[bytes]:
        return _completed(
            ["ssh", *common, "-p", PORT, REMOTE,
             f"timeout {timeout}s {VM_TAMARIN} {remote_dir}/{path.name} --quit-on-warning --prove"],
            timeout + 15,
        )
    try:
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(run, files))
    finally:
        _completed(["ssh", *common, "-p", PORT, REMOTE, f"rm -r -- {remote_dir}"], timeout)
    return results, setup.stdout.decode("utf-8", errors="replace").strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DATASET)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--tamarin-prover", default="tamarin-prover")
    parser.add_argument("--vm", action="store_true", help="Use the configured Oracle VM Tamarin")
    parser.add_argument("--timeout-seconds", type=int, default=90)
    args = parser.parse_args()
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
        if args.vm:
            completed, tamarin_version = _run_vm(workdir, files, args.timeout_seconds)
            command_shape = [VM_TAMARIN, "MODEL", "--quit-on-warning", "--prove"]
            environment = "Oracle VirtualBox VM linux"
        else:
            version = _completed([args.tamarin_prover, "--version"], args.timeout_seconds)
            if version.returncode:
                raise RuntimeError(version.stderr.decode("utf-8", errors="replace"))
            tamarin_version = version.stdout.decode("utf-8", errors="replace").splitlines()[0]
            completed = _run_local(args.tamarin_prover, workdir, files, args.timeout_seconds)
            command_shape = [args.tamarin_prover, "MODEL", "--quit-on-warning", "--prove"]
            environment = "local"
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
