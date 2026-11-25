"""Verify one caller-supplied signed-authentication-v1 case in a fresh directory.

This invokes the existing Semantic Action pipeline. It does not generate or
repair inputs, create a reviewer, freeze a contract, or issue acceptance.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))


def forbid_oracle(event: str, arguments: tuple) -> None:
    """Guard direct inputs and indirect Python reads for the whole process."""
    if event != "open" or not arguments or not isinstance(arguments[0], (str, bytes, os.PathLike)):
        return
    path = Path(os.fsdecode(arguments[0]))
    for candidate in (path, path.resolve()):
        if candidate.name.lower().split(":", 1)[0].rstrip(". ") == "blind-oracle.json":
            raise PermissionError("bounded validation forbids opening blind-oracle.json")


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def _write_json(path: Path, value: Any) -> None:
    _write_bytes(path, (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"))


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def select_tamarin() -> str:
    from sylph_tr.verification.checker import resolve_tamarin_binary
    candidate = str(ROOT / "tools/environment/tamarin-wsl.cmd") if os.name == "nt" else "tamarin-prover"
    return resolve_tamarin_binary(candidate)


def _load_core():
    # Preload the known lazy dependencies of this direct-plan path so their
    # source bytes have a pre-execution baseline. No catalog or service runtime
    # instance is loaded; importing the kernel bridge does not invoke Lean.
    for name in ("sylph_tr.generation.attack_causality", "sylph_tr.benchmark.strict_verdict",
                 "sylph_tr.verification.event_compilation", "sylph_tr.generation.bounded_signature",
                 "sylph_tr.acceptance.refinement_policy",
                 "sylph_tr.verification.canonical_kernel_bridge",
                 "sylph_tr.runtime.workflow.task_runtime"):
        importlib.import_module(name)
    return importlib.import_module("sylph_tr.benchmark.semantic_action_pipeline")


def _source_identity() -> dict[str, str]:
    # Freeze the entire package before execution, including lazy imports.
    # Module discovery is separate from byte stability: importing a new module
    # cannot establish a baseline for bytes that were never captured before.
    paths = {Path(__file__).resolve(), *(ROOT / "src/sylph_tr").rglob("*.py")}
    for name, module in tuple(sys.modules.items()):
        if name == "sylph_tr" or name.startswith("sylph_tr."):
            location = getattr(module, "__file__", None)
            if location is None:
                continue
            path = Path(location).resolve()
            if path.suffix == ".pyc":
                path = Path(importlib.util.source_from_cache(str(path))).resolve()
            if not path.is_relative_to(ROOT / "src/sylph_tr") or path.suffix != ".py":
                raise ValueError(f"loaded sylph_tr source is outside this workspace: {name}")
            paths.add(path)
    return {path.relative_to(ROOT).as_posix(): _digest(path.read_bytes()) for path in sorted(paths)}


def _git_identity() -> dict[str, Any]:
    result = {}
    for key, args in (("head", ["rev-parse", "HEAD"]), ("status", ["status", "--porcelain"])):
        command = ["git", *args]
        completed = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=15, check=False)
        result[key] = {"command": command, "return_code": completed.returncode,
            "stdout": completed.stdout.decode("utf-8", errors="replace"),
            "stderr": completed.stderr.decode("utf-8", errors="replace"),
            "stdout_sha256": _digest(completed.stdout), "stderr_sha256": _digest(completed.stderr)}
        if completed.returncode != 0:
            raise ValueError(f"git {key} identity unavailable")
    return result


def _locked_toolchain(identity: dict) -> None:
    runtime = identity.get("runtime", {})
    if (identity.get("verified_identity") is not True
        or runtime.get("tamarin_version") != "1.12.0" or runtime.get("maude_version") != "3.2.1"):
        raise ValueError("toolchain identity must be verified Tamarin 1.12.0 and Maude 3.2.1")


def _save_tool_records(folder: Path, canonical: dict) -> list[dict]:
    records = []

    def visit(value, location):
        if isinstance(value, dict):
            if isinstance(value.get("command"), list) and "return_code" in value:
                label = f"tool-{len(records) + 1:03d}"
                row = {**value, "source_location": location,
                       "stream_encoding": "UTF-8 encoding of canonical captured streams"}
                for stream in ("stdout", "stderr"):
                    if not isinstance(value.get(stream), str):
                        raise ValueError("canonical tool record lacks a raw captured stream")
                    raw = value[stream].encode("utf-8")
                    row[stream + "_path"] = label + "." + stream + ".txt"
                    row[stream + "_sha256"] = _digest(raw)
                    _write_bytes(folder / row[stream + "_path"], raw)
                _write_json(folder / (label + ".json"), row)
                records.append({"path": label + ".json", "source_location": location,
                                "command": value["command"], "return_code": value["return_code"]})
            if isinstance(value, dict):
                for key, child in value.items():
                    visit(child, location + "/" + str(key))
        elif isinstance(value, list):
            for index, child in enumerate(value):
                visit(child, location + "/" + str(index))

    # Proofs are exported once from their canonical public rows. Queue copies
    # describe the same calls and must not be counted as additional executions.
    for key in ("rule_seal_report", "static_check", "proofs"):
        visit(canonical.get(key), "/" + key)
    _write_json(folder / "index.json", records)
    return records


def validation_expectations_met(result: dict, expected: str) -> bool:
    """Compare a requested development outcome; never calculate acceptance."""
    if expected not in {"verified", "falsified"}:
        raise ValueError("expected security must be verified or falsified")
    if result.get("analysis_complete") is not True or result.get("executability_proved") is not True:
        return False
    obligations, proofs = result.get("proof_obligations", []), result.get("proofs", [])
    if not obligations or not any(row.get("trace_quantifier") == "all-traces" for row in obligations):
        return False
    for obligation in obligations:
        rows = [row for row in proofs if row.get("lemma") == obligation["lemma"]]
        expected_state = expected if obligation["trace_quantifier"] == "all-traces" else "verified"
        if (len(rows) != 1 or rows[0].get("status") != expected_state
            or rows[0].get("trace_quantifier") != obligation["trace_quantifier"]
            or rows[0].get("return_code") != 0 or rows[0].get("output_truncated") is not False):
            return False
    return (result.get("security_goal_proved") is True if expected == "verified"
            else result.get("attack_found") is True)


def run_case(requirement: Path, plan: Path, output: Path, *, expect_security: str = "verified", timeout: float = 60.0) -> dict:
    # Audit hooks cannot be removed. Limit this hook's authority to the active
    # run so an imported driver does not change later callers' file policies.
    active = True

    def scoped_audit(event, arguments):
        if active:
            forbid_oracle(event, arguments)

    sys.addaudithook(scoped_audit)
    try:
        return _run_case(requirement, plan, output, expect_security=expect_security, timeout=timeout)
    finally:
        active = False


def _run_case(requirement: Path, plan: Path, output: Path, *, expect_security: str, timeout: float) -> dict:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 1:
        raise ValueError("timeout must be a finite number greater than one second")
    if expect_security not in {"verified", "falsified"}:
        raise ValueError("expected security must be verified or falsified")
    output = Path(output).resolve()
    if output.exists():
        raise FileExistsError(f"output directory already exists: {output}")
    input_paths = [Path(requirement).resolve(strict=True), Path(plan).resolve(strict=True)]
    original = [path.read_bytes() for path in input_paths]
    raw_requirement, raw_plan = [json.loads(data.decode("utf-8-sig")) for data in original]
    if not isinstance(raw_requirement, dict) or "translation_profile" not in raw_requirement:
        raise ValueError("an explicit validated translation_profile is required")
    core = _load_core()
    from sylph_tr.generation.semantic_action_plan import validate_requirement_environment
    from sylph_tr.generation.bounded_signature import PROFILE_ID, validate_translation_profile
    from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint
    environment = validate_requirement_environment(raw_requirement)
    profile = validate_translation_profile(raw_requirement["translation_profile"], environment)
    if profile["profile_id"] != PROFILE_ID:
        raise ValueError("input is outside signed-authentication-v1")
    output.mkdir(parents=True, exist_ok=False)
    report: dict[str, Any] = {
        "schema_version": "sylph-tr.bounded-signature-validation/1.0",
        "started_at_utc": datetime.now(timezone.utc).isoformat(), "output": str(output),
        "expected_security": expect_security, "timeout_seconds": timeout,
        "validation_expectations_met": False, "accepted": False,
        "model_calls": 0, "fidelity_evaluator_created": False, "independent_contract_frozen": False,
        "proof_execution_counts": {"new_proof_calls": 0, "cache_reuses": 0, "retained_proofs": 0, "old_output_reparses": 0},
        "input_paths": {"requirement": str(input_paths[0]), "plan": str(input_paths[1])},
        "input_sha256": {"requirement": _digest(original[0]), "plan": _digest(original[1])},
        "translation_profile": profile,
        "boundary": "declared-model validation only; no independent source fidelity or strict acceptance",
    }
    tamarin = None
    try:
        for name, data in zip(("requirement", "plan"), original):
            _write_bytes(output / "inputs" / (name + ".json"), data)
        _write_json(output / "normalized-requirement.json", environment.normalized)
        report["source_sha256_before"] = _source_identity()
        report["git_before"] = _git_identity()
        tamarin = select_tamarin()
        before = collect_proof_toolchain_fingerprint(tamarin)
        report["toolchain_before"] = before
        _write_json(output / "toolchain-before.json", before)
        _locked_toolchain(before)
        canonical = core.run_semantic_action_pipeline(
            run_id="case", requirement_environment=raw_requirement, semantic_action_plan=raw_plan,
            config=core.SemanticActionPipelineConfig(tamarin=tamarin, artifact_dir=output / "canonical",
                proof_store_dir=output / "fresh-proof-store", rule_seal_timeout_seconds=timeout,
                static_timeout_seconds=timeout, proof_timeout_seconds=timeout, max_attempts_per_lemma=1),
        )
        _write_json(output / "canonical-result.json", canonical)
        if "property_ast" in canonical:
            _write_json(output / "compiled-properties.json", canonical["property_ast"])
        _save_tool_records(output / "tool-evidence", canonical)
        report["canonical_result_sha256"] = _digest((output / "canonical-result.json").read_bytes())
        report["canonical_status"] = canonical.get("status")
        # The driver creates a new store and never reparses historical output.
        # Preserve canonical counts when supplied, while retaining that explicit
        # zero for older canonical result shapes that omit the reparse field.
        report["proof_execution_counts"] = {**report["proof_execution_counts"],
                                             **canonical.get("proof_execution_counts", {})}
        report["accepted"] = canonical.get("accepted", False)
        if report["accepted"] is not False or canonical.get("semantic_fidelity_passed") is True:
            raise ValueError("canonical pipeline unexpectedly granted acceptance/fidelity without independent authority")
        report["canonical_expectations_met"] = validation_expectations_met(canonical, expect_security)
    except Exception as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
        raise
    finally:
        try:
            report["source_sha256_after"] = _source_identity()
            report["source_stable"] = report.get("source_sha256_before") == report["source_sha256_after"]
            report["git_after"] = _git_identity()
            report["inputs_unchanged"] = original == [path.read_bytes() for path in input_paths]
            if tamarin is not None:
                after = collect_proof_toolchain_fingerprint(tamarin)
                report["toolchain_after"] = after
                _write_json(output / "toolchain-after.json", after)
                _locked_toolchain(after)
                report["toolchain_stable"] = report.get("toolchain_before") == after
            counts = report["proof_execution_counts"]
            report["fresh_evidence_only"] = all(counts.get(key) == 0 for key in ("cache_reuses", "retained_proofs", "old_output_reparses"))
            report["validation_expectations_met"] = (report.get("canonical_expectations_met") is True
                and report.get("source_stable") is True and report.get("toolchain_stable") is True
                and report["inputs_unchanged"] and report["fresh_evidence_only"] and "error" not in report)
        except Exception as exc:
            report["finalization_error"] = {"type": type(exc).__name__, "message": str(exc)}
            report["validation_expectations_met"] = False
        report["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
        _write_json(output / "report.json", report)
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requirement", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="a new directory; existing paths are refused")
    parser.add_argument("--expect-security", choices=("verified", "falsified"), default="verified")
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args(argv)
    try:
        report = run_case(args.requirement, args.plan, args.output,
                          expect_security=args.expect_security, timeout=args.timeout)
    except (OSError, ValueError) as exc:
        print(f"validation error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"output": report["output"], "validation_expectations_met": report["validation_expectations_met"],
                      "accepted": report["accepted"], "proof_execution_counts": report["proof_execution_counts"]}))
    return 0 if report["validation_expectations_met"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
