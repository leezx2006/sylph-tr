#!/usr/bin/env python3
"""Differentially validate NativeFragment-v1 against a real Tamarin binary.

Every discovered theory is retained.  All files receive parse and bounded
wellformedness/precomputation checks.  Observer-supported, wellformed files
also receive a bounded proof attempt.  Timeouts and failures are first-class
outcomes and full stdout/stderr are gzip-compressed and hash-bound.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.adequacy.native_frontend import observe_native_fragment  # noqa: E402
from sylph_tr.adequacy.native_ir import canonical_hash  # noqa: E402
from sylph_tr.adequacy.tamarin_attestation import build_tamarin_frontend_attestation  # noqa: E402
from sylph_tr.adequacy.core.canonical_ir import build_canonical_observation  # noqa: E402


SCHEMA_VERSION = "sylph-tr.native-tamarin-differential/1.0"
SUMMARY_RE = re.compile(r"(?m)^\s*([A-Za-z][A-Za-z0-9_]*)\s+\((exists-trace|all-traces)\):\s+([A-Za-z_-]+)\b")


def _discover() -> list[Path]:
    completed = subprocess.run(
        ["rg", "--files", "-g", "*.spthy"], cwd=ROOT, text=True,
        encoding="utf-8", capture_output=True, check=True,
    )
    return [ROOT / line for line in completed.stdout.splitlines() if line.strip()]


def _category(path: Path) -> str:
    value = path.relative_to(ROOT).as_posix()
    if "paper-a-native-adequacy-pilot-v1" in value:
        return "paper_a_frozen_pilot"
    if value.startswith("third_party/tamarin-book/"):
        return "tamarin_book"
    if value.startswith("benchmark/reproduction/tamarin/claude_generation/"):
        return "llm_claude_generation"
    if value.startswith("benchmarks/sylph_tr_legacy/"):
        return "sylph_tr_legacy"
    if value.startswith("artifacts/research/"):
        return "research_artifacts"
    return "other"


def _kill_tree(process: subprocess.Popen[str]) -> None:
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )
    else:
        process.kill()


def _run(command: list[str], timeout: float) -> dict[str, Any]:
    started = time.perf_counter()
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    process = subprocess.Popen(
        command, cwd=ROOT, text=True, encoding="utf-8", errors="replace",
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=flags,
    )
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tree(process)
        stdout, stderr = process.communicate()
    duration = time.perf_counter() - started
    combined = stdout + "\n" + stderr
    if timed_out:
        outcome = "timeout"
    elif process.returncode == 0:
        outcome = "pass"
    else:
        outcome = "fail"
    summaries = [
        {"lemma": match.group(1), "trace_quantifier": match.group(2), "status": match.group(3).lower()}
        for match in SUMMARY_RE.finditer(combined)
    ]
    return {
        "outcome": outcome,
        "return_code": process.returncode,
        "timed_out": timed_out,
        "duration_seconds": duration,
        "command": command,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
        "lemma_summaries": summaries,
    }


def _write_transcript(output: Path, row_id: str, stage: str, result: dict[str, Any]) -> dict[str, Any]:
    relative = Path("transcripts") / row_id / f"{stage}.txt.gz"
    target = output / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = (
        "COMMAND\n" + json.dumps(result["command"], ensure_ascii=False) +
        "\n\nSTDOUT\n" + result["stdout"] + "\n\nSTDERR\n" + result["stderr"]
    ).encode("utf-8")
    with target.open("wb") as raw_handle:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_handle, mtime=0) as handle:
            handle.write(payload)
    return {
        "path": relative.as_posix(),
        "uncompressed_bytes": len(payload),
        "uncompressed_sha256": hashlib.sha256(payload).hexdigest(),
        "gzip_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
    }


def _public_stage(result: dict[str, Any], transcript: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value for key, value in result.items() if key not in {"stdout", "stderr"}
    } | {"transcript": transcript}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tamarin", default=str(ROOT / "tools/environment/tamarin-wsl.cmd"))
    parser.add_argument("--output", default="artifacts/research/native-fragment-v1-tamarin-differential")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--parse-timeout", type=float, default=25.0)
    parser.add_argument("--wellformed-timeout", type=float, default=45.0)
    parser.add_argument("--proof-timeout", type=float, default=60.0)
    parser.add_argument("--proof-bound", type=int, default=2)
    parser.add_argument("--tamarin-executable-sha256", required=True)
    args = parser.parse_args()
    tamarin = str(Path(args.tamarin).resolve())
    if not re.fullmatch(r"[0-9a-f]{64}", args.tamarin_executable_sha256):
        raise SystemExit("--tamarin-executable-sha256 must bind the actual Linux Tamarin binary")
    output = ROOT / args.output
    output.mkdir(parents=True, exist_ok=True)

    version = _run([tamarin, "--version"], 20)
    if version["outcome"] != "pass":
        raise SystemExit("real Tamarin version check failed")
    version_text = version["stdout"] + "\n" + version["stderr"]
    version_match = re.search(r"tamarin-prover\s+([^,\r\n]+)|Tamarin version\s+([^\r\n]+)", version_text)
    files = _discover()
    seeds: list[dict[str, Any]] = []
    for index, path in enumerate(files):
        raw = path.read_bytes()
        try:
            source = raw.decode("utf-8")
            observation = observe_native_fragment(source)
            observer_status = observation["status"]
            observer_supported = bool(observation["supported"])
            unknown_codes = sorted({str(row.get("code")) for row in observation["diagnostics"] if row.get("category") in {"unknown", "missing"}})
            observation_sha256 = observation["observation_sha256"]
        except UnicodeDecodeError:
            observer_status = "unknown"
            observer_supported = False
            unknown_codes = ["native.include_encoding"]
            observation_sha256 = None
        seeds.append(
            {
                "index": index,
                "row_id": f"{index:03d}-{hashlib.sha256(raw).hexdigest()[:12]}",
                "path": path.relative_to(ROOT).as_posix(),
                "absolute_path": str(path.resolve()),
                "category": _category(path),
                "source_sha256": hashlib.sha256(raw).hexdigest(),
                "observer_status": observer_status,
                "observer_supported": observer_supported,
                "observer_unknown_codes": unknown_codes,
                "observation_sha256": observation_sha256,
            }
        )

    def validate(seed: dict[str, Any]) -> dict[str, Any]:
        path = seed["absolute_path"]
        stages: dict[str, Any] = {}
        parse = _run([tamarin, path, "--parse-only"], args.parse_timeout)
        stages["parse"] = _public_stage(parse, _write_transcript(output, seed["row_id"], "parse", parse))
        if parse["outcome"] == "pass":
            wellformed = _run(
                [tamarin, path, "--quit-on-warning", "--precompute-only", f"--bound={args.proof_bound}"],
                args.wellformed_timeout,
            )
            stages["wellformed"] = _public_stage(wellformed, _write_transcript(output, seed["row_id"], "wellformed", wellformed))
        else:
            wellformed = None
            stages["wellformed"] = {"outcome": "not_run_parse_failed"}
        if seed["observer_supported"] and wellformed is not None and wellformed["outcome"] == "pass":
            proof = _run(
                [tamarin, path, "--quit-on-warning", "--prove", f"--bound={args.proof_bound}"],
                args.proof_timeout,
            )
            stages["bounded_proof"] = _public_stage(proof, _write_transcript(output, seed["row_id"], "bounded-proof", proof))
        else:
            stages["bounded_proof"] = {"outcome": "not_run_not_supported_or_wellformed"}
        row = {key: value for key, value in seed.items() if key != "absolute_path"}
        row["stages"] = stages
        row["tamarin_parse_accepted"] = stages["parse"]["outcome"] == "pass"
        row["tamarin_wellformed_accepted"] = stages["wellformed"]["outcome"] == "pass"
        row["structural_overapproximation"] = bool(seed["observer_supported"] and not row["tamarin_wellformed_accepted"])
        row["pre_attestation_false_supported"] = row["structural_overapproximation"]
        row["certification_supported"] = bool(seed["observer_supported"] and row["tamarin_wellformed_accepted"])
        row["coverage_loss"] = bool(not seed["observer_supported"] and row["tamarin_wellformed_accepted"])
        if row["certification_supported"]:
            source = Path(seed["absolute_path"]).read_text(encoding="utf-8")
            row["tamarin_frontend_attestation"] = build_tamarin_frontend_attestation(
                source=source,
                tamarin_version=(version_match.group(1) or version_match.group(2)) if version_match else "unknown",
                executable_sha256=args.tamarin_executable_sha256,
                parse_stage=stages["parse"],
                wellformed_stage=stages["wellformed"],
                environment={
                    "adapter": tamarin,
                    "maude_compatibility": "3.2 reported unsupported by Tamarin 1.12.0",
                },
            )
        else:
            row["tamarin_frontend_attestation"] = None
        source = Path(seed["absolute_path"]).read_text(encoding="utf-8")
        canonical = build_canonical_observation(
            source=source,
            tamarin_attestation=row["tamarin_frontend_attestation"],
        )
        row["canonical_supported_f"] = bool(canonical["supported_f"])
        row["canonical_observation_sha256"] = canonical["canonical_observation_sha256"]
        row["false_supported"] = bool(
            row["canonical_supported_f"] and not row["tamarin_wellformed_accepted"]
        )
        row["row_sha256"] = canonical_hash(row)
        return row

    rows: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        future_map = {pool.submit(validate, seed): seed for seed in seeds}
        for future in as_completed(future_map):
            rows.append(future.result())
    rows.sort(key=lambda row: row["index"])

    matrix = Counter(
        ("supported" if row["observer_supported"] else "unknown", "accepted" if row["tamarin_wellformed_accepted"] else row["stages"]["wellformed"]["outcome"])
        for row in rows
    )
    unknown_classification: dict[str, Counter[str]] = defaultdict(Counter)
    for row in rows:
        if row["observer_supported"]:
            continue
        downstream = "tamarin_accepted_coverage_loss" if row["tamarin_wellformed_accepted"] else "tamarin_rejected_or_timeout"
        for code in row["observer_unknown_codes"] or ["native.unknown_without_code"]:
            unknown_classification[code][downstream] += 1
    structural_overapproximation = [row["path"] for row in rows if row["structural_overapproximation"]]
    false_supported = [row["path"] for row in rows if row["false_supported"]]
    coverage_loss = [row["path"] for row in rows if row["coverage_loss"]]
    intentional_boundary_codes = {
        "equations.custom_unregistered",
        "equations.unknown_builtin",
        "native.include_context_missing",
        "native.unsupported_top_level",
    }
    unknown_audit = Counter()
    for row in rows:
        if row["observer_supported"]:
            continue
        if not row["tamarin_wellformed_accepted"]:
            classification = "source_rejected_timeout_or_incomplete_environment"
        elif intentional_boundary_codes & set(row["observer_unknown_codes"]):
            classification = "intentional_tcb_boundary"
        else:
            classification = "safe_extension_candidate"
        row["unknown_audit_class"] = classification
        unknown_audit[classification] += 1
    for row in rows:
        row.pop("row_sha256", None)
        row["row_sha256"] = canonical_hash(row)
    report = {
        "schema_version": SCHEMA_VERSION,
        "fragment_id": "NativeFragment-v1",
        "tamarin": {
            "adapter": tamarin,
            "version": version_match.group(1) or version_match.group(2) if version_match else None,
            "version_stdout_sha256": version["stdout_sha256"],
            "version_stderr_sha256": version["stderr_sha256"],
            "executable_sha256": args.tamarin_executable_sha256,
            "known_environment_warning": "Maude 3.2 is accepted by the binary but reported as unsupported by Tamarin 1.12.0",
        },
        "configuration": {
            "workers": args.workers,
            "parse_timeout": args.parse_timeout,
            "wellformed_timeout": args.wellformed_timeout,
            "proof_timeout": args.proof_timeout,
            "proof_bound": args.proof_bound,
            "no_file_filtering": True,
        },
        "total": len(rows),
        "observer_supported": sum(row["observer_supported"] for row in rows),
        "observer_unknown": sum(not row["observer_supported"] for row in rows),
        "certification_supported": sum(row["certification_supported"] for row in rows),
        "tamarin_parse_accepted": sum(row["tamarin_parse_accepted"] for row in rows),
        "tamarin_wellformed_accepted": sum(row["tamarin_wellformed_accepted"] for row in rows),
        "false_supported_count": len(false_supported),
        "false_supported_paths": false_supported,
        "pre_attestation_false_supported_count": len(structural_overapproximation),
        "pre_attestation_false_supported_paths": structural_overapproximation,
        "structural_overapproximation_count": len(structural_overapproximation),
        "structural_overapproximation_paths": structural_overapproximation,
        "coverage_loss_count": len(coverage_loss),
        "coverage_loss_paths": coverage_loss,
        "matrix": {f"{left}__{right}": count for (left, right), count in sorted(matrix.items())},
        "unknown_classification": {code: dict(counts) for code, counts in sorted(unknown_classification.items())},
        "unknown_audit": dict(sorted(unknown_audit.items())),
        "rows": rows,
        "claim_boundary": {
            "parse_and_wellformed_agreement": "empirical differential validation, not a proof of parser semantics",
            "structural_observer": "may over-accept and is never certification-eligible without real Tamarin attestation",
            "canonical_supported_f": "conjunction of structural support, witness integrity, and a source-bound passing Tamarin front-end attestation",
            "false_supported_metric": "canonical_supported_f and not tamarin_wellformed_accepted; pre-attestation over-acceptance is reported separately and never relabeled as zero",
            "bounded_proof": "depth-bounded evidence only; timeout or incomplete proof is not a counterexample",
            "acceptance": "this runner does not issue requirement-adequacy PASS without an independent contract",
        },
    }
    report["report_sha256"] = canonical_hash(report)
    (output / "differential-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    fields = ["path", "category", "source_sha256", "observer_status", "observer_supported", "observer_unknown_codes", "tamarin_parse_accepted", "tamarin_wellformed_accepted", "structural_overapproximation", "certification_supported", "false_supported", "coverage_loss", "row_sha256"]
    with (output / "differential-rows.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: json.dumps(row.get(key), ensure_ascii=False) if isinstance(row.get(key), (list, dict)) else row.get(key) for key in fields})
    lines = [
        "# NativeFragment-v1 vs real Tamarin",
        "",
        f"Report hash: `{report['report_sha256']}`",
        "",
        f"- Total retained theories: {report['total']}",
        f"- Observer supported: {report['observer_supported']}",
        f"- Observer UNKNOWN: {report['observer_unknown']}",
        f"- Tamarin parse accepted: {report['tamarin_parse_accepted']}",
        f"- Tamarin wellformed/precompute accepted: {report['tamarin_wellformed_accepted']}",
        f"- Structurally supported before Tamarin but rejected/timeout: {report['structural_overapproximation_count']}",
        f"- Certification-supported after mandatory Tamarin attestation: {report['certification_supported']}",
        f"- Dangerous false-supported after attestation: {report['false_supported_count']}",
        f"- Conservative coverage losses: {report['coverage_loss_count']}",
        "",
        "The structural front-end is an over-approximate candidate extractor, not an acceptance oracle. A source-bound Tamarin parse/wellformedness attestation is mandatory. Structural over-approximations and coverage losses remain visible.",
        "",
        "## Matrix",
        "",
        "| Cell | Count |",
        "|---|---:|",
        *[f"| `{key}` | {value} |" for key, value in report["matrix"].items()],
        "",
        "## Boundary",
        "",
        "This experiment establishes empirical agreement on the frozen corpus. It does not prove unrestricted parser or Tamarin semantic equivalence.",
        "",
    ]
    (output / "differential-report.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("total", "observer_supported", "observer_unknown", "certification_supported", "tamarin_parse_accepted", "tamarin_wellformed_accepted", "structural_overapproximation_count", "false_supported_count", "coverage_loss_count", "report_sha256")}, ensure_ascii=False))
    return 0 if not false_supported else 2


if __name__ == "__main__":
    raise SystemExit(main())
