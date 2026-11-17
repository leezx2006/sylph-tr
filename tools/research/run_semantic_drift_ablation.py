"""Run the deterministic semantic-drift pilot and emit a reproducible report."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import uuid

from sylph_tr.adequacy.extended import semantic_drift_extended_cases
from sylph_tr.adequacy.legacy import assess_semantic_adequacy
from sylph_tr.adequacy.pilot import semantic_drift_pilot_cases
from sylph_tr.adequacy.research import generate_semantic_mutants
from sylph_tr.generation import compile_protocol_dsl, protocol_dsl_hash, validate_protocol_dsl


ROOT = Path(__file__).resolve().parents[2]
VM_IDENTITY = ROOT / ".vm_tamarin_ed25519"
VM_REMOTE = "leezx@127.0.0.1"
VM_PORT = "2222"
VM_TAMARIN = "/home/leezx/.local/opt/tamarin-1.12.0/tamarin-prover"
LEMMA_RESULT = re.compile(
    r"(?m)^\s*([A-Za-z][A-Za-z0-9_]*)\s+.*?:\s*(verified|falsified)\b"
)


def _wilson(successes: int, total: int, z: float = 1.959963984540054) -> list[float]:
    if total <= 0:
        return [0.0, 0.0]
    proportion = successes / total
    denominator = 1.0 + z * z / total
    center = (proportion + z * z / (2.0 * total)) / denominator
    margin = z * math.sqrt(proportion * (1.0 - proportion) / total + z * z / (4.0 * total * total)) / denominator
    return [max(0.0, center - margin), min(1.0, center + margin)]


def _evaluate(label: str, dsl: dict[str, Any], contract: dict[str, Any]) -> dict[str, Any]:
    validation = validate_protocol_dsl(dsl)
    compiled = None
    compile_error = None
    if validation["passed"]:
        try:
            compiled = compile_protocol_dsl(dsl)
        except Exception as exc:  # report the exact experimental failure
            compile_error = f"{type(exc).__name__}: {exc}"
    certificate = assess_semantic_adequacy(dsl, contract)
    return {
        "label": label,
        "protocol_dsl_sha256": protocol_dsl_hash(dsl),
        "dsl_gate_passed": validation["passed"],
        "dsl_violation_codes": [row["code"] for row in validation["violations"]],
        "compile_passed": compiled is not None,
        "compile_error": compile_error,
        "model_sha256": None if compiled is None else compiled["model_sha256"],
        "_model_spthy": None if compiled is None else compiled["model_spthy"],
        "adequacy_passed": certificate["adequacy_passed"],
        "failed_obligation_ids": certificate["failed_obligation_ids"],
        "certificate_sha256": certificate["certificate_sha256"],
    }


def _completed(command: list[str], timeout: int) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        command,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def _verify_in_vm(rows: list[dict[str, Any]], timeout: int) -> dict[str, Any]:
    if not VM_IDENTITY.is_file():
        raise RuntimeError(f"VM identity is missing: {VM_IDENTITY}")
    task_id = "semantic-drift-" + uuid.uuid4().hex[:12]
    if not re.fullmatch(r"semantic-drift-[0-9a-f]{12}", task_id):
        raise RuntimeError("unsafe VM task id")
    remote_dir = f"/home/leezx/.local/state/sylph-tr/{task_id}"
    common = [
        "-i", str(VM_IDENTITY), "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
    ]
    setup = _completed(
        ["ssh", *common, "-p", VM_PORT, VM_REMOTE, f"mkdir -p -- {remote_dir} && {VM_TAMARIN} --version | head -n 1"],
        timeout,
    )
    if setup.returncode:
        raise RuntimeError(setup.stderr.decode("utf-8", errors="replace"))
    version = setup.stdout.decode("utf-8", errors="replace").splitlines()[0]

    pending = [(index, row) for index, row in enumerate(rows) if isinstance(row.get("_model_spthy"), str)]
    with tempfile.TemporaryDirectory(prefix="sylph-tr-semantic-drift-") as directory:
        workdir = Path(directory)
        files: list[Path] = []
        for index, row in pending:
            path = workdir / f"candidate-{index:03d}.spthy"
            path.write_text(str(row["_model_spthy"]), encoding="utf-8", newline="\n")
            files.append(path)
        copied = _completed(
            ["scp", *common, "-P", VM_PORT, *[str(path) for path in files], f"{VM_REMOTE}:{remote_dir}/"],
            timeout,
        )
        if copied.returncode:
            raise RuntimeError(copied.stderr.decode("utf-8", errors="replace"))

        def verify(path: Path) -> subprocess.CompletedProcess[bytes]:
            return _completed(
                [
                    "ssh", *common, "-p", VM_PORT, VM_REMOTE,
                    f"timeout {timeout}s {VM_TAMARIN} {remote_dir}/{path.name} --quit-on-warning --prove",
                ],
                timeout + 15,
            )

        try:
            with ThreadPoolExecutor(max_workers=4) as executor:
                completed = list(executor.map(verify, files))
        finally:
            _completed(["ssh", *common, "-p", VM_PORT, VM_REMOTE, f"rm -r -- {remote_dir}"], timeout)

    for (index, row), result in zip(pending, completed, strict=True):
        stdout = result.stdout.decode("utf-8", errors="replace")
        stderr = result.stderr.decode("utf-8", errors="replace")
        combined = stdout + "\n" + stderr
        lemmas = {name: verdict.lower() for name, verdict in LEMMA_RESULT.findall(combined)}
        all_verified = bool(lemmas) and all(verdict == "verified" for verdict in lemmas.values())
        timed_out = result.returncode == 124 or "timed out" in combined.lower()
        rows[index].update(
            {
                "tamarin_status": "timeout" if timed_out else "analyzed" if lemmas else "error",
                "tamarin_return_code": result.returncode,
                "tamarin_lemma_results": lemmas,
                "tamarin_all_lemmas_verified": all_verified,
                "verified_but_inadequate": bool(all_verified and not row["adequacy_passed"]),
                "tamarin_output_sha256": hashlib.sha256(combined.encode("utf-8")).hexdigest(),
                "tamarin_diagnostic_tail": "\n".join(combined.splitlines()[-12:]),
            }
        )
    return {"environment": "Oracle VirtualBox VM Linux", "version": version, "binary": VM_TAMARIN}


def run(*, use_vm: bool = False, timeout: int = 90, suite: str = "pilot") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    cases = semantic_drift_extended_cases() if suite == "extended" else semantic_drift_pilot_cases()
    for case in cases:
        contract = case["requirement_contract"]
        gold = _evaluate("gold", case["protocol_dsl"], contract)
        rows.append({"case_id": case["case_id"], "family": case["family"], "split": case["split"], "mutation": None, **gold})
        for mutant in generate_semantic_mutants(case["protocol_dsl"], case["mutations"]):
            evaluation = _evaluate(mutant["mutation_id"], mutant["protocol_dsl"], contract)
            rows.append(
                {
                    "case_id": case["case_id"],
                    "family": case["family"],
                    "split": case["split"],
                    "mutation": {
                        "mutation_id": mutant["mutation_id"],
                        "operator": mutant["operator"],
                        "semantic_target": mutant["semantic_target"],
                        "changed_paths": mutant["changed_paths"],
                        "correlation_group": next(
                            (
                                spec.get("correlation_group")
                                for spec in case["mutations"]
                                if str(spec.get("id") or spec.get("operator")) == mutant["mutation_id"]
                            ),
                            None,
                        ),
                    },
                    **evaluation,
                }
            )
    for row in rows:
        row.update(
            {
                "tamarin_status": "not_run",
                "tamarin_return_code": None,
                "tamarin_lemma_results": {},
                "tamarin_all_lemmas_verified": False,
                "verified_but_inadequate": False,
            }
        )
    verifier = _verify_in_vm(rows, timeout) if use_vm else None
    for row in rows:
        row.pop("_model_spthy", None)
    gold = [row for row in rows if row["mutation"] is None]
    mutants = [row for row in rows if row["mutation"] is not None]
    static_survivors = [row for row in mutants if row["dsl_gate_passed"] and row["compile_passed"]]
    killed = [row for row in mutants if not row["adequacy_passed"]]
    by_operator: dict[str, dict[str, Any]] = {}
    for operator in sorted({str(row["mutation"]["operator"]) for row in mutants}):
        selected = [row for row in mutants if row["mutation"]["operator"] == operator]
        selected_survivors = [row for row in selected if row["dsl_gate_passed"] and row["compile_passed"]]
        verified_wrong = sum(row["verified_but_inadequate"] for row in selected_survivors)
        by_operator[operator] = {
            "mutants": len(selected),
            "static_survivors": len(selected_survivors),
            "adequacy_killed": sum(not row["adequacy_passed"] for row in selected),
            "verified_but_inadequate": verified_wrong,
            "verified_but_inadequate_rate_among_survivors": (
                verified_wrong / len(selected_survivors) if selected_survivors else None
            ),
        }
    verified_wrong_survivors = sum(row["verified_but_inadequate"] for row in static_survivors)
    report = {
        "schema_version": "1.0",
        "experiment_id": "semantic-drift-extended-v2" if suite == "extended" else "semantic-drift-pilot-v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scope": (
            "development-only extended protocol-family suite; no frozen test claims"
            if suite == "extended"
            else "development-only operator pilot; no frozen test claims"
        ),
        "conditions": ["typed_dsl_gate", "deterministic_compiler", "tamarin" if use_vm else "tamarin_not_run", "independent_requirement_contract"],
        "verifier": verifier,
        "summary": {
            "gold_cases": len(gold),
            "gold_adequacy_pass_rate": sum(row["adequacy_passed"] for row in gold) / len(gold),
            "mutants": len(mutants),
            "typed_dsl_survivors": len(static_survivors),
            "typed_dsl_survival_rate": len(static_survivors) / len(mutants),
            "adequacy_killed": len(killed),
            "adequacy_mutation_score": len(killed) / len(mutants),
            "gold_false_positive_rate": sum(not row["adequacy_passed"] for row in gold) / len(gold),
            "tamarin_verified_gold": sum(row["tamarin_all_lemmas_verified"] for row in gold),
            "tamarin_verified_mutants": sum(row["tamarin_all_lemmas_verified"] for row in mutants),
            "verified_but_inadequate": sum(row["verified_but_inadequate"] for row in mutants),
            "verified_but_inadequate_rate": sum(row["verified_but_inadequate"] for row in mutants) / len(mutants),
            "verified_but_inadequate_among_static_survivors": (
                verified_wrong_survivors / len(static_survivors)
                if static_survivors
                else 0.0
            ),
            "verified_but_inadequate_wilson_95": _wilson(
                verified_wrong_survivors, len(static_survivors)
            ),
        },
        "by_operator": by_operator,
        "rows": rows,
    }
    semantic_projection = {
        "experiment_id": report["experiment_id"],
        "conditions": report["conditions"],
        "summary": report["summary"],
        "by_operator": report["by_operator"],
        "rows": [
            {
                key: row.get(key)
                for key in (
                    "case_id", "family", "split", "mutation", "protocol_dsl_sha256",
                    "dsl_gate_passed", "dsl_violation_codes", "compile_passed",
                    "model_sha256", "adequacy_passed", "failed_obligation_ids",
                    "tamarin_status", "tamarin_return_code", "tamarin_lemma_results",
                    "tamarin_all_lemmas_verified", "verified_but_inadequate",
                )
            }
            for row in rows
        ],
    }
    report["semantic_result_sha256"] = hashlib.sha256(
        json.dumps(semantic_projection, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--vm", action="store_true", help="run real Tamarin in the configured VirtualBox VM")
    parser.add_argument("--timeout-seconds", type=int, default=90)
    parser.add_argument("--suite", choices=("pilot", "extended"), default="pilot")
    args = parser.parse_args()
    report = run(use_vm=args.vm, timeout=args.timeout_seconds, suite=args.suite)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
