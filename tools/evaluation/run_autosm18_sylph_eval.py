#!/usr/bin/env python3
"""Evaluate Sylph-TR on the pinned 18-task AutoSM benchmark.

All official descriptions are prompt-visible.  Official reference models are
used only by the host to derive a visible action interface, calibrate Tamarin
compatibility, and replay hidden restrictions/lemmas after generation.  The
reference rule source is never supplied to the model.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider  # noqa: E402
from sylph_tr.benchmark.semantic import parse_semantic_model  # noqa: E402
from sylph_tr.benchmark.security_benchmark import canonical_sha256, file_sha256  # noqa: E402
from sylph_tr.verification.proofs import ProofConfig, run_proof  # noqa: E402


UPSTREAM_COMMIT = "c0fd24320cbadea32e97012436395921a67f0516"
CASES = {
    "example": ("Example.txt", "Example-R.spthy"),
    "toy": ("Toy.txt", "Toy-R.spthy"),
    "nspk": ("NSPK.txt", "NSPK-R.spthy"),
    "nssk": ("NSSK.txt", "NSSK-R.spthy"),
    "sigfox": ("sigfox.txt", "sigfox-R.spthy"),
    "lake": ("LAK06.txt", "LAK06-R.spthy"),
    "naxos": ("Naxos.txt", "Naxos-R.spthy"),
    "x509_1": ("CCITT-X509-1.txt", "CCITT-X509-R.spthy"),
    "ssh": ("SSH.txt", "SSH-R.spthy"),
    "edhoc": ("EDHOC.txt", "EDHOC-R.spthy"),
    "kemtls": ("KEMTLS.txt", "KEMTLS-R.spthy"),
    "yahalom": ("Yahalom.txt", "Yahalom-R.spthy"),
    "kao_chow": ("Kao-Chow v1.txt", "Kao-Chow-R.spthy"),
    "splice_as": ("SPLICE.txt", "SPLICE-R.spthy"),
    "otway_rees": ("Otway-Rees.txt", "Otway-Rees-R.spthy"),
    "woo_lam": ("Woo-Lam.txt", "Woo-Lam-R.spthy"),
    "denning_sacco": ("Denning-Sacco.txt", "Denning-Sacco-R.spthy"),
    "stubblebine": ("Neuman-Stubblebine.txt", "Neuman-Stubblebine-R.spthy"),
}
SCHEMA_VERSION = "sylph-tr.autosm18-evaluation/1.0"
FINAL_END = re.compile(r"(?im)^\s*end\s*$")
DECLARATION = re.compile(r"(?im)^\s*(lemma|restriction)\s+([A-Za-z][A-Za-z0-9_]*)")
TOP_LEVEL = re.compile(r"(?im)^\s*(?:rule|lemma|restriction|end)\b")
COMMENT_BLOCK = re.compile(r"(?s)/\*.*?\*/")
LINE_COMMENT = re.compile(r"(?m)//.*$")
FUNCTION_SIGNATURE = re.compile(r"\b([A-Za-z][A-Za-z0-9_]*)\s*/\s*([0-9]+)\b")
OUTPUT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["model_spthy", "rationale"],
    "properties": {
        "model_spthy": {"type": "string", "minLength": 1, "maxLength": 100000},
        "rationale": {"type": "string", "minLength": 1, "maxLength": 8000},
    },
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def strip_comments(source: str) -> str:
    return LINE_COMMENT.sub("", COMMENT_BLOCK.sub("", source))


def top_level_blocks(source: str) -> list[dict[str, str]]:
    markers = list(TOP_LEVEL.finditer(source))
    rows = []
    for index, marker in enumerate(markers):
        declaration = DECLARATION.match(source, marker.start())
        if declaration is None:
            continue
        end = markers[index + 1].start() if index + 1 < len(markers) else len(source)
        block = source[marker.start() : end].strip()
        rows.append({"kind": declaration.group(1).lower(), "name": declaration.group(2), "source": block})
    return rows


def lemma_contract(
    reference_source: str,
    scored_names: set[str] | None = None,
) -> tuple[list[dict[str, str]], str]:
    blocks = top_level_blocks(reference_source)
    lemmas = []
    for row in blocks:
        if row["kind"] != "lemma":
            continue
        if scored_names is not None and row["name"] not in scored_names:
            continue
        quantifier = "exists-trace" if re.search(r"\bexists-trace\b", row["source"]) else "all-traces"
        lemmas.append({"name": row["name"], "trace_quantifier": quantifier})
    selected = [
        row
        for row in blocks
        if row["kind"] == "restriction"
        or (row["kind"] == "lemma" and (scored_names is None or row["name"] in scored_names))
    ]
    oracle_source = "\n\n".join(row["source"] for row in selected) + ("\n" if selected else "")
    return lemmas, oracle_source


def official_expected_verdicts(summary_source: str) -> dict[str, dict[str, str]]:
    """Parse the pinned artifact's reference-model summary into fixed oracles."""
    results: dict[str, dict[str, str]] = {}
    chunks = re.split(r"(?im)^\s*summary of summaries:\s*$", summary_source)
    for chunk in chunks:
        model = re.search(r"(?im)^\s*analyzed:\s*([^\r\n]+-R\.spthy)\s*$", chunk)
        if model is None:
            continue
        filename = Path(model.group(1).strip()).name
        statuses = results.setdefault(filename, {})
        for match in re.finditer(
            r"(?im)^\s*([A-Za-z][A-Za-z0-9_]*)\s+\((?:all-traces|exists-trace)\)\s*:\s*(verified|falsified)\b",
            chunk,
        ):
            statuses[match.group(1)] = match.group(2).lower()
    return results


def action_interface(source: str) -> list[dict[str, Any]]:
    model = parse_semantic_model([source])
    signatures = sorted({(fact.name, len(fact.arguments)) for rule in model.rules for fact in rule.actions})
    return [{"name": name, "arity": arity} for name, arity in signatures]


def emitted_interface(source: str) -> set[tuple[str, int]]:
    try:
        return {(row["name"], row["arity"]) for row in action_interface(source)}
    except Exception:
        return set()


def coarse_profile(source: str) -> dict[str, Any]:
    cleaned = strip_comments(source)
    try:
        model = parse_semantic_model([source])
        builtins = sorted(model.builtins)
    except Exception:
        builtins = []
    return {
        "builtins": builtins,
        "functions": sorted(
            {f"{match.group(1)}/{match.group(2)}" for match in FUNCTION_SIGNATURE.finditer(cleaned)}
        ),
        "rule_count": len(re.findall(r"(?im)^\s*rule\s+", cleaned)),
        "input_occurrences": len(re.findall(r"\bIn\s*\(", cleaned)),
        "output_occurrences": len(re.findall(r"\bOut\s*\(", cleaned)),
        "fresh_occurrences": len(re.findall(r"\bFr\s*\(", cleaned)),
    }


def fidelity_gate(candidate: str, reference: str, required: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    observed = emitted_interface(candidate)
    missing = [dict(row) for row in required if (str(row["name"]), int(row["arity"])) not in observed]
    actual, expected = coarse_profile(candidate), coarse_profile(reference)

    def floor_half(value: int) -> int:
        return max(1, math.ceil(value / 2)) if value else 0

    checks = {
        "required_action_interface_covered": not missing,
        "reference_builtins_covered": set(expected["builtins"]) <= set(actual["builtins"]),
        "reference_functions_covered": set(expected["functions"]) <= set(actual["functions"]),
        "rule_count_lower_bound": actual["rule_count"] >= floor_half(expected["rule_count"]),
        "input_flow_lower_bound": actual["input_occurrences"] >= floor_half(expected["input_occurrences"]),
        "output_flow_lower_bound": actual["output_occurrences"] >= floor_half(expected["output_occurrences"]),
        "freshness_lower_bound": actual["fresh_occurrences"] >= floor_half(expected["fresh_occurrences"]),
    }
    return {
        "schema_version": "sylph-tr.autosm18-coarse-fidelity/1.0",
        "passed": all(checks.values()),
        "checks": checks,
        "missing_action_signatures": missing,
        "candidate_profile": actual,
        "hidden_reference_profile": expected,
        "claim_boundary": "Finite structural anti-vacuity gate; not natural-language semantic equivalence.",
    }


def inject_oracle(candidate: str, oracle_source: str) -> str:
    matches = list(FINAL_END.finditer(candidate))
    if not matches:
        raise ValueError("candidate has no final end marker")
    marker = matches[-1]
    return candidate[: marker.start()].rstrip() + "\n\n" + oracle_source.strip() + "\n\nend\n"


def static_check(path: Path, tamarin: str, timeout: float) -> dict[str, Any]:
    command = [tamarin, path.name, "--quit-on-warning"]
    popen_kwargs: dict[str, Any] = {
        "cwd": path.parent,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True
    process = subprocess.Popen(command, **popen_kwargs)
    try:
        stdout, stderr = process.communicate(timeout=timeout)
        return {
            "passed": process.returncode == 0,
            "return_code": process.returncode,
            "timed_out": False,
            "command": command,
            "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr.encode()).hexdigest(),
            "stdout_tail": "\n".join(stdout.splitlines()[-30:]),
            "stderr_tail": "\n".join(stderr.splitlines()[-30:]),
        }
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                capture_output=True,
                check=False,
                timeout=10,
            )
        else:
            os.killpg(process.pid, signal.SIGKILL)
        try:
            stdout, stderr = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate()
        return {
            "passed": False,
            "return_code": None,
            "timed_out": True,
            "command": command,
            "stdout_tail": (stdout or "")[-4000:],
            "stderr_tail": (stderr or "")[-4000:],
        }


def proof_record(result: Any) -> dict[str, Any]:
    row = asdict(result)
    stdout, stderr = row.pop("stdout"), row.pop("stderr")
    row.update(
        {
            "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr.encode()).hexdigest(),
            "stdout_tail": "\n".join(stdout.splitlines()[-25:]),
            "stderr_tail": "\n".join(stderr.splitlines()[-25:]),
        }
    )
    return row


def run_lemmas(path: Path, lemmas: Sequence[Mapping[str, str]], tamarin: str, timeout: float) -> list[dict[str, Any]]:
    config = ProofConfig(tamarin=tamarin, timeout_seconds=timeout)
    return [proof_record(run_proof(path, row["name"], row["trace_quantifier"], config)) for row in lemmas]


def calibration_record(
    case_id: str,
    description_path: Path,
    reference_path: Path,
    tamarin: str,
    timeout: float,
    official_expected: Mapping[str, str],
) -> dict[str, Any]:
    source = reference_path.read_text(encoding="utf-8")
    source_lemmas, _ = lemma_contract(source)
    scored_names = set(official_expected)
    lemmas, oracle_source = lemma_contract(source, scored_names)
    static = static_check(reference_path, tamarin, timeout)
    proofs = run_lemmas(reference_path, lemmas, tamarin, timeout) if lemmas else []
    body = {
        "schema_version": SCHEMA_VERSION,
        "case_id": case_id,
        "description_file": description_path.name,
        "description_sha256": file_sha256(description_path),
        "reference_file": reference_path.name,
        "reference_sha256": file_sha256(reference_path),
        "action_interface": action_interface(source),
        "lemma_contract": source_lemmas,
        "scored_lemma_contract": lemmas,
        "unscored_source_lemmas": [row for row in source_lemmas if row["name"] not in scored_names],
        "oracle_source_sha256": hashlib.sha256(oracle_source.encode()).hexdigest(),
        "reference_static_check": static,
        "reference_proofs": proofs,
        "official_expected_verdicts": dict(official_expected),
        "security_scorable": bool(lemmas),
        "strict_reference_clean": static["passed"] and all(row["status"] == "verified" for row in proofs),
    }
    return {**body, "record_sha256": canonical_sha256(body)}


def sanitize_feedback(evaluation: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "static_passed": evaluation["static_check"]["passed"],
        "static_diagnostic_tail": (
            evaluation["static_check"].get("stderr_tail")
            or evaluation["static_check"].get("stdout_tail")
            or ""
        )[-4000:],
        "fidelity_checks": evaluation["fidelity"]["checks"],
        "missing_action_signatures": evaluation["fidelity"]["missing_action_signatures"],
        "proof_feedback": [
            {
                "lemma": row["lemma"],
                "status": row["status"],
                "diagnostic": row["diagnostic"],
                "attack_rule_sequence": list((row.get("attack_trace") or {}).get("rule_sequence", [])),
            }
            for row in evaluation["proof_results"]
            if row["status"] != evaluation["expected_verdicts"].get(row["lemma"])
        ],
        "privacy_boundary": "No reference rules, lemma formulas, proof excerpts, or reference fix source disclosed.",
    }


def prompt_messages(
    *,
    case_id: str,
    description: str,
    interface: Sequence[Mapping[str, Any]],
    round_index: int,
    previous_source: str | None = None,
    feedback: Mapping[str, Any] | None = None,
) -> list[dict[str, str]]:
    payload: dict[str, Any] = {
        "benchmark": "AutoSM-ICSE-2025",
        "upstream_commit": UPSTREAM_COMMIT,
        "case_id": case_id,
        "round": round_index,
        "official_natural_language_description": description,
        "host_owned_action_interface": list(interface),
        "requirements": [
            "Implement every role, message step, cryptographic operation, compromise condition, and state transition in the description.",
            "Emit every host-owned action fact with exactly the required arity in the semantically corresponding rule.",
            "Do not add lemmas or restrictions; hidden official AutoSM properties are host-owned.",
            "Do not weaken the Dolev-Yao attacker or make honest execution unreachable.",
        ],
    }
    if previous_source is not None:
        payload["previous_candidate_spthy"] = previous_source
        payload["privacy_preserving_verifier_feedback"] = dict(feedback or {})
        payload["repair_instruction"] = "Repair the previous candidate and return the complete replacement theory."
    system = (
        "Generate one complete Tamarin 1.12 theory from the supplied protocol document. Return the full source from "
        "theory through final end and a concise rationale. Use standard multiset-rewriting syntax. Preserve protocol "
        "semantics and action arguments; do not emit proof lemmas, restrictions, comments containing hidden guesses, "
        "or a simplified toy protocol. A parseable but vacuous model is a failure."
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(payload, ensure_ascii=False, sort_keys=True)},
    ]


def evaluate_candidate(
    *,
    source: str,
    case_dir: Path,
    round_index: int,
    reference_source: str,
    calibration: Mapping[str, Any],
    tamarin: str,
    timeout: float,
) -> dict[str, Any]:
    round_dir = case_dir / f"round-{round_index}"
    round_dir.mkdir(parents=True, exist_ok=True)
    candidate_path = round_dir / "candidate.spthy"
    candidate_path.write_text(source, encoding="utf-8", newline="\n")
    forbidden_declarations = [row.group(0).strip() for row in DECLARATION.finditer(source)]
    static = static_check(candidate_path, tamarin, timeout)
    fidelity = fidelity_gate(source, reference_source, calibration["action_interface"])
    scored_names = {row["name"] for row in calibration.get("scored_lemma_contract", [])}
    lemmas, oracle_source = lemma_contract(reference_source, scored_names)
    proofs: list[dict[str, Any]] = []
    injection_error = None
    if static["passed"] and not forbidden_declarations and lemmas:
        try:
            hidden_path = round_dir / "candidate-with-hidden-oracle.spthy"
            hidden_path.write_text(inject_oracle(source, oracle_source), encoding="utf-8", newline="\n")
            proofs = run_lemmas(hidden_path, lemmas, tamarin, timeout)
        except Exception as exc:
            injection_error = f"{type(exc).__name__}: {exc}"
    expected = dict(calibration["official_expected_verdicts"])
    verdict_match = bool(lemmas) and len(proofs) == len(lemmas) and all(expected.get(row["lemma"]) == row["status"] for row in proofs)
    all_verified = bool(lemmas) and len(proofs) == len(lemmas) and all(row["status"] == "verified" for row in proofs)
    structural_success = static["passed"] and fidelity["passed"] and not forbidden_declarations
    strict_success = calibration["security_scorable"] and structural_success and verdict_match
    body = {
        "schema_version": SCHEMA_VERSION,
        "round": round_index,
        "candidate_sha256": hashlib.sha256(source.encode()).hexdigest(),
        "static_check": static,
        "fidelity": fidelity,
        "forbidden_candidate_declarations": forbidden_declarations,
        "oracle_injection_error": injection_error,
        "expected_verdicts": expected,
        "proof_results": proofs,
        "structural_success": structural_success,
        "official_verdicts_matched": verdict_match,
        "all_official_lemmas_verified": all_verified,
        "strict_success": strict_success,
    }
    return {**body, "record_sha256": canonical_sha256(body)}


def calibrate(args: argparse.Namespace) -> dict[str, Any]:
    upstream = args.upstream.resolve()
    output = args.output.resolve()
    summary_path = upstream / "summarized_results.txt"
    if not summary_path.is_file():
        raise FileNotFoundError(f"missing pinned official summary: {summary_path}")
    official = official_expected_verdicts(summary_path.read_text(encoding="utf-8"))
    rows = []
    for index, (case_id, (description_name, reference_name)) in enumerate(CASES.items(), 1):
        result_path = output / "calibration" / f"{case_id}.json"
        if result_path.is_file():
            row = json.loads(result_path.read_text(encoding="utf-8"))
            reference_source = (upstream / reference_name).read_text(encoding="utf-8")
            source_lemmas, _ = lemma_contract(reference_source)
            expected = official.get(reference_name, {})
            scored_names = set(expected)
            lemmas, oracle_source = lemma_contract(reference_source, scored_names)
            row["official_expected_verdicts"] = dict(expected)
            row["lemma_contract"] = source_lemmas
            row["scored_lemma_contract"] = lemmas
            row["unscored_source_lemmas"] = [
                lemma for lemma in source_lemmas if lemma["name"] not in scored_names
            ]
            row["oracle_source_sha256"] = hashlib.sha256(oracle_source.encode()).hexdigest()
            row["security_scorable"] = bool(lemmas)
            body = {key: value for key, value in row.items() if key != "record_sha256"}
            row = {**body, "record_sha256": canonical_sha256(body)}
            write_json(result_path, row)
        else:
            print(f"CALIBRATE [{index:02d}/18] {case_id}", flush=True)
            row = calibration_record(
                case_id,
                upstream / description_name,
                upstream / reference_name,
                str(args.tamarin),
                args.proof_timeout,
                official.get(reference_name, {}),
            )
            write_json(result_path, row)
        rows.append(row)
    body = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now(),
        "upstream_commit": UPSTREAM_COMMIT,
        "task_count": 18,
        "security_scorable_count": sum(row["security_scorable"] for row in rows),
        "strict_reference_clean_count": sum(row["strict_reference_clean"] for row in rows),
        "cases": rows,
    }
    report = {**body, "report_sha256": canonical_sha256(body)}
    write_json(output / "calibration.json", report)
    return report


def run(args: argparse.Namespace) -> None:
    if not args.calibrate_only and not getattr(args, "acknowledge_legacy_noncanonical", False):
        raise RuntimeError(
            "refusing legacy raw-source AutoSM generation: it bypasses the canonical "
            "Online+RAG+Tamarin pipeline. Pass --acknowledge-legacy-noncanonical only "
            "to reproduce historical, non-authoritative results."
        )
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    calibration = calibrate(args)
    if args.calibrate_only:
        print(json.dumps({"security_scorable": calibration["security_scorable_count"], "tasks": 18}))
        return
    by_case = {row["case_id"]: row for row in calibration["cases"]}
    provider = CodexCliProvider(
        cli_path=args.codex_cli,
        artifacts_root=output / "model-calls",
        model=args.model,
        reasoning_effort=args.reasoning_effort,
    )
    completed_now = 0
    for index, (case_id, (description_name, reference_name)) in enumerate(CASES.items(), 1):
        result_path = output / "cases" / case_id / "result.json"
        if result_path.is_file():
            continue
        if args.limit is not None and completed_now >= args.limit:
            break
        completed_now += 1
        case_dir = result_path.parent
        description_path = args.upstream.resolve() / description_name
        reference_path = args.upstream.resolve() / reference_name
        description = description_path.read_text(encoding="utf-8")
        reference = reference_path.read_text(encoding="utf-8")
        cal = by_case[case_id]
        rounds = []
        previous = None
        feedback = None
        for round_index in range(1, args.max_rounds + 1):
            workflow_id = f"autosm18-{case_id}-r{round_index}"
            messages = prompt_messages(
                case_id=case_id,
                description=description,
                interface=cal["action_interface"],
                round_index=round_index,
                previous_source=previous,
                feedback=feedback,
            )
            write_json(case_dir / f"round-{round_index}" / "input.json", {"messages": messages, "reference_source_in_prompt": False})
            provider._model_call_context.workflow_id = workflow_id
            provider._model_call_context.model_call_budget = 1
            provider._model_call_context.round_index = round_index
            provider._model_call_context.node = "autosm18_generation_repair"
            provider._model_call_context.purpose = "initial_generation" if round_index == 1 else "verifier_guided_repair"
            print(f"RUN [{index:02d}/18] {case_id} round={round_index}", flush=True)
            try:
                response = provider.call_json(messages=messages, response_schema=OUTPUT_SCHEMA, timeout_seconds=args.model_timeout)
                source = str(response["model_spthy"])
                evaluation = evaluate_candidate(
                    source=source,
                    case_dir=case_dir,
                    round_index=round_index,
                    reference_source=reference,
                    calibration=cal,
                    tamarin=str(args.tamarin),
                    timeout=args.proof_timeout,
                )
                evaluation["rationale"] = str(response["rationale"])
                evaluation["provider_evidence"] = provider._model_ledger_snapshot(workflow_id)
            except Exception as exc:
                evaluation = {
                    "schema_version": SCHEMA_VERSION,
                    "round": round_index,
                    "provider_error": f"{type(exc).__name__}: {exc}",
                    "provider_evidence": provider._model_ledger_snapshot(workflow_id),
                    "structural_success": False,
                    "strict_success": False,
                }
            write_json(case_dir / f"round-{round_index}" / "evaluation.json", evaluation)
            rounds.append(evaluation)
            if evaluation.get("strict_success") or (not cal["security_scorable"] and evaluation.get("structural_success")):
                break
            if "provider_error" in evaluation:
                break
            previous = source
            feedback = sanitize_feedback(evaluation)
        best = next((row for row in rounds if row.get("strict_success")), rounds[-1])
        body = {
            "schema_version": SCHEMA_VERSION,
            "case_id": case_id,
            "description_sha256": file_sha256(description_path),
            "reference_sha256": file_sha256(reference_path),
            "reference_source_in_prompt": False,
            "security_scorable": cal["security_scorable"],
            "rounds": rounds,
            "round_count": len(rounds),
            "structural_success": any(row.get("structural_success") for row in rounds),
            "strict_success": any(row.get("strict_success") for row in rounds),
            "best_round": best.get("round"),
        }
        write_json(result_path, {**body, "record_sha256": canonical_sha256(body)})
        print(f"DONE {case_id} strict={body['strict_success']} structural={body['structural_success']}", flush=True)
    summarize(output)


def summarize(output: Path) -> dict[str, Any]:
    calibration = json.loads((output / "calibration.json").read_text(encoding="utf-8"))
    rows = [json.loads(path.read_text(encoding="utf-8")) for path in sorted((output / "cases").glob("*/result.json"))]
    calls = [call for row in rows for rnd in row["rounds"] for call in rnd.get("provider_evidence", {}).get("model_call_records", [])]
    scorable = [row for row in rows if row["security_scorable"]]
    body = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now(),
        "completed": len(rows),
        "planned": 18,
        "complete": len(rows) == 18,
        "reference_security_scorable": calibration["security_scorable_count"],
        "structural_successes": sum(row["structural_success"] for row in rows),
        "strict_security_successes": sum(row["strict_success"] for row in scorable),
        "strict_security_denominator": len(scorable),
        "raw_strict_successes_over_18": sum(row["strict_success"] for row in rows),
        "provider_calls": len(calls),
        "zero_tool_calls": sum(call.get("tool_call_count") == 0 for call in calls),
        "cases": [
            {
                "case_id": row["case_id"],
                "security_scorable": row["security_scorable"],
                "round_count": row["round_count"],
                "structural_success": row["structural_success"],
                "strict_success": row["strict_success"],
            }
            for row in rows
        ],
        "claim_boundary": (
            "AutoSM-derived evaluation with official descriptions and hidden official lemma replay. "
            "The host-visible action interface and a coarse reference-relative anti-vacuity profile are added; "
            "this is not a bit-for-bit reproduction of AutoSM's interactive Sapic+ evaluation."
        ),
    }
    report = {**body, "report_sha256": canonical_sha256(body)}
    write_json(output / "summary.json", report)
    lines = [
        "# Sylph-TR on the 18-task AutoSM benchmark",
        "",
        f"Status: {'complete' if report['complete'] else 'partial'} ({len(rows)}/18).",
        "",
        f"- Structural success: {report['structural_successes']}/{len(rows)}",
        f"- Strict hidden-property success: {report['strict_security_successes']}/{report['strict_security_denominator']} scorable tasks",
        f"- Raw strict successes over all official tasks: {report['raw_strict_successes_over_18']}/18",
        f"- Provider calls: {report['provider_calls']}; zero-tool calls: {report['zero_tool_calls']}",
        "",
        "| Task | Reference scorable | Rounds | Structural | Strict hidden properties |",
        "|---|---:|---:|---:|---:|",
    ]
    for row in report["cases"]:
        lines.append(
            f"| {row['case_id']} | {row['security_scorable']} | {row['round_count']} | "
            f"{row['structural_success']} | {row['strict_success']} |"
        )
    lines.extend(["", "## Interpretation boundary", "", report["claim_boundary"], "", f"Report SHA-256: `{report['report_sha256']}`", ""])
    (output / "REPORT.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--upstream",
        type=Path,
        default=ROOT / "benchmark" / "reproduction" / "evaluation" / "autosm_prompt_pilot" / "upstream" / "benchmark",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "v11-autosm18-sylph",
    )
    parser.add_argument("--codex-cli", type=Path, default=ROOT / "tools" / "environment" / "codex-app-cli.exe")
    parser.add_argument("--tamarin", type=Path, default=ROOT / "tools" / "environment" / "tamarin-wsl.cmd")
    parser.add_argument("--model", default="gpt-5.6-sol")
    parser.add_argument("--reasoning-effort", default="low")
    parser.add_argument("--max-rounds", type=int, default=3)
    parser.add_argument("--model-timeout", type=int, default=600)
    parser.add_argument("--proof-timeout", type=float, default=120.0)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--calibrate-only", action="store_true")
    parser.add_argument(
        "--acknowledge-legacy-noncanonical",
        action="store_true",
        help="run the historical raw-source generator; results are not canonical Paper-B evidence",
    )
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())
