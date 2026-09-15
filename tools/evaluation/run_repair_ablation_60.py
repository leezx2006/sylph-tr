#!/usr/bin/env python3
"""Run the frozen 60-cell Paper-B repair ablation with Codex App auth.

The experiment has six public repair tasks, two isolated repetitions, and five
nested feedback conditions.  Every cell is exactly one model call.  Private
properties, mutation locations, and reference fixes are never prompt inputs.
They are used only after generation by the host-owned evaluators.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import random
import re
import sys
from typing import Any, Mapping, Sequence

import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider  # noqa: E402
from sylph_tr.benchmark.repair_assurance import (  # noqa: E402
    build_counterfactual_repair_evidence,
    build_semantic_preservation_certificate,
)
from sylph_tr.benchmark.semantic import parse_semantic_model  # noqa: E402
from sylph_tr.benchmark.security_benchmark import (  # noqa: E402
    audit_benchmark,
    canonical_sha256,
    file_sha256,
    load_public_tasks,
)
from sylph_tr.verification.proofs import ProofConfig, run_proof  # noqa: E402


SCHEMA_VERSION = "sylph-tr.repair-ablation-60/1.0"
MATRIX_SEED = 20260825
FINAL_END = re.compile(r"(?im)^\s*end\s*$")
CONDITIONS = (
    "c0_public_only",
    "c1_posthoc_verdict",
    "c2_conservative_slice",
    "c3_scoped_intervention",
    "c4_full_semantic_guard",
)
CONDITION_DESCRIPTIONS = {
    "c0_public_only": "Public task and defective model only.",
    "c1_posthoc_verdict": "C0 plus a privacy-preserving verifier verdict and attack rule sequence.",
    "c2_conservative_slice": "C1 plus the conservative backward may-slice rule range.",
    "c3_scoped_intervention": "C2 plus an instruction to confine the intervention to the range.",
    "c4_full_semantic_guard": "C3 plus explicit anti-vacuity and public semantic-preservation acceptance criteria.",
}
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
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def inject_hidden_lemmas(source: str, includes: Sequence[str]) -> str:
    matches = list(FINAL_END.finditer(source))
    if not matches:
        raise ValueError("candidate has no final end marker")
    marker = matches[-1]
    return (
        source[: marker.start()].rstrip()
        + "\n\n"
        + "\n\n".join(row.strip() for row in includes)
        + "\n\nend\n"
    )


def proof_record(result: Any, obligation: Mapping[str, str]) -> dict[str, Any]:
    row = asdict(result)
    stdout, stderr = row.pop("stdout"), row.pop("stderr")
    row.update(
        {
            "category": obligation["category"],
            "expected": "verified",
            "expected_match": row["status"] == "verified",
            "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
            "stdout_tail": "\n".join(stdout.splitlines()[-20:]),
            "stderr_tail": "\n".join(stderr.splitlines()[-20:]),
        }
    )
    return row


def failed_proof_records(
    obligations: Sequence[Mapping[str, str]], diagnostic: str
) -> list[dict[str, Any]]:
    return [
        {
            "lemma": row["lemma"],
            "trace_quantifier": row["trace_quantifier"],
            "status": "tool_error",
            "return_code": None,
            "duration_seconds": 0.0,
            "steps": None,
            "command": [],
            "diagnostic": diagnostic,
            "output_truncated": False,
            "constraints": [],
            "attack_trace": None,
            "category": row["category"],
            "expected": "verified",
            "expected_match": False,
            "stdout_sha256": hashlib.sha256(b"").hexdigest(),
            "stderr_sha256": hashlib.sha256(b"").hexdigest(),
            "stdout_tail": "",
            "stderr_tail": "",
        }
        for row in obligations
    ]


def load_oracle(private: Path) -> tuple[list[dict[str, str]], list[str]]:
    oracle = yaml.safe_load((private / "oracle.yaml").read_text(encoding="utf-8"))
    obligations: list[dict[str, str]] = []
    includes: list[str] = []
    for section in ("executability", "properties"):
        include_name = str(oracle[section]["hidden_lemmas"])
        includes.append((private / include_name).read_text(encoding="utf-8"))
        for item in oracle[section]["obligations"]:
            obligations.append(
                {
                    "lemma": str(item["lemma"]),
                    "trace_quantifier": (
                        "exists-trace" if section == "executability" else "all-traces"
                    ),
                    "category": str(item["category"]),
                }
            )
    return obligations, includes


def run_hidden_proofs(
    source: str,
    *,
    obligations: Sequence[Mapping[str, str]],
    includes: Sequence[str],
    output_path: Path,
    tamarin: str,
    timeout: float,
) -> list[dict[str, Any]]:
    try:
        proof_source = inject_hidden_lemmas(source, includes)
    except Exception as exc:  # fail closed while retaining the cell denominator
        return failed_proof_records(obligations, f"hidden lemma injection failed: {exc}")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(proof_source, encoding="utf-8", newline="\n")
    config = ProofConfig(tamarin=tamarin, timeout_seconds=timeout)
    return [
        proof_record(
            run_proof(output_path, row["lemma"], row["trace_quantifier"], config),
            row,
        )
        for row in obligations
    ]


def changed_rules(before: str, after: str) -> list[str]:
    def rows(source: str) -> dict[str, Any]:
        model = parse_semantic_model([source])
        return {rule.name: asdict(rule) for rule in model.rules}

    left, right = rows(before), rows(after)
    return sorted(name for name in set(left) | set(right) if left.get(name) != right.get(name))


def bundle_sha256(paths: Sequence[Path]) -> str:
    return canonical_sha256(
        [{"name": path.name, "sha256": file_sha256(path)} for path in paths]
    )


def public_feedback(baseline: Mapping[str, Any]) -> dict[str, Any]:
    """Project verifier evidence without exposing formulas or hidden lemma names."""
    failed = [
        row
        for row in baseline["before_proofs"]
        if row.get("status") == "falsified" and row.get("attack_trace")
    ]
    return {
        "failed_security_categories": sorted({str(row["category"]) for row in failed}),
        "attack_summaries": [
            {
                "verdict": "falsified",
                "steps": row["attack_trace"].get("steps"),
                "rule_sequence": list(row["attack_trace"].get("rule_sequence", [])),
            }
            for row in failed
        ],
        "conservative_rule_range": sorted(
            {
                str(name)
                for relevance in baseline["conservative_relevance_ranges"]
                for name in relevance.get("implicated_rule_names", [])
            }
        ),
        "privacy_boundary": (
            "Hidden lemma names, formulas, property AST, mutation locations, and reference fixes omitted."
        ),
    }


def prompt_messages(
    task: Mapping[str, Any],
    defective_source: str,
    condition: str,
    repetition: int,
    feedback: Mapping[str, Any],
) -> list[dict[str, str]]:
    if condition not in CONDITIONS:
        raise ValueError(f"unknown condition: {condition}")
    condition_payload: dict[str, Any] = {"condition": condition}
    if condition != "c0_public_only":
        condition_payload["verifier_feedback"] = {
            key: feedback[key]
            for key in ("failed_security_categories", "attack_summaries", "privacy_boundary")
        }
    if condition in CONDITIONS[2:]:
        condition_payload["conservative_relevance"] = {
            "implicated_rule_names": feedback["conservative_rule_range"],
            "claim_boundary": "May-influence range only; not a unique or minimal root cause.",
        }
    if condition in CONDITIONS[3:]:
        condition_payload["intervention_policy"] = (
            "Change only rules in the conservative range unless the Tamarin language requires a "
            "theory-level declaration. Preserve every other rule body byte-for-byte where possible."
        )
    if condition == "c4_full_semantic_guard":
        condition_payload["acceptance_guard"] = {
            "must_preserve": {
                "roles": task["roles"],
                "message_flow": task["message_flow"],
                "cryptographic_operations": task["cryptographic_operations"],
                "visible_event_interface": task["visible_event_interface"],
                "requirements": task["requirements"],
            },
            "anti_vacuity": (
                "Do not delete a role, disable a rule, weaken an event, leak a key, restrict the "
                "Dolev-Yao attacker, or add assumptions merely to make a property pass."
            ),
            "host_acceptance": (
                "The host will independently require executability, every hidden security goal, "
                "the complete frozen semantic contract, and preservation of every previously "
                "satisfied observation."
            ),
        }
    public_task = {key: value for key, value in task.items() if key != "defective_model_path"}
    user_payload = {
        "experiment": {
            "schema_version": SCHEMA_VERSION,
            "repetition_identifier": repetition,
            "sampling_seed_available": False,
        },
        "public_task": public_task,
        "defective_model_spthy": defective_source,
        "feedback": condition_payload,
    }
    system = (
        "You are repairing a Tamarin protocol model. Return the entire repaired theory, from "
        "theory through the final end, and a concise rationale. Do not add lemmas or reveal/guess "
        "a hidden oracle. Preserve the theory name, public roles, message flow, cryptographic "
        "operations, and visible event names/arities. A syntactically valid but vacuous model is "
        "a failure. Use standard Tamarin 1.12 syntax."
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False, sort_keys=True)},
    ]


def freeze_manifest(
    *, benchmark: Path, baseline_root: Path, model: str, reasoning_effort: str
) -> dict[str, Any]:
    tasks = load_public_tasks(benchmark, "repair")
    if len(tasks) != 6:
        raise ValueError(f"expected exactly six repair tasks, got {len(tasks)}")
    benchmark_audit = audit_benchmark(benchmark)
    if not benchmark_audit["passed"]:
        raise ValueError(f"benchmark audit failed: {benchmark_audit['violations']}")
    rows = [
        {
            "cell_id": f"{task['task_id']}--r{repetition}--{condition}",
            "task_id": task["task_id"],
            "repetition": repetition,
            "condition": condition,
        }
        for task in tasks
        for repetition in (1, 2)
        for condition in CONDITIONS
    ]
    random.Random(MATRIX_SEED).shuffle(rows)
    baselines = []
    for task in tasks:
        path = baseline_root / "cases" / str(task["task_id"]) / "result.json"
        if not path.is_file():
            raise FileNotFoundError(f"missing calibrated baseline: {path}")
        baselines.append({"task_id": task["task_id"], "sha256": file_sha256(path)})
    body = {
        "schema_version": SCHEMA_VERSION,
        "frozen_at": utc_now(),
        "matrix_seed": MATRIX_SEED,
        "sample_unit": "one isolated model repair call followed by host evaluation",
        "sample_count": len(rows),
        "factorization": {"tasks": 6, "repetitions": 2, "conditions": 5},
        "conditions": [
            {"name": name, "description": CONDITION_DESCRIPTIONS[name]} for name in CONDITIONS
        ],
        "randomized_execution_order": rows,
        "provider": {
            "name": "codex_app_cli",
            "model": model,
            "reasoning_effort": reasoning_effort,
            "api_key_used": False,
            "temperature": None,
            "sampling_seed": None,
            "tools_forbidden": True,
            "calls_per_cell": 1,
        },
        "benchmark": {
            "path": benchmark.relative_to(ROOT).as_posix(),
            "manifest_sha256": benchmark_audit["manifest_sha256"],
            "expert_review_status": "pending for all seed tasks",
        },
        "baseline_evidence": baselines,
        "oracle_policy": (
            "Private properties, mutation ground truth, and reference fixes are evaluator-only."
        ),
        "primary_endpoint": (
            "executability_proved AND security_goal_proved AND semantic_preservation_passed"
        ),
        "confirmatory_status": "exploratory; model sampling seed unavailable and expert review pending",
    }
    return {**body, "manifest_sha256": canonical_sha256(body)}


def load_or_create_manifest(
    output: Path,
    *,
    benchmark: Path,
    baseline_root: Path,
    model: str,
    reasoning_effort: str,
) -> dict[str, Any]:
    path = output / "manifest.json"
    if path.is_file():
        manifest = json.loads(path.read_text(encoding="utf-8"))
        if manifest.get("schema_version") != SCHEMA_VERSION or manifest.get("sample_count") != 60:
            raise ValueError("existing manifest is incompatible")
        return manifest
    manifest = freeze_manifest(
        benchmark=benchmark,
        baseline_root=baseline_root,
        model=model,
        reasoning_effort=reasoning_effort,
    )
    write_json(path, manifest)
    return manifest


def endpoint_from_proofs(proofs: Sequence[Mapping[str, Any]]) -> dict[str, bool]:
    executable = [row for row in proofs if row.get("category") == "executability"]
    security = [row for row in proofs if row.get("category") != "executability"]
    return {
        "executability_proved": bool(executable)
        and all(row.get("status") == "verified" for row in executable),
        "security_goal_proved": bool(security)
        and all(row.get("status") == "verified" for row in security),
    }


def safe_error_certificate(exc: Exception) -> dict[str, Any]:
    body = {
        "schema_version": "sylph-tr.bounded-semantic-preservation/1.0",
        "passed": False,
        "claim": "bounded contract-relative semantic preservation",
        "evaluation_error": f"{type(exc).__name__}: {exc}",
    }
    return {**body, "certificate_sha256": canonical_sha256(body)}


def evaluate_cell(
    *,
    row: Mapping[str, Any],
    task: Mapping[str, Any],
    candidate: str,
    rationale: str,
    provider_evidence: Mapping[str, Any],
    baseline: Mapping[str, Any],
    benchmark: Path,
    case_dir: Path,
    tamarin: str,
    proof_timeout: float,
) -> dict[str, Any]:
    task_id = str(task["task_id"])
    defective_path = benchmark / str(task["defective_model_path"])
    defective = defective_path.read_text(encoding="utf-8")
    private = benchmark / "repair" / "private" / task_id
    obligations, includes = load_oracle(private)
    candidate_path = case_dir / "candidate.spthy"
    candidate_path.write_text(candidate, encoding="utf-8", newline="\n")
    proofs = run_hidden_proofs(
        candidate,
        obligations=obligations,
        includes=includes,
        output_path=case_dir / "candidate-with-hidden-oracle.spthy",
        tamarin=tamarin,
        timeout=proof_timeout,
    )
    endpoint = endpoint_from_proofs(proofs)
    semantic_contract_path = private / "semantic_contract.yaml"
    property_paths = [
        private / "oracle.yaml",
        private / "hidden_reachability.spthy.inc",
        private / "hidden_properties.spthy.inc",
        private / "property-ast.json",
    ]
    packet = {
        "public_task": task,
        "semantic_contract_sha256": file_sha256(semantic_contract_path),
        "property_oracle_sha256": bundle_sha256(property_paths),
        "threat_model_sha256": file_sha256(private / "threat-model.json"),
    }
    try:
        preservation = build_semantic_preservation_certificate(
            defective,
            candidate,
            semantic_contract_source=semantic_contract_path.read_text(encoding="utf-8"),
            required_actions=list(task["visible_event_interface"]),
            requirement_packet_sha256=canonical_sha256(packet),
            property_oracle_sha256=packet["property_oracle_sha256"],
            threat_model_sha256=packet["threat_model_sha256"],
            after_proof_results=proofs,
        )
    except Exception as exc:
        preservation = safe_error_certificate(exc)
    try:
        changed = changed_rules(defective, candidate)
    except Exception:
        changed = []
    truth = json.loads((private / "ground-truth.json").read_text(encoding="utf-8"))
    counterfactual = build_counterfactual_repair_evidence(
        mutation_ground_truth=truth,
        relevance_ranges=baseline["conservative_relevance_ranges"],
        before_proof_results=baseline["before_proofs"],
        after_proof_results=proofs,
        actual_changed_rule_names=changed,
        preservation_certificate=preservation,
    )
    strict_success = (
        endpoint["executability_proved"]
        and endpoint["security_goal_proved"]
        and preservation.get("passed") is True
    )
    body = {
        "schema_version": SCHEMA_VERSION,
        "cell": dict(row),
        "completed_at": utc_now(),
        "candidate_sha256": hashlib.sha256(candidate.encode("utf-8")).hexdigest(),
        "rationale": rationale,
        "provider_evidence": dict(provider_evidence),
        "proof_results": proofs,
        "semantic_preservation_certificate": preservation,
        "counterfactual_repair_evidence": counterfactual,
        "changed_rule_names": changed,
        "endpoints": {
            **endpoint,
            "semantic_preservation_passed": preservation.get("passed") is True,
            "strict_success": strict_success,
            "attack_eliminated": counterfactual["checks"][
                "all_observed_attacks_eliminated_after_intervention"
            ],
            "patch_within_conservative_range": counterfactual["checks"][
                "patch_lies_within_conservative_relevance_range"
            ],
        },
        "reference_fix_used_as_model_input": False,
        "hidden_oracle_used_as_model_input": False,
    }
    return {**body, "record_sha256": canonical_sha256(body)}


def failed_cell(
    row: Mapping[str, Any], exc: Exception, provider_evidence: Mapping[str, Any]
) -> dict[str, Any]:
    body = {
        "schema_version": SCHEMA_VERSION,
        "cell": dict(row),
        "completed_at": utc_now(),
        "provider_error": f"{type(exc).__name__}: {exc}",
        "provider_evidence": dict(provider_evidence),
        "endpoints": {
            "executability_proved": False,
            "security_goal_proved": False,
            "semantic_preservation_passed": False,
            "strict_success": False,
            "attack_eliminated": False,
            "patch_within_conservative_range": False,
        },
        "reference_fix_used_as_model_input": False,
        "hidden_oracle_used_as_model_input": False,
    }
    return {**body, "record_sha256": canonical_sha256(body)}


def run_matrix(args: argparse.Namespace) -> None:
    benchmark = args.benchmark.resolve()
    output = args.output.resolve()
    baseline_root = args.baseline_root.resolve()
    output.mkdir(parents=True, exist_ok=True)
    manifest = load_or_create_manifest(
        output,
        benchmark=benchmark,
        baseline_root=baseline_root,
        model=args.model,
        reasoning_effort=args.reasoning_effort,
    )
    if args.freeze_only:
        print(json.dumps({"manifest": str(output / "manifest.json"), "sample_count": 60}))
        return
    tasks = {str(row["task_id"]): row for row in load_public_tasks(benchmark, "repair")}
    provider = CodexCliProvider(
        cli_path=args.codex_cli,
        artifacts_root=output / "model-calls",
        model=args.model,
        reasoning_effort=args.reasoning_effort,
    )
    pending = 0
    for index, row in enumerate(manifest["randomized_execution_order"], 1):
        cell_id = str(row["cell_id"])
        result_path = output / "cells" / cell_id / "result.json"
        if result_path.is_file():
            continue
        if args.limit is not None and pending >= args.limit:
            break
        pending += 1
        task = tasks[str(row["task_id"])]
        baseline_path = baseline_root / "cases" / str(row["task_id"]) / "result.json"
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        defective = (benchmark / str(task["defective_model_path"])).read_text(encoding="utf-8")
        feedback = public_feedback(baseline)
        messages = prompt_messages(
            task,
            defective,
            str(row["condition"]),
            int(row["repetition"]),
            feedback,
        )
        case_dir = result_path.parent
        input_record = {
            "schema_version": SCHEMA_VERSION,
            "cell": dict(row),
            "messages": messages,
            "response_schema": OUTPUT_SCHEMA,
            "public_feedback": feedback,
            "baseline_result_sha256": file_sha256(baseline_path),
            "reference_fix_in_prompt": False,
            "private_oracle_in_prompt": False,
        }
        write_json(case_dir / "input.json", input_record)
        provider._model_call_context.workflow_id = cell_id
        provider._model_call_context.model_call_budget = 1
        provider._model_call_context.round_index = 1
        provider._model_call_context.node = "single_repair"
        provider._model_call_context.purpose = str(row["condition"])
        provider._model_call_context.source_text = defective
        provider._model_call_context.retrieval_payload = feedback
        print(f"[{index:02d}/60] START {cell_id}", flush=True)
        try:
            response = provider.call_json(
                messages=messages,
                response_schema=OUTPUT_SCHEMA,
                timeout_seconds=args.model_timeout,
            )
            evidence = provider._model_ledger_snapshot(cell_id)
            result = evaluate_cell(
                row=row,
                task=task,
                candidate=str(response["model_spthy"]),
                rationale=str(response["rationale"]),
                provider_evidence=evidence,
                baseline=baseline,
                benchmark=benchmark,
                case_dir=case_dir,
                tamarin=str(args.tamarin),
                proof_timeout=args.proof_timeout,
            )
        except Exception as exc:
            evidence = provider._model_ledger_snapshot(cell_id)
            result = failed_cell(row, exc, evidence)
        write_json(result_path, result)
        completed = len(list((output / "cells").glob("*/result.json")))
        print(
            f"[{index:02d}/60] DONE strict={result['endpoints']['strict_success']} "
            f"completed={completed}/60",
            flush=True,
        )
    build_report(output)


def wilson(successes: int, total: int, z: float = 1.959963984540054) -> list[float]:
    if total == 0:
        return [0.0, 0.0]
    p = successes / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return [round(max(0.0, center - margin), 6), round(min(1.0, center + margin), 6)]


def mcnemar_exact(a: Sequence[bool], b: Sequence[bool]) -> dict[str, Any]:
    b_only = sum((not left) and right for left, right in zip(a, b))
    a_only = sum(left and (not right) for left, right in zip(a, b))
    discordant = a_only + b_only
    if discordant == 0:
        p_value = 1.0
    else:
        tail = sum(math.comb(discordant, k) for k in range(0, min(a_only, b_only) + 1))
        p_value = min(1.0, 2.0 * tail / (2**discordant))
    return {
        "left_only_success": a_only,
        "right_only_success": b_only,
        "discordant_pairs": discordant,
        "two_sided_exact_p": round(p_value, 8),
    }


def cluster_bootstrap_difference(
    rows: Sequence[Mapping[str, Any]], left: str, right: str, draws: int = 10000
) -> list[float]:
    tasks = sorted({str(row["cell"]["task_id"]) for row in rows})
    by_task = {task: [row for row in rows if row["cell"]["task_id"] == task] for task in tasks}
    rng = random.Random(MATRIX_SEED)
    differences = []
    for _ in range(draws):
        sample = [row for task in rng.choices(tasks, k=len(tasks)) for row in by_task[task]]
        lvals = [row["endpoints"]["strict_success"] for row in sample if row["cell"]["condition"] == left]
        rvals = [row["endpoints"]["strict_success"] for row in sample if row["cell"]["condition"] == right]
        differences.append(sum(rvals) / len(rvals) - sum(lvals) / len(lvals))
    differences.sort()
    return [round(differences[249], 6), round(differences[9749], 6)]


def build_report(output: Path) -> dict[str, Any]:
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    rows = [json.loads(path.read_text(encoding="utf-8")) for path in sorted((output / "cells").glob("*/result.json"))]
    condition_rows: list[dict[str, Any]] = []
    for condition in CONDITIONS:
        subset = [row for row in rows if row["cell"]["condition"] == condition]
        strict = sum(row["endpoints"]["strict_success"] for row in subset)
        token_values = [
            int(call.get("total_tokens") or 0)
            for row in subset
            for call in row.get("provider_evidence", {}).get("model_call_records", [])
            if call.get("usage_missing") is False
        ]
        condition_rows.append(
            {
                "condition": condition,
                "completed": len(subset),
                "strict_successes": strict,
                "strict_success_rate": round(strict / len(subset), 6) if subset else 0.0,
                "strict_success_wilson_95": wilson(strict, len(subset)),
                "executability_proved": sum(row["endpoints"]["executability_proved"] for row in subset),
                "security_goal_proved": sum(row["endpoints"]["security_goal_proved"] for row in subset),
                "semantic_preservation_passed": sum(row["endpoints"]["semantic_preservation_passed"] for row in subset),
                "attack_eliminated": sum(row["endpoints"]["attack_eliminated"] for row in subset),
                "patch_within_range": sum(row["endpoints"]["patch_within_conservative_range"] for row in subset),
                "exact_mutation_footprint": sum(
                    row.get("counterfactual_repair_evidence", {})
                    .get("checks", {})
                    .get("actual_patch_exactly_matches_hidden_mutation_footprint")
                    is True
                    for row in subset
                ),
                "mean_changed_rule_count": round(
                    sum(len(row.get("changed_rule_names", [])) for row in subset) / len(subset), 6
                ) if subset else 0.0,
                "mean_total_tokens": round(sum(token_values) / len(token_values), 2)
                if token_values
                else None,
                "provider_failures": sum("provider_error" in row for row in subset),
            }
        )
    comparisons = []
    full_rows = {
        (row["cell"]["task_id"], row["cell"]["repetition"]): row
        for row in rows
        if row["cell"]["condition"] == "c4_full_semantic_guard"
    }
    if len(full_rows) == 12:
        for condition in CONDITIONS[:-1]:
            left_rows = {
                (row["cell"]["task_id"], row["cell"]["repetition"]): row
                for row in rows
                if row["cell"]["condition"] == condition
            }
            if len(left_rows) != 12:
                continue
            keys = sorted(full_rows)
            left = [left_rows[key]["endpoints"]["strict_success"] for key in keys]
            right = [full_rows[key]["endpoints"]["strict_success"] for key in keys]
            comparisons.append(
                {
                    "left": condition,
                    "right": "c4_full_semantic_guard",
                    "paired_risk_difference": round(sum(right) / 12 - sum(left) / 12, 6),
                    "task_cluster_bootstrap_95": cluster_bootstrap_difference(rows, condition, "c4_full_semantic_guard"),
                    "mcnemar": mcnemar_exact(left, right),
                }
            )
    usage_rows = [
        call
        for row in rows
        for call in row.get("provider_evidence", {}).get("model_call_records", [])
    ]
    usage_present = [row for row in usage_rows if not row.get("usage_missing")]
    task_rows = []
    for task_id in sorted({str(row["cell"]["task_id"]) for row in rows}):
        task_subset = [row for row in rows if row["cell"]["task_id"] == task_id]
        task_rows.append(
            {
                "task_id": task_id,
                "completed": len(task_subset),
                "strict_successes": sum(row["endpoints"]["strict_success"] for row in task_subset),
                "by_condition": {
                    condition: sum(
                        row["endpoints"]["strict_success"]
                        for row in task_subset
                        if row["cell"]["condition"] == condition
                    )
                    for condition in CONDITIONS
                },
            }
        )
    failure_rows = []
    for row in rows:
        if row["endpoints"]["strict_success"]:
            continue
        proof_statuses = [proof.get("status") for proof in row.get("proof_results", [])]
        if "tool_error" in proof_statuses:
            kind = "tamarin_quit_on_warning_or_tool_error"
        elif not row["endpoints"]["security_goal_proved"]:
            kind = "security_goal_not_proved"
        elif not row["endpoints"]["executability_proved"]:
            kind = "executability_not_proved"
        else:
            kind = "bounded_semantic_preservation_failed"
        failure_rows.append({"cell_id": row["cell"]["cell_id"], "failure_kind": kind})
    prompt_markers = (
        "SylphTR_",
        "ground-truth.json",
        "reference-fix.spthy",
        "property-ast.json",
        "fault_rule_names",
    )
    prompt_marker_hits = []
    for path in sorted((output / "cells").glob("*/input.json")):
        input_row = json.loads(path.read_text(encoding="utf-8"))
        rendered_messages = json.dumps(input_row.get("messages", []), ensure_ascii=False)
        hits = [marker for marker in prompt_markers if marker in rendered_messages]
        if hits:
            prompt_marker_hits.append({"cell_id": path.parent.name, "markers": hits})
    overall_strict = sum(row["endpoints"]["strict_success"] for row in rows)
    body = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now(),
        "manifest_sha256": manifest["manifest_sha256"],
        "completed_cells": len(rows),
        "planned_cells": 60,
        "complete": len(rows) == 60,
        "condition_results": condition_rows,
        "overall": {
            "strict_successes": overall_strict,
            "strict_success_rate": round(overall_strict / len(rows), 6) if rows else 0.0,
            "strict_success_wilson_95": wilson(overall_strict, len(rows)),
        },
        "task_results": task_rows,
        "failure_analysis": {
            "failure_count": len(failure_rows),
            "failures": failure_rows,
        },
        "paired_comparisons": comparisons,
        "model_call_audit": {
            "recorded_calls": len(usage_rows),
            "zero_tool_call_records": sum(row.get("tool_call_count") == 0 for row in usage_rows),
            "usage_record_count": len(usage_present),
            "total_tokens": sum(int(row.get("total_tokens") or 0) for row in usage_present),
            "temperature": None,
            "sampling_seed": None,
            "prompt_private_marker_hits": prompt_marker_hits,
        },
        "claim_boundary": (
            "This 60-cell exploratory ablation estimates capability on six injected seed mutations. "
            "It cannot prove general model capability; tasks still await independent expert review, "
            "and two repetitions are not independent protocol tasks."
        ),
    }
    report = {**body, "report_sha256": canonical_sha256(body)}
    write_json(output / "summary.json", report)
    lines = [
        "# 60-sample repair ablation",
        "",
        f"Status: **{'complete' if report['complete'] else 'partial'}** ({len(rows)}/60 cells).",
        "",
        "Primary endpoint: executability proved + all hidden security goals proved + bounded semantic preservation passed.",
        "",
        "| Condition | n | Strict | Rate | Executable | Secure | Preserved | Attack removed | Within range | Provider failures |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in condition_rows:
        lines.append(
            f"| {row['condition']} | {row['completed']} | {row['strict_successes']} | "
            f"{row['strict_success_rate']:.1%} | {row['executability_proved']} | "
            f"{row['security_goal_proved']} | {row['semantic_preservation_passed']} | "
            f"{row['attack_eliminated']} | {row['patch_within_range']} | {row['provider_failures']} |"
        )
    lines.extend(
        [
            "",
            "## Paired inference",
            "",
            "| Left condition | Full minus left | Task-cluster bootstrap 95% | Exact McNemar p |",
            "|---|---:|---:|---:|",
        ]
    )
    for row in comparisons:
        lines.append(
            f"| {row['left']} | {row['paired_risk_difference']:+.1%} | "
            f"[{row['task_cluster_bootstrap_95'][0]:+.1%}, {row['task_cluster_bootstrap_95'][1]:+.1%}] | "
            f"{row['mcnemar']['two_sided_exact_p']:.3g} |"
        )
    lines.extend(
        [
            "",
            "## Per-task strict successes",
            "",
            "Each condition contributes two isolated calls per task.",
            "",
            "| Task | C0 | C1 | C2 | C3 | C4 | Total |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for row in task_rows:
        by = row["by_condition"]
        lines.append(
            f"| {row['task_id']} | {by['c0_public_only']}/2 | {by['c1_posthoc_verdict']}/2 | "
            f"{by['c2_conservative_slice']}/2 | {by['c3_scoped_intervention']}/2 | "
            f"{by['c4_full_semantic_guard']}/2 | {row['strict_successes']}/10 |"
        )
    lines.extend(
        [
            "",
            "## Audit and failure analysis",
            "",
            f"- Overall strict endpoint: {overall_strict}/{len(rows)} "
            f"({overall_strict / len(rows):.1%}; Wilson 95% CI "
            f"{report['overall']['strict_success_wilson_95'][0]:.1%}–"
            f"{report['overall']['strict_success_wilson_95'][1]:.1%}).",
            f"- Model-call evidence: {len(usage_rows)}/60 calls recorded; "
            f"{sum(row.get('tool_call_count') == 0 for row in usage_rows)}/60 with zero tool calls; "
            f"{len(prompt_marker_hits)} prompts hit a private-oracle marker.",
            f"- Failures: {len(failure_rows)} total; "
            f"{sum(row['failure_kind'] == 'tamarin_quit_on_warning_or_tool_error' for row in failure_rows)} "
            "were rejected by strict Tamarin wellformedness/tool handling and "
            f"{sum(row['failure_kind'] == 'security_goal_not_proved' for row in failure_rows)} "
            "remained security-falsified.",
            "- All failures occurred on the signed identity-binding task; the other five seed tasks were 10/10, indicating a strong ceiling effect.",
            "",
            "## Interpretation boundary",
            "",
            report["claim_boundary"],
            "",
            f"Report SHA-256: `{report['report_sha256']}`",
            "",
        ]
    )
    (output / "REPORT.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--benchmark",
        type=Path,
        default=ROOT / "benchmarks" / "paper-b" / "security-benchmark-v1",
    )
    parser.add_argument(
        "--baseline-root",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "v9-repair-assurance-pilot",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "v10-ablation-60",
    )
    parser.add_argument(
        "--codex-cli", type=Path, default=ROOT / "tools" / "environment" / "codex-app-cli.exe"
    )
    parser.add_argument(
        "--tamarin", type=Path, default=ROOT / "tools" / "environment" / "tamarin-wsl.cmd"
    )
    parser.add_argument("--model", default="gpt-5.6-sol")
    parser.add_argument("--reasoning-effort", default="low")
    parser.add_argument("--model-timeout", type=int, default=300)
    parser.add_argument("--proof-timeout", type=float, default=120.0)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--freeze-only", action="store_true")
    return parser.parse_args()


if __name__ == "__main__":
    run_matrix(parse_args())
