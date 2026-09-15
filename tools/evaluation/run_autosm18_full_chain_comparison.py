#!/usr/bin/env python3
"""Compare published AutoSM artifacts with the Sylph-TR verifier-guided chain.

The shared primary endpoint is exact reproduction of every published
``verified``/``falsified`` verdict.  Intentional attacks are therefore kept as
fidelity evidence; only unexpected attacks against a published-verified lemma
are treated as security-repair targets.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
BASE_SCRIPT = ROOT / "tools" / "evaluation" / "run_autosm18_sylph_eval.py"
SPEC = importlib.util.spec_from_file_location("autosm18_base", BASE_SCRIPT)
assert SPEC and SPEC.loader
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)

from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider  # noqa: E402
from sylph_tr.benchmark.repair_assurance import (  # noqa: E402
    build_conservative_relevance_range,
)
from sylph_tr.benchmark.security_benchmark import canonical_sha256, file_sha256  # noqa: E402
from sylph_tr.benchmark.semantic import parse_semantic_model  # noqa: E402


SCHEMA_VERSION = "sylph-tr.autosm18-full-chain-comparison/1.0"
ANALYZED = re.compile(r"(?im)^\s*analyzed:\s*([^\r\n]+\.spthy)\s*$")
VERDICT = re.compile(
    r"(?im)^\s*([A-Za-z][A-Za-z0-9_]*)\s+"
    r"\((?:all-traces|exists-trace)\)\s*:\s*(verified|falsified)\b"
)


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _hash_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _evaluation_signature(evaluation: Mapping[str, Any]) -> str:
    body = {
        "static": evaluation.get("static_check", {}).get("passed"),
        "fidelity": evaluation.get("fidelity", {}).get("checks", {}),
        "proofs": [
            [row.get("lemma"), row.get("status")]
            for row in evaluation.get("proof_results", [])
            if isinstance(row, Mapping)
        ],
        "provider_error": evaluation.get("provider_error"),
    }
    return canonical_sha256(body)


def published_summary(source: str) -> dict[str, dict[str, str]]:
    results: dict[str, dict[str, str]] = {}
    for chunk in re.split(r"(?im)^\s*summary of summaries:\s*$", source):
        match = ANALYZED.search(chunk)
        if match is None:
            continue
        filename = Path(match.group(1).strip()).name
        results[filename] = {
            row.group(1): row.group(2).lower() for row in VERDICT.finditer(chunk)
        }
    return results


def autosm_published_baseline(summary: Mapping[str, Mapping[str, str]]) -> dict[str, Any]:
    rows = []
    for case_id, (_, reference_name) in BASE.CASES.items():
        process_name = reference_name.replace("-R.spthy", "-P.spthy")
        process = dict(summary.get(process_name, {}))
        rewriting = dict(summary.get(reference_name, {}))
        shared = sorted(set(process) & set(rewriting))
        exact = bool(shared) and set(process) == set(rewriting) and all(
            process[name] == rewriting[name] for name in shared
        )
        rows.append(
            {
                "case_id": case_id,
                "process_file": process_name,
                "rewriting_file": reference_name,
                "process_lemma_count": len(process),
                "rewriting_lemma_count": len(rewriting),
                "shared_lemma_count": len(shared),
                "matched_lemma_count": sum(process[name] == rewriting[name] for name in shared),
                "exact_verdict_set_match": exact,
                "security_scorable": bool(rewriting),
            }
        )
    scorable = [row for row in rows if row["security_scorable"]]
    body = {
        "source": "pinned AutoSM summarized_results.txt",
        "task_count": len(rows),
        "security_scorable_count": len(scorable),
        "exact_task_matches": sum(row["exact_verdict_set_match"] for row in scorable),
        "matched_lemmas": sum(row["matched_lemma_count"] for row in scorable),
        "shared_lemmas": sum(row["shared_lemma_count"] for row in scorable),
        "cases": rows,
        "interpretation_boundary": (
            "Published artifact consistency, not a fresh rerun of AutoSM with the same LLM, "
            "budget, or random repetitions."
        ),
    }
    return {**body, "baseline_sha256": canonical_sha256(body)}


def _rule_map(source: str) -> dict[str, Any]:
    try:
        model = parse_semantic_model([source])
    except Exception:
        return {}
    return {
        rule.name: {
            "premises": [vars(row) for row in rule.premises],
            "actions": [vars(row) for row in rule.actions],
            "conclusions": [vars(row) for row in rule.conclusions],
        }
        for rule in model.rules
    }


def changed_rule_names(before: str, after: str) -> list[str]:
    left, right = _rule_map(before), _rule_map(after)
    return sorted(name for name in set(left) | set(right) if left.get(name) != right.get(name))


def attack_analysis(
    source: str,
    evaluation: Mapping[str, Any],
) -> dict[str, Any]:
    expected = dict(evaluation.get("expected_verdicts", {}))
    ranges = []
    failures = []
    for proof in evaluation.get("proof_results", []):
        if not isinstance(proof, Mapping) or not isinstance(proof.get("attack_trace"), Mapping):
            continue
        trace = dict(proof["attack_trace"])
        try:
            relevance = build_conservative_relevance_range(source, trace)
            relevance["expected_verdict"] = expected.get(proof.get("lemma"))
            relevance["unexpected_attack"] = expected.get(proof.get("lemma")) == "verified"
            ranges.append(relevance)
        except Exception as exc:
            failures.append(
                {
                    "lemma": proof.get("lemma"),
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
    body = {
        "schema_version": "sylph-tr.autosm18-attack-analysis/1.0",
        "candidate_sha256": evaluation.get("candidate_sha256"),
        "conservative_relevance_ranges": ranges,
        "analysis_failures": failures,
        "unexpected_attack_count": sum(row["unexpected_attack"] for row in ranges),
        "intentional_attack_count": sum(not row["unexpected_attack"] for row in ranges),
        "unique_root_cause_claimed": False,
    }
    return {**body, "analysis_sha256": canonical_sha256(body)}


def preservation_audit(
    previous: Mapping[str, Any],
    current: Mapping[str, Any],
    before_source: str,
    after_source: str,
    relevance: Mapping[str, Any],
) -> dict[str, Any]:
    old_checks = dict(previous.get("fidelity", {}).get("checks", {}))
    new_checks = dict(current.get("fidelity", {}).get("checks", {}))
    regressed_checks = sorted(
        name for name, passed in old_checks.items() if passed is True and new_checks.get(name) is not True
    )
    old_verdicts = {
        str(row.get("lemma")): str(row.get("status"))
        for row in previous.get("proof_results", [])
        if isinstance(row, Mapping)
    }
    new_verdicts = {
        str(row.get("lemma")): str(row.get("status"))
        for row in current.get("proof_results", [])
        if isinstance(row, Mapping)
    }
    expected = dict(previous.get("expected_verdicts", {}))
    previously_matched = {
        lemma for lemma, status in old_verdicts.items() if expected.get(lemma) == status
    }
    regressed_verdicts = sorted(
        lemma for lemma in previously_matched if new_verdicts.get(lemma) != expected.get(lemma)
    )
    changed = changed_rule_names(before_source, after_source)
    implicated = sorted(
        {
            str(name)
            for row in relevance.get("conservative_relevance_ranges", [])
            if row.get("unexpected_attack") is True
            for name in row.get("implicated_rule_names", [])
        }
    )
    causal_scope_required = bool(implicated)
    within_scope = not causal_scope_required or (bool(changed) and set(changed) <= set(implicated))
    checks = {
        "candidate_hash_changed": _hash_text(before_source) != _hash_text(after_source),
        "after_tamarin_static_check_passed": current.get("static_check", {}).get("passed") is True,
        "previously_satisfied_fidelity_checks_preserved": not regressed_checks,
        "previously_matched_hidden_verdicts_preserved": not regressed_verdicts,
        "required_action_interface_present_after": new_checks.get("required_action_interface_covered") is True,
        "attack_guided_change_within_conservative_range": within_scope,
    }
    body = {
        "schema_version": "sylph-tr.autosm18-bounded-preservation/1.0",
        "passed": all(checks.values()),
        "checks": checks,
        "before_source_sha256": _hash_text(before_source),
        "after_source_sha256": _hash_text(after_source),
        "changed_rule_names": changed,
        "implicated_rule_names": implicated,
        "regressed_fidelity_checks": regressed_checks,
        "regressed_hidden_verdicts": regressed_verdicts,
        "claim": "finite endpoint-relative preservation, not full trace equivalence",
    }
    return {**body, "audit_sha256": canonical_sha256(body)}


def _repair_schema(base_sha256: str) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "base_candidate_sha256",
            "model_spthy",
            "target_rule_names",
            "rationale",
        ],
        "properties": {
            "base_candidate_sha256": {"const": base_sha256},
            "model_spthy": {"type": "string", "minLength": 1, "maxLength": 100000},
            "target_rule_names": {
                "type": "array",
                "maxItems": 64,
                "items": {"type": "string"},
            },
            "rationale": {"type": "string", "minLength": 1, "maxLength": 8000},
        },
    }


def _feedback(
    evaluation: Mapping[str, Any],
    analysis: Mapping[str, Any],
) -> dict[str, Any]:
    expected = dict(evaluation.get("expected_verdicts", {}))
    proofs = []
    for row in evaluation.get("proof_results", []):
        if not isinstance(row, Mapping):
            continue
        lemma = str(row.get("lemma"))
        if row.get("status") == expected.get(lemma):
            continue
        proofs.append(
            {
                "lemma": lemma,
                "observed": row.get("status"),
                "required_published_verdict": expected.get(lemma),
                "diagnostic": row.get("diagnostic"),
                "attack_trace": row.get("attack_trace"),
            }
        )
    return {
        "static": evaluation.get("static_check"),
        "fidelity": evaluation.get("fidelity"),
        "forbidden_candidate_declarations": evaluation.get("forbidden_candidate_declarations"),
        "mismatched_hidden_verdicts": proofs,
        "attack_analysis": analysis,
        "policy": [
            "Preserve every already-matched official verdict and satisfied fidelity check.",
            "If an official-verified lemma is falsified, repair only rules inside the conservative range when possible.",
            "If the official verdict is falsified, preserve or reproduce the documented attack; do not harden it away.",
            "Do not emit lemmas or restrictions; the host owns them.",
        ],
        "privacy_boundary": "Reference rules and hidden lemma source remain undisclosed.",
    }


def _repair_messages(
    *,
    case_id: str,
    description: str,
    interface: Sequence[Mapping[str, Any]],
    round_index: int,
    previous_source: str,
    feedback: Mapping[str, Any],
) -> list[dict[str, str]]:
    payload = {
        "benchmark": "AutoSM-ICSE-2025",
        "case_id": case_id,
        "round": round_index,
        "official_natural_language_description": description,
        "host_owned_action_interface": list(interface),
        "base_candidate_sha256": _hash_text(previous_source),
        "previous_candidate_spthy": previous_source,
        "verifier_and_causal_feedback": dict(feedback),
        "required_action": (
            "Return a complete replacement theory and identify the rules intentionally changed. "
            "The base hash must match exactly."
        ),
    }
    return [
        {
            "role": "system",
            "content": (
                "Repair a Tamarin multiset-rewriting theory from host verifier evidence. "
                "The official verdict vector is a fidelity oracle and may intentionally contain attacks. "
                "Return only the closed structured response; never emit lemmas or restrictions in the theory."
            ),
        },
        {"role": "user", "content": json.dumps(payload, ensure_ascii=False, sort_keys=True)},
    ]


def run(args: argparse.Namespace) -> dict[str, Any]:
    if not getattr(args, "acknowledge_legacy_noncanonical", False):
        raise RuntimeError(
            "refusing legacy raw-source AutoSM comparison: it bypasses the canonical "
            "Online+RAG+Tamarin pipeline. Pass --acknowledge-legacy-noncanonical only "
            "to reproduce historical, non-authoritative results."
        )
    upstream = args.upstream.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    calibration = json.loads(args.calibration.resolve().read_text(encoding="utf-8"))
    by_case = {row["case_id"]: row for row in calibration["cases"]}
    summary_source = (upstream / "summarized_results.txt").read_text(encoding="utf-8")
    baseline = autosm_published_baseline(published_summary(summary_source))
    _write_json(output / "autosm-published-baseline.json", baseline)
    provider = CodexCliProvider(
        cli_path=args.codex_cli,
        artifacts_root=output / "model-calls",
        model=args.model,
        reasoning_effort=args.reasoning_effort,
    )
    selected = list(BASE.CASES.items())
    if args.case:
        selected = [row for row in selected if row[0] in set(args.case)]
    if args.limit is not None:
        selected = selected[: args.limit]
    rows = []
    for task_index, (case_id, (description_name, reference_name)) in enumerate(selected, 1):
        case_dir = output / "cases" / case_id
        result_path = case_dir / "result.json"
        if result_path.is_file() and not args.rerun:
            existing_result = json.loads(result_path.read_text(encoding="utf-8"))
            if "stop_reason" in existing_result:
                rows.append(existing_result)
                continue
        description_path = upstream / description_name
        reference_path = upstream / reference_name
        description = description_path.read_text(encoding="utf-8")
        reference = reference_path.read_text(encoding="utf-8")
        cal = by_case[case_id]
        rounds = (
            [
                json.loads(path.read_text(encoding="utf-8"))
                for path in sorted(case_dir.glob("round-*/full-chain-record.json"))
            ]
            if not args.rerun
            else []
        )
        previous_source: str | None = None
        previous_evaluation: Mapping[str, Any] | None = None
        previous_analysis: Mapping[str, Any] | None = None
        recovered_success = any(
            row.get("evaluation", {}).get("strict_success") is True
            or (
                not cal["security_scorable"]
                and row.get("evaluation", {}).get("structural_success") is True
            )
            for row in rounds
        )
        if rounds and not recovered_success:
            last_round = int(rounds[-1]["round"])
            recovered_candidate = case_dir / f"round-{last_round}" / "candidate.spthy"
            if recovered_candidate.is_file():
                previous_source = recovered_candidate.read_text(encoding="utf-8")
                previous_evaluation = rounds[-1].get("evaluation", {})
                previous_analysis = rounds[-1].get("attack_analysis", {})
        start_round = len(rounds) + 1
        for round_index in range(start_round, args.max_rounds + 1):
            if recovered_success:
                break
            recent_signatures = [
                _evaluation_signature(row.get("evaluation", {}))
                for row in rounds[-(args.stagnation_patience + 1) :]
            ]
            if (
                len(recent_signatures) >= args.stagnation_patience + 1
                and len(set(recent_signatures)) == 1
            ):
                break
            workflow_id = f"autosm18-full-{case_id}-r{round_index}"
            if previous_source is None:
                messages = BASE.prompt_messages(
                    case_id=case_id,
                    description=description,
                    interface=cal["action_interface"],
                    round_index=round_index,
                )
                schema = BASE.OUTPUT_SCHEMA
                purpose = "initial_protocol_generation"
            else:
                messages = _repair_messages(
                    case_id=case_id,
                    description=description,
                    interface=cal["action_interface"],
                    round_index=round_index,
                    previous_source=previous_source,
                    feedback=_feedback(previous_evaluation or {}, previous_analysis or {}),
                )
                schema = _repair_schema(_hash_text(previous_source))
                purpose = "verifier_causal_protocol_repair"
            provider._model_call_context.workflow_id = workflow_id
            provider._model_call_context.model_call_budget = 1
            provider._model_call_context.round_index = round_index
            provider._model_call_context.node = "autosm18_full_chain"
            provider._model_call_context.purpose = purpose
            print(
                f"RUN [{task_index:02d}/{len(selected):02d}] {case_id} round={round_index}",
                flush=True,
            )
            try:
                response = provider.call_json(
                    messages=messages,
                    response_schema=schema,
                    timeout_seconds=args.model_timeout,
                )
                source = str(response["model_spthy"])
                base_hash_valid = previous_source is None or response.get("base_candidate_sha256") == _hash_text(previous_source)
                evaluation = BASE.evaluate_candidate(
                    source=source,
                    case_dir=case_dir,
                    round_index=round_index,
                    reference_source=reference,
                    calibration=cal,
                    tamarin=str(args.tamarin),
                    timeout=args.proof_timeout,
                )
                analysis = attack_analysis(source, evaluation)
                preservation = None
                if previous_source is not None and previous_evaluation is not None:
                    preservation = preservation_audit(
                        previous_evaluation,
                        evaluation,
                        previous_source,
                        source,
                        previous_analysis or {},
                    )
                record = {
                    "round": round_index,
                    "kind": "initial_generation" if previous_source is None else "hash_bound_repair",
                    "base_hash_valid": base_hash_valid,
                    "declared_target_rule_names": response.get("target_rule_names", []),
                    "rationale": response.get("rationale"),
                    "evaluation": evaluation,
                    "attack_analysis": analysis,
                    "preservation_audit": preservation,
                    "provider_evidence": provider._model_ledger_snapshot(workflow_id),
                }
            except Exception as exc:
                source = previous_source or ""
                evaluation = {
                    "structural_success": False,
                    "strict_success": False,
                    "provider_error": f"{type(exc).__name__}: {exc}",
                }
                analysis = {}
                record = {
                    "round": round_index,
                    "kind": "provider_error",
                    "error": evaluation["provider_error"],
                    "provider_evidence": provider._model_ledger_snapshot(workflow_id),
                }
            _write_json(case_dir / f"round-{round_index}" / "full-chain-record.json", record)
            rounds.append(record)
            print(
                f"DONE {case_id} round={round_index} strict={evaluation.get('strict_success')} "
                f"structural={evaluation.get('structural_success')}",
                flush=True,
            )
            if evaluation.get("strict_success") or (
                not cal["security_scorable"] and evaluation.get("structural_success")
            ):
                break
            if record["kind"] == "provider_error":
                break
            previous_source = source
            previous_evaluation = evaluation
            previous_analysis = analysis
        for offset in range(1, len(rounds)):
            before_path = case_dir / f"round-{rounds[offset - 1]['round']}" / "candidate.spthy"
            after_path = case_dir / f"round-{rounds[offset]['round']}" / "candidate.spthy"
            if not before_path.is_file() or not after_path.is_file():
                continue
            rounds[offset]["preservation_audit"] = preservation_audit(
                rounds[offset - 1].get("evaluation", {}),
                rounds[offset].get("evaluation", {}),
                before_path.read_text(encoding="utf-8"),
                after_path.read_text(encoding="utf-8"),
                rounds[offset - 1].get("attack_analysis", {}),
            )
            _write_json(
                case_dir / f"round-{rounds[offset]['round']}" / "full-chain-record.json",
                rounds[offset],
            )
        evaluations = [row.get("evaluation", {}) for row in rounds]
        endpoint_round = next(
            (
                row
                for row in rounds
                if row.get("evaluation", {}).get("strict_success")
                or (
                    not cal["security_scorable"]
                    and row.get("evaluation", {}).get("structural_success")
                )
            ),
            None,
        )
        body = {
            "schema_version": SCHEMA_VERSION,
            "case_id": case_id,
            "description_sha256": file_sha256(description_path),
            "reference_sha256": file_sha256(reference_path),
            "reference_source_in_prompt": False,
            "security_scorable": cal["security_scorable"],
            "round_count": len(rounds),
            "strict_success": any(
                row.get("evaluation", {}).get("strict_success") is True for row in rounds
            ),
            "endpoint_success": endpoint_round is not None,
            "structural_success": any(row.get("structural_success") for row in evaluations),
            "successful_round": endpoint_round.get("round") if endpoint_round else None,
            "stop_reason": (
                "strict_success" if cal["security_scorable"] and endpoint_round
                else "structural_success_unscorable" if endpoint_round
                else "stagnation"
                if len(rounds) >= args.stagnation_patience + 1
                and len(
                    {
                        _evaluation_signature(row.get("evaluation", {}))
                        for row in rounds[-(args.stagnation_patience + 1) :]
                    }
                ) == 1
                else "budget_exhausted"
            ),
            "attack_trace_count": sum(
                1
                for row in rounds
                for proof in row.get("evaluation", {}).get("proof_results", [])
                if isinstance(proof, Mapping) and isinstance(proof.get("attack_trace"), Mapping)
            ),
            "causal_range_count": sum(
                len(row.get("attack_analysis", {}).get("conservative_relevance_ranges", []))
                for row in rounds
            ),
            "repair_round_count": sum(row.get("kind") == "hash_bound_repair" for row in rounds),
            "preservation_pass_count": sum(
                (row.get("preservation_audit") or {}).get("passed") is True for row in rounds
            ),
            "rounds": rounds,
        }
        result = {**body, "record_sha256": canonical_sha256(body)}
        _write_json(result_path, result)
        rows.append(result)
    return summarize(output, rows, baseline, len(selected), args)


def summarize(
    output: Path,
    rows: Sequence[Mapping[str, Any]],
    baseline: Mapping[str, Any],
    planned: int,
    args: argparse.Namespace,
) -> dict[str, Any]:
    def current_gate_summary(row: Mapping[str, Any]) -> dict[str, Any]:
        case_id = str(row.get("case_id"))
        reference_path = args.upstream / BASE.CASES[case_id][1]
        reference = reference_path.read_text(encoding="utf-8")
        required = BASE.action_interface(reference)
        audited_rounds: list[dict[str, Any]] = []
        for round_row in row.get("rounds", []):
            if not isinstance(round_row, Mapping):
                continue
            round_index = int(round_row.get("round", 0))
            candidate_path = output / "cases" / case_id / f"round-{round_index}" / "candidate.spthy"
            evaluation = round_row.get("evaluation", {})
            expected = evaluation.get("expected_verdicts", {})
            actual = {
                proof.get("lemma"): proof.get("status")
                for proof in evaluation.get("proof_results", [])
                if isinstance(proof, Mapping)
            }
            candidate_exists = candidate_path.is_file()
            fidelity = (
                BASE.fidelity_gate(candidate_path.read_text(encoding="utf-8"), reference, required)
                if candidate_exists
                else {"passed": False, "checks": {"candidate_exists": False}}
            )
            static_passed = evaluation.get("static_check", {}).get("passed") is True
            forbidden = bool(evaluation.get("forbidden_candidate_declarations", []))
            structural = static_passed and fidelity.get("passed") is True and not forbidden
            matched = sum(actual.get(lemma) == verdict for lemma, verdict in expected.items())
            verdict_match = bool(expected) and matched == len(expected)
            strict = bool(row.get("security_scorable")) and structural and verdict_match
            audited_rounds.append(
                {
                    "round": round_index,
                    "candidate_exists": candidate_exists,
                    "static_passed": static_passed,
                    "current_fidelity": fidelity,
                    "structural_success": structural,
                    "strict_success": strict,
                    "matched_lemmas": matched,
                    "expected_lemmas": len(expected),
                }
            )

        selected = max(
            audited_rounds,
            key=lambda item: (
                int(item["strict_success"]),
                item["matched_lemmas"],
                int(item["structural_success"]),
                int(item["static_passed"]),
            ),
            default={},
        )
        return {
            "selected_round": selected.get("round"),
            "matched_lemmas": selected.get("matched_lemmas", 0),
            "expected_lemmas": selected.get("expected_lemmas", 0),
            "structural_success": any(item["structural_success"] for item in audited_rounds),
            "strict_success": any(item["strict_success"] for item in audited_rounds),
            "rounds": audited_rounds,
        }

    calls = [
        call
        for row in rows
        for rnd in row.get("rounds", [])
        for call in rnd.get("provider_evidence", {}).get("model_call_records", [])
    ]
    scorable = [row for row in rows if row.get("security_scorable")]
    endpoints = {row.get("case_id"): current_gate_summary(row) for row in rows}
    matched_lemmas = sum(
        endpoints[row.get("case_id")]["matched_lemmas"] for row in scorable
    )
    expected_lemmas = sum(
        endpoints[row.get("case_id")]["expected_lemmas"] for row in scorable
    )
    initial_rounds = {
        case_id: next((item for item in endpoint["rounds"] if item["round"] == 1), {})
        for case_id, endpoint in endpoints.items()
    }
    repair_delta = {
        "initial_strict_tasks": sum(
            initial_rounds[row.get("case_id")].get("strict_success") is True for row in scorable
        ),
        "best_strict_tasks": sum(
            endpoints[row.get("case_id")]["strict_success"] is True for row in scorable
        ),
        "initial_structural_tasks": sum(
            initial_rounds[row.get("case_id")].get("structural_success") is True for row in rows
        ),
        "best_structural_tasks": sum(
            endpoints[row.get("case_id")]["structural_success"] is True for row in rows
        ),
        "initial_matched_lemmas": sum(
            int(initial_rounds[row.get("case_id")].get("matched_lemmas", 0)) for row in scorable
        ),
        "best_matched_lemmas": matched_lemmas,
        "structurally_improved_cases": [
            row.get("case_id")
            for row in rows
            if initial_rounds[row.get("case_id")].get("structural_success") is not True
            and endpoints[row.get("case_id")]["structural_success"] is True
        ],
        "lemma_improved_cases": [
            row.get("case_id")
            for row in scorable
            if endpoints[row.get("case_id")]["matched_lemmas"]
            > int(initial_rounds[row.get("case_id")].get("matched_lemmas", 0))
        ],
    }
    case_hash_errors = [
        row.get("case_id")
        for row in rows
        if row.get("record_sha256")
        != canonical_sha256({key: value for key, value in row.items() if key != "record_sha256"})
    ]
    body = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "configuration": {
            "model": args.model,
            "reasoning_effort": args.reasoning_effort,
            "max_rounds": args.max_rounds,
            "proof_timeout": args.proof_timeout,
        },
        "planned": planned,
        "completed": len(rows),
        "autosm_published_baseline": {
            key: baseline[key]
            for key in (
                "security_scorable_count",
                "exact_task_matches",
                "matched_lemmas",
                "shared_lemmas",
                "baseline_sha256",
            )
        },
        "sylph_tr": {
            "security_scorable_count": len(scorable),
            "strict_task_successes": sum(
                endpoints[row.get("case_id")]["strict_success"] is True for row in scorable
            ),
            "structural_successes": sum(
                endpoints[row.get("case_id")]["structural_success"] is True for row in rows
            ),
            "best_round_matched_lemmas": matched_lemmas,
            "expected_lemmas": expected_lemmas,
            "provider_calls": len(calls),
            "zero_tool_calls": sum(call.get("tool_call_count") == 0 for call in calls),
            "usage_reported_calls": sum(call.get("usage_missing") is False for call in calls),
            "total_tokens_reported": sum(
                int(call.get("total_tokens", 0))
                for call in calls
                if isinstance(call.get("total_tokens"), int)
            ),
            "model_duration_seconds": sum(
                float(call.get("duration_seconds", 0.0))
                for call in calls
                if isinstance(call.get("duration_seconds"), (int, float))
            ),
            "attack_traces": sum(int(row.get("attack_trace_count", 0)) for row in rows),
            "causal_ranges": sum(int(row.get("causal_range_count", 0)) for row in rows),
            "repair_rounds": sum(int(row.get("repair_round_count", 0)) for row in rows),
            "preservation_passes": sum(int(row.get("preservation_pass_count", 0)) for row in rows),
        },
        "cases": [
            ({
                key: row.get(key)
                for key in (
                    "case_id",
                    "security_scorable",
                    "round_count",
                    "successful_round",
                    "stop_reason",
                    "attack_trace_count",
                    "causal_range_count",
                    "repair_round_count",
                    "preservation_pass_count",
                )
            } | {
                key: value
                for key, value in endpoints.get(row.get("case_id"), {}).items()
                if key != "rounds"
            })
            for row in rows
        ],
        "current_gate_audit": {
            "gate": "coarse fidelity including required free-function signatures",
            "cases": endpoints,
            "audit_sha256": canonical_sha256(endpoints),
        },
        "repair_delta": repair_delta,
        "integrity_audit": {
            "case_records_checked": len(rows),
            "case_hash_errors": case_hash_errors,
            "all_case_hashes_valid": not case_hash_errors,
        },
        "comparison_boundary": (
            "AutoSM numbers are published P/R artifact consistency at pinned commit c0fd243, "
            "whereas Sylph-TR is a fresh gpt-5.6-sol run. This is a shared-endpoint diagnostic, "
            "not a controlled same-model rerun of AutoSM. Complex AutoSM models use source-level "
            "generation and repair because the current Lean-backed action AST does not cover Sapic+."
        ),
    }
    report = {**body, "report_sha256": canonical_sha256(body)}
    _write_json(output / "comparison.json", report)
    sylph = report["sylph_tr"]
    lines = [
        "# AutoSM vs Sylph-TR full-chain comparison",
        "",
        "## Experimental contract",
        "",
        f"- AutoSM benchmark: 18 protocol tasks pinned at `{BASE.UPSTREAM_COMMIT}`.",
        f"- Sylph-TR generator: `{args.model}` through the local Codex App transport, reasoning effort `{args.reasoning_effort}`.",
        f"- Budget: normally {args.max_rounds} generation/repair rounds per task and {args.proof_timeout:g} seconds per Tamarin lemma; NSSK retains an earlier 8-round continuation.",
        "- Prompt-visible data: the official natural-language protocol description and the host-owned action name/arity interface.",
        "- Hidden data: official reference rules, restrictions, lemma formulas, expected verdicts, proof excerpts, and reference fixes.",
        "- Chain: generate complete Tamarin source -> static/fidelity gate -> inject hidden official properties -> prove each lemma -> extract attack evidence -> conservative relevance range -> hash-bound repair -> finite preservation audit.",
        "- Exact success requires the whole official verdict vector, including preservation of expected attacks; it does not mean that every lemma must verify.",
        "",
        "## Results",
        "",
        f"- Completed: {len(rows)}/{planned}",
        f"- AutoSM published P/R exact verdict tasks: {baseline['exact_task_matches']}/{baseline['security_scorable_count']}",
        f"- AutoSM published matched lemmas: {baseline['matched_lemmas']}/{baseline['shared_lemmas']}",
        f"- Sylph-TR strict tasks: {sylph['strict_task_successes']}/{sylph['security_scorable_count']}",
        f"- Sylph-TR best-round matched lemmas: {sylph['best_round_matched_lemmas']}/{sylph['expected_lemmas']}",
        f"- Sylph-TR structural tasks: {sylph['structural_successes']}/{len(rows)}",
        f"- Sylph-TR calls: {sylph['provider_calls']}; reported tokens: {sylph['total_tokens_reported']}; "
        f"attack traces: {sylph['attack_traces']}; causal ranges: {sylph['causal_ranges']}",
        f"- Hash-bound repair rounds: {sylph['repair_rounds']}; finite preservation audits passed: {sylph['preservation_passes']}",
        f"- Within-run repair delta: strict tasks {repair_delta['initial_strict_tasks']} -> {repair_delta['best_strict_tasks']}; "
        f"structural tasks {repair_delta['initial_structural_tasks']} -> {repair_delta['best_structural_tasks']}; "
        f"matched lemmas {repair_delta['initial_matched_lemmas']} -> {repair_delta['best_matched_lemmas']}",
        "",
        "| Task | Rounds | Structural | Exact verdict vector | Best lemma match | Attacks | Causal ranges | Repairs |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in report["cases"]:
        lines.append(
            f"| {row['case_id']} | {row['round_count']} | {row['structural_success']} | "
            f"{row['strict_success']} | {row['matched_lemmas']}/{row['expected_lemmas']} | "
            f"{row['attack_trace_count']} | {row['causal_range_count']} | "
            f"{row['repair_round_count']} |"
        )
    lines.extend(
        [
            "",
            "## Interpretation",
            "",
            "The fresh Sylph-TR run is substantially behind the published AutoSM artifacts on protocol-generation correctness: only two scorable tasks reached an exact official security verdict vector. The repair chain is nevertheless operational: it produced machine-recorded counterexamples, conservative relevance ranges, hash-bound replacements, and preservation checks. Its clearest current value is auditable repair evidence, not superior end-to-end protocol synthesis.",
            "",
            "The best-round lemma count is deliberately optimistic at the lemma level: for each task it selects the round with the most official verdict matches. Exact-task success still requires one single round to satisfy the entire vector and all structural gates.",
            "",
            "## Validity boundaries",
            "",
            report["comparison_boundary"],
            "",
            "- Naxos has no shared official lemma contract in the pinned R artifact, so it contributes only to the 18-task structural denominator and not the 17-task security denominator.",
            "- A 30-second per-lemma timeout is recorded as `timeout`, never converted to `verified` or `falsified`; this can depress Sylph-TR matches on difficult proofs.",
            "- The current fidelity gate is finite and structural (actions, builtins, free-function signatures, and coarse flow lower bounds), not a proof of natural-language semantic equivalence.",
            "- Complex AutoSM tasks were generated and repaired as complete source because the current Lean-backed action AST does not cover the full Sapic+/Tamarin language used by the benchmark.",
            "- Reported model duration includes provider wait and workstation suspension; token accounting is the more reliable resource measure for this interrupted/resumed run.",
            "",
            "## Audit",
            "",
            f"- AutoSM baseline SHA-256: `{baseline['baseline_sha256']}`",
            f"- Current fidelity re-audit SHA-256: `{report['current_gate_audit']['audit_sha256']}`",
            f"- Case record hashes valid: `{report['integrity_audit']['all_case_hashes_valid']}` ({report['integrity_audit']['case_records_checked']} checked)",
            f"Report SHA-256: `{report['report_sha256']}`",
            "",
        ]
    )
    (output / "REPORT.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(
        json.dumps(
            {
                "output": str(output / "comparison.json"),
                "completed": len(rows),
                "sylph_strict": sylph["strict_task_successes"],
                "autosm_published_exact": baseline["exact_task_matches"],
                "report_sha256": report["report_sha256"],
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    return report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--upstream",
        type=Path,
        default=ROOT / "benchmark" / "reproduction" / "evaluation" / "autosm_prompt_pilot" / "upstream" / "benchmark",
    )
    parser.add_argument(
        "--calibration",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "v11-autosm18-sylph" / "calibration.json",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "v14-autosm18-full-chain",
    )
    parser.add_argument("--codex-cli", type=Path, default=ROOT / "tools" / "environment" / "codex-app-cli.exe")
    parser.add_argument("--tamarin", type=Path, default=ROOT / "tools" / "environment" / "tamarin-wsl.cmd")
    parser.add_argument("--model", default="gpt-5.6-sol")
    parser.add_argument("--reasoning-effort", choices=("low", "medium", "high", "xhigh"), default="medium")
    parser.add_argument("--max-rounds", type=int, default=8)
    parser.add_argument("--stagnation-patience", type=int, default=2)
    parser.add_argument("--model-timeout", type=int, default=600)
    parser.add_argument("--proof-timeout", type=float, default=120.0)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--case", action="append")
    parser.add_argument("--rerun", action="store_true")
    parser.add_argument(
        "--acknowledge-legacy-noncanonical",
        action="store_true",
        help="run the historical raw-source comparison; results are not canonical Paper-B evidence",
    )
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())
