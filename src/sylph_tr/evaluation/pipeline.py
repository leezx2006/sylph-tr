"""Generic staged pipeline and end-to-end benchmark reports."""

from __future__ import annotations

import csv
import json
import platform
import re
import shlex
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, Sequence

from sylph_tr import __version__
from sylph_tr.evaluation.preparation import CandidateSource
from sylph_tr.evaluation.schema import BenchmarkCase


class StageOutcome(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    UNKNOWN = "unknown"
    SKIPPED = "skipped"


@dataclass
class StageResult:
    name: str
    outcome: str
    observed_status: str
    expected_status: str
    duration_seconds: float
    diagnostic: str
    command: list[str]
    return_code: int | None
    stdout: str
    stderr: str
    details: dict[str, Any]


@dataclass(frozen=True)
class StageContext:
    case: BenchmarkCase
    candidate: CandidateSource


class BenchmarkStage(Protocol):
    name: str

    def run(self, context: StageContext) -> StageResult:
        ...


@dataclass
class BenchmarkCaseResult:
    case_id: str
    variant_id: str | None
    case_root: str
    model_path: str
    source_sha256: str
    project_sha256: str
    oracle_sha256: str
    overall_outcome: str
    stages: list[StageResult]


@dataclass
class BenchmarkRunSummary:
    total_cases: int
    passed_cases: int
    failed_cases: int
    unknown_cases: int
    reference_cases: int
    reference_passed: int
    variant_cases: int
    variant_passed: int
    syntax_passed: int
    wellformed_passed: int
    reachability_total: int
    reachability_verified: int
    executable_cases: int
    executability_skipped: int
    property_total: int
    property_evaluated: int
    property_correct: int
    verified_expected: int
    verified_correct: int
    falsified_expected: int
    falsified_correct: int
    semantic_total: int
    semantic_correct: int
    pr: float | None
    wfr: float | None
    er: float | None
    vra: float | None
    psr: float | None
    adr: float | None
    sc: float | None
    pipeline_pass_rate: float | None


def _rate(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def _overall_outcome(stages: Sequence[StageResult]) -> str:
    outcomes = {stage.outcome for stage in stages}
    if StageOutcome.FAILED.value in outcomes:
        return StageOutcome.FAILED.value
    if StageOutcome.UNKNOWN.value in outcomes:
        return StageOutcome.UNKNOWN.value
    if stages and all(stage.outcome == StageOutcome.PASSED.value for stage in stages):
        return StageOutcome.PASSED.value
    return StageOutcome.SKIPPED.value


def _skipped_obligations(
    case: BenchmarkCase,
    stage_name: str,
) -> list[dict[str, Any]]:
    if stage_name == "executability":
        obligations = case.reachability_obligations
    elif stage_name == "property_verification":
        obligations = case.property_obligations
    elif stage_name == "semantic_fidelity":
        return [
            {
                "id": constraint.constraint_id,
                "type": constraint.check_type,
                "category": "semantic_contract",
                "mandatory": constraint.mandatory,
                "expected": constraint.expected,
                "observed": "not_run",
                "matched": False,
            }
            for constraint in case.semantic_constraints
        ]
    else:
        return []
    return [
        {
            "id": obligation.obligation_id,
            "lemma": obligation.lemma,
            "category": obligation.category,
            "mandatory": obligation.mandatory,
            "expected": obligation.expected,
            "observed": "not_run",
            "matched": False,
        }
        for obligation in obligations
    ]


def _skipped_result(
    stage_name: str,
    previous: StageResult,
    case: BenchmarkCase,
) -> StageResult:
    return StageResult(
        name=stage_name,
        outcome=StageOutcome.SKIPPED.value,
        observed_status="not_run",
        expected_status="passed",
        duration_seconds=0.0,
        diagnostic=f"上游阶段 {previous.name} 的结果为 {previous.outcome}，本阶段未运行。",
        command=[],
        return_code=None,
        stdout="",
        stderr="",
        details={
            "blocked_by": previous.name,
            "obligations": _skipped_obligations(case, stage_name),
        },
    )


class BenchmarkPipeline:
    """Execute ordered validation stages with failure isolation and gating."""

    def __init__(self, stages: Sequence[BenchmarkStage]):
        if not stages:
            raise ValueError("pipeline 至少需要一个 stage")
        names = [stage.name for stage in stages]
        if len(names) != len(set(names)):
            raise ValueError("pipeline stage 名称必须唯一")
        self.stages = tuple(stages)

    def run_case(
        self,
        case: BenchmarkCase,
        candidate: CandidateSource,
    ) -> BenchmarkCaseResult:
        stages: list[StageResult] = []
        context = StageContext(case=case, candidate=candidate)
        for stage in self.stages:
            if stages and stages[-1].outcome != StageOutcome.PASSED.value:
                stages.append(_skipped_result(stage.name, stages[-1], case))
                continue
            try:
                stages.append(stage.run(context))
            except Exception as exc:  # Isolate evaluator defects to one case.
                stages.append(
                    StageResult(
                        name=stage.name,
                        outcome=StageOutcome.UNKNOWN.value,
                        observed_status="stage_error",
                        expected_status="passed",
                        duration_seconds=0.0,
                        diagnostic=f"{type(exc).__name__}: {exc}",
                        command=[],
                        return_code=None,
                        stdout="",
                        stderr="",
                        details={},
                    )
                )

        source_sha256 = ""
        project_sha256 = ""
        for stage in stages:
            source_sha256 = str(stage.details.get("source_sha256", source_sha256))
            project_sha256 = str(stage.details.get("project_sha256", project_sha256))
        return BenchmarkCaseResult(
            case_id=case.case_id,
            variant_id=case.variant_id,
            case_root=str(case.root),
            model_path=str(candidate.entry_path.resolve()),
            source_sha256=source_sha256,
            project_sha256=project_sha256,
            oracle_sha256=case.oracle_sha256,
            overall_outcome=_overall_outcome(stages),
            stages=stages,
        )

    def run(
        self,
        cases: Sequence[BenchmarkCase],
        *,
        candidates_dir: str | Path | None = None,
        jobs: int = 1,
    ) -> list[BenchmarkCaseResult]:
        resolved = [(case, case.resolve_candidate(candidates_dir)) for case in cases]
        if jobs <= 1:
            return [self.run_case(case, candidate) for case, candidate in resolved]

        by_case: dict[str, BenchmarkCaseResult] = {}
        with ThreadPoolExecutor(max_workers=jobs) as executor:
            futures = {
                executor.submit(self.run_case, case, candidate): case.case_id
                for case, candidate in resolved
            }
            for future in as_completed(futures):
                by_case[futures[future]] = future.result()
        return [by_case[case.case_id] for case, _ in resolved]


def summarize_run(results: Sequence[BenchmarkCaseResult]) -> BenchmarkRunSummary:
    total = len(results)
    overall = {outcome.value: 0 for outcome in StageOutcome}
    reference_cases = 0
    reference_passed = 0
    variant_cases = 0
    variant_passed = 0
    syntax_passed = 0
    wellformed_passed = 0
    reach_total = 0
    reach_verified = 0
    executable_cases = 0
    exec_skipped = 0
    property_total = 0
    property_evaluated = 0
    property_correct = 0
    verified_expected = 0
    verified_correct = 0
    falsified_expected = 0
    falsified_correct = 0
    semantic_total = 0
    semantic_correct = 0
    case_semantic_scores: list[float] = []
    case_property_scores: list[float] = []

    for result in results:
        overall[result.overall_outcome] += 1
        passed = result.overall_outcome == StageOutcome.PASSED.value
        if result.variant_id is None:
            reference_cases += 1
            reference_passed += int(passed)
        else:
            variant_cases += 1
            variant_passed += int(passed)
        stages = {stage.name: stage for stage in result.stages}
        layer1 = stages.get("syntax_wellformed")
        if layer1:
            syntax_passed += int(layer1.details.get("syntax_ok") is True)
            wellformed_passed += int(layer1.details.get("wellformed_ok") is True)
        layer2 = stages.get("executability")
        if layer2:
            obligations = layer2.details.get("obligations", [])
            reach_total += len(obligations)
            reach_verified += sum(
                item.get("observed") == "verified" for item in obligations
            )
            executable_cases += int(layer2.outcome == StageOutcome.PASSED.value)
            exec_skipped += int(layer2.outcome == StageOutcome.SKIPPED.value)
        layer3 = stages.get("property_verification")
        if layer3:
            obligations = layer3.details.get("obligations", [])
            property_total += len(obligations)
            evaluated = [
                item
                for item in obligations
                if item.get("observed") in {"verified", "falsified"}
            ]
            property_evaluated += len(evaluated)
            correct = sum(bool(item.get("matched")) for item in obligations)
            property_correct += correct
            if obligations:
                case_property_scores.append(correct / len(obligations))
            for item in obligations:
                if item.get("expected") == "verified":
                    verified_expected += 1
                    verified_correct += int(bool(item.get("matched")))
                elif item.get("expected") == "falsified":
                    falsified_expected += 1
                    falsified_correct += int(bool(item.get("matched")))
        layer4 = stages.get("semantic_fidelity")
        if layer4:
            obligations = layer4.details.get("obligations", [])
            semantic_total += len(obligations)
            correct = sum(bool(item.get("matched")) for item in obligations)
            semantic_correct += correct
            if obligations:
                case_semantic_scores.append(correct / len(obligations))

    vra = (
        round(sum(case_property_scores) / len(case_property_scores), 6)
        if case_property_scores
        else None
    )
    sc = (
        round(sum(case_semantic_scores) / len(case_semantic_scores), 6)
        if case_semantic_scores
        else None
    )
    return BenchmarkRunSummary(
        total_cases=total,
        passed_cases=overall[StageOutcome.PASSED.value],
        failed_cases=overall[StageOutcome.FAILED.value],
        unknown_cases=overall[StageOutcome.UNKNOWN.value],
        reference_cases=reference_cases,
        reference_passed=reference_passed,
        variant_cases=variant_cases,
        variant_passed=variant_passed,
        syntax_passed=syntax_passed,
        wellformed_passed=wellformed_passed,
        reachability_total=reach_total,
        reachability_verified=reach_verified,
        executable_cases=executable_cases,
        executability_skipped=exec_skipped,
        property_total=property_total,
        property_evaluated=property_evaluated,
        property_correct=property_correct,
        verified_expected=verified_expected,
        verified_correct=verified_correct,
        falsified_expected=falsified_expected,
        falsified_correct=falsified_correct,
        semantic_total=semantic_total,
        semantic_correct=semantic_correct,
        pr=_rate(syntax_passed, total),
        wfr=_rate(wellformed_passed, total),
        er=_rate(executable_cases, total),
        vra=vra,
        psr=_rate(verified_correct, verified_expected),
        adr=_rate(falsified_correct, falsified_expected),
        sc=sc,
        pipeline_pass_rate=_rate(overall[StageOutcome.PASSED.value], total),
    )


def _safe_name(case_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", case_id).strip("._") or "case"


def write_run_reports(
    output_dir: str | Path,
    results: Sequence[BenchmarkCaseResult],
    summary: BenchmarkRunSummary,
    *,
    toolchain: dict[str, Any],
    timeout_seconds: float,
    extra_args: Sequence[str],
    candidates_dir: str | Path | None,
    write_logs: bool = True,
) -> None:
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    metadata = {
        "schema_version": "2.0",
        "sylph_tr_version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "toolchain": toolchain,
        "timeout_seconds": timeout_seconds,
        "extra_args": list(extra_args),
        "candidates_dir": str(Path(candidates_dir).resolve()) if candidates_dir else None,
        "pipeline_stages": [stage.name for stage in results[0].stages] if results else [],
        "python_version": platform.python_version(),
        "platform": platform.platform(),
    }
    (out / "summary.json").write_text(
        json.dumps(
            {"metadata": metadata, "summary": asdict(summary)},
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    with (out / "per_case.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for result in results:
            handle.write(json.dumps(asdict(result), ensure_ascii=False) + "\n")

    fieldnames = [
        "case_id",
        "variant_id",
        "model_path",
        "source_sha256",
        "project_sha256",
        "oracle_sha256",
        "overall_outcome",
        "syntax_wellformed",
        "executability",
        "property_verification",
        "semantic_fidelity",
    ]
    with (out / "results.csv").open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for result in results:
            stages = {stage.name: stage.observed_status for stage in result.stages}
            writer.writerow(
                {
                    "case_id": result.case_id,
                    "variant_id": result.variant_id or "",
                    "model_path": result.model_path,
                    "source_sha256": result.source_sha256,
                    "project_sha256": result.project_sha256,
                    "oracle_sha256": result.oracle_sha256,
                    "overall_outcome": result.overall_outcome,
                    "syntax_wellformed": stages.get("syntax_wellformed", ""),
                    "executability": stages.get("executability", ""),
                    "property_verification": stages.get("property_verification", ""),
                    "semantic_fidelity": stages.get("semantic_fidelity", ""),
                }
            )

    logs_dir = out / "logs"
    if logs_dir.is_dir():
        for stale_log in logs_dir.glob("*.log"):
            stale_log.unlink()
    if not write_logs:
        return
    logs_dir.mkdir(exist_ok=True)
    for result in results:
        sections = [
            f"case_id: {result.case_id}",
            f"variant_id: {result.variant_id or ''}",
            f"model_path: {result.model_path}",
            f"source_sha256: {result.source_sha256}",
            f"project_sha256: {result.project_sha256}",
            f"oracle_sha256: {result.oracle_sha256}",
            f"overall_outcome: {result.overall_outcome}",
        ]
        for stage in result.stages:
            command = shlex.join(stage.command) if stage.command else ""
            sections.extend(
                [
                    "",
                    f"===== {stage.name} =====",
                    f"outcome: {stage.outcome}",
                    f"observed_status: {stage.observed_status}",
                    f"expected_status: {stage.expected_status}",
                    f"command: {command}",
                    f"return_code: {stage.return_code}",
                    f"duration_seconds: {stage.duration_seconds}",
                    f"diagnostic:\n{stage.diagnostic}",
                    f"details:\n{json.dumps(stage.details, ensure_ascii=False, indent=2)}",
                    f"----- stdout -----\n{stage.stdout}",
                    f"----- stderr -----\n{stage.stderr}",
                ]
            )
        (logs_dir / f"{_safe_name(result.case_id)}.log").write_text(
            "\n".join(sections) + "\n",
            encoding="utf-8",
        )
