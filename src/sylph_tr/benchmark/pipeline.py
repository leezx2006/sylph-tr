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

from .. import __version__
from .schema import BenchmarkCase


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
    model_path: Path


class BenchmarkStage(Protocol):
    """A pipeline stage. New validation layers implement this small contract."""

    name: str

    def run(self, context: StageContext) -> StageResult:
        ...


@dataclass
class BenchmarkCaseResult:
    case_id: str
    case_root: str
    model_path: str
    source_sha256: str
    overall_outcome: str
    stages: list[StageResult]


@dataclass
class BenchmarkRunSummary:
    total_cases: int
    passed_cases: int
    failed_cases: int
    unknown_cases: int
    syntax_passed: int
    wellformed_passed: int
    executability_evaluated: int
    executable_verified: int
    executability_falsified: int
    executability_skipped: int
    pr: float | None
    wfr: float | None
    er: float | None
    er_evaluated: float | None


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


def _skipped_result(stage_name: str, previous: StageResult) -> StageResult:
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
        details={"blocked_by": previous.name},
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

    def run_case(self, case: BenchmarkCase, model_path: Path) -> BenchmarkCaseResult:
        stages: list[StageResult] = []
        context = StageContext(case=case, model_path=model_path.resolve())
        for stage in self.stages:
            if stages and stages[-1].outcome != StageOutcome.PASSED.value:
                stages.append(_skipped_result(stage.name, stages[-1]))
                continue
            try:
                stages.append(stage.run(context))
            except Exception as exc:  # Keep one broken case from aborting the run.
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
        for stage in stages:
            source_sha256 = str(stage.details.get("source_sha256", source_sha256))
        return BenchmarkCaseResult(
            case_id=case.case_id,
            case_root=str(case.root),
            model_path=str(model_path.resolve()),
            source_sha256=source_sha256,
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
        resolved = [(case, case.resolve_model(candidates_dir)) for case in cases]
        if jobs <= 1:
            return [self.run_case(case, model) for case, model in resolved]

        by_case: dict[str, BenchmarkCaseResult] = {}
        with ThreadPoolExecutor(max_workers=jobs) as executor:
            futures = {
                executor.submit(self.run_case, case, model): case.case_id
                for case, model in resolved
            }
            for future in as_completed(futures):
                by_case[futures[future]] = future.result()
        return [by_case[case.case_id] for case, _ in resolved]


def summarize_run(results: Sequence[BenchmarkCaseResult]) -> BenchmarkRunSummary:
    total = len(results)
    overall = {outcome.value: 0 for outcome in StageOutcome}
    syntax_passed = 0
    wellformed_passed = 0
    verified = 0
    falsified = 0
    exec_skipped = 0

    for result in results:
        overall[result.overall_outcome] += 1
        stages = {stage.name: stage for stage in result.stages}
        layer1 = stages.get("syntax_wellformed")
        if layer1:
            syntax_passed += int(layer1.details.get("syntax_ok") is True)
            wellformed_passed += int(layer1.details.get("wellformed_ok") is True)
        layer2 = stages.get("executability")
        if layer2:
            verified += int(layer2.observed_status == "verified")
            falsified += int(layer2.observed_status == "falsified")
            exec_skipped += int(layer2.outcome == StageOutcome.SKIPPED.value)

    evaluated = verified + falsified
    return BenchmarkRunSummary(
        total_cases=total,
        passed_cases=overall[StageOutcome.PASSED.value],
        failed_cases=overall[StageOutcome.FAILED.value],
        unknown_cases=overall[StageOutcome.UNKNOWN.value],
        syntax_passed=syntax_passed,
        wellformed_passed=wellformed_passed,
        executability_evaluated=evaluated,
        executable_verified=verified,
        executability_falsified=falsified,
        executability_skipped=exec_skipped,
        pr=_rate(syntax_passed, total),
        wfr=_rate(wellformed_passed, total),
        er=_rate(verified, total),
        er_evaluated=_rate(verified, evaluated),
    )


def _safe_name(case_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", case_id).strip("._") or "case"


def write_run_reports(
    output_dir: str | Path,
    results: Sequence[BenchmarkCaseResult],
    summary: BenchmarkRunSummary,
    *,
    tamarin_version: str,
    tamarin_binary: str,
    timeout_seconds: float,
    extra_args: Sequence[str],
    candidates_dir: str | Path | None,
    write_logs: bool = True,
) -> None:
    """Write reproducible run metadata, structured results, CSV, and raw logs."""

    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    metadata = {
        "schema_version": "1.0",
        "sylph_tr_version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tamarin_version": tamarin_version,
        "tamarin_binary": tamarin_binary,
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
        "model_path",
        "source_sha256",
        "overall_outcome",
        "syntax_wellformed",
        "executability",
    ]
    with (out / "results.csv").open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for result in results:
            stages = {stage.name: stage.observed_status for stage in result.stages}
            writer.writerow(
                {
                    "case_id": result.case_id,
                    "model_path": result.model_path,
                    "source_sha256": result.source_sha256,
                    "overall_outcome": result.overall_outcome,
                    "syntax_wellformed": stages.get("syntax_wellformed", ""),
                    "executability": stages.get("executability", ""),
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
            f"model_path: {result.model_path}",
            f"source_sha256: {result.source_sha256}",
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
                    f"----- stdout (tail) -----\n{stage.stdout}",
                    f"----- stderr (tail) -----\n{stage.stderr}",
                ]
            )
        (logs_dir / f"{_safe_name(result.case_id)}.log").write_text(
            "\n".join(sections) + "\n",
            encoding="utf-8",
        )
