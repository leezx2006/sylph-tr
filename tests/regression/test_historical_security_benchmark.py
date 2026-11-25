from __future__ import annotations

import json
from pathlib import Path

from sylph_tr.benchmark.security_benchmark import (
    PUBLIC_TASK_VERSION,
    audit_benchmark,
    audit_public_task,
    load_public_tasks,
    score_causal_localization,
)


ROOT = Path(__file__).resolve().parents[2]
BENCHMARK = ROOT / "benchmarks" / "paper-b" / "security-benchmark-v1"


def test_seed_release_is_hash_bound_and_public_private_separated() -> None:
    report = audit_benchmark(BENCHMARK)
    assert report["passed"], report["violations"]
    assert len(load_public_tasks(BENCHMARK, "generation")) == 6
    assert len(load_public_tasks(BENCHMARK, "repair")) == 6

def test_calibration_report_has_real_counterexample_evidence() -> None:
    report_path = ROOT / "artifacts" / "paper-b-full" / "v8-security-benchmark-calibration" / "REPORT.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["all_expected_verdicts_matched"] is True
    assert report["generation_expected_match_count"] == 6
    assert report["repair_expected_match_count"] == 6
    assert report["repair_attack_trace_count"] >= 6

    repair_records = list((report_path.parent / "repair").glob("*.json"))
    assert len(repair_records) == 6
    for path in repair_records:
        record = json.loads(path.read_text(encoding="utf-8"))
        assert record["all_expected_verdicts_matched"] is True
        assert record["attack_traces"], path.name

