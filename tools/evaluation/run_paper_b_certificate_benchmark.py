"""Verify all stable branch-rejection certificates with Python and Lean."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.paper_b_experiment import (  # noqa: E402
    stable_certificate_benchmark_cases,
    write_json,
)
from sylph_tr.generation.lean_kernel_client import LeanKernelClient  # noqa: E402
from sylph_tr.generation.stable_certificates import (  # noqa: E402
    find_stable_certificates,
    verify_stable_certificate,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--experiment",
        type=Path,
        default=ROOT / "benchmarks" / "paper-b" / "full-experiment-v4.json",
    )
    parser.add_argument(
        "--lake", type=Path, default=Path(r"D:\Lean4\elan\bin\lake.exe")
    )
    parser.add_argument("--lean-timeout", type=float, default=60.0)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "certificate-benchmark-v4.json",
    )
    args = parser.parse_args()
    experiment = json.loads(args.experiment.resolve().read_text(encoding="utf-8"))
    kernel = LeanKernelClient.discover(
        formal_root=ROOT / "formal",
        lake_path=str(args.lake.resolve()),
        timeout_seconds=args.lean_timeout,
    )
    rows = []
    for case_id, state, expected_kind in stable_certificate_benchmark_cases():
        certificate = next(
            (row for row in find_stable_certificates(state) if row.kind is expected_kind),
            None,
        )
        local_verified = certificate is not None and verify_stable_certificate(state, certificate)
        lean_verified = certificate is not None and kernel.verify_certificate(state, certificate)
        rows.append(
            {
                "case_id": case_id,
                "expected_kind": expected_kind.value,
                "detected": certificate is not None,
                "local_verified": local_verified,
                "lean_verified": lean_verified,
                "state_sha256": state.state_sha256,
                "passed": local_verified and lean_verified,
            }
        )
        print(json.dumps(rows[-1], ensure_ascii=False), flush=True)
    payload = {
        "schema_version": "sylph-tr.paper-b-certificate-results/1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "experiment_sha256": experiment["experiment_sha256"],
        "case_count": len(rows),
        "passed": sum(bool(row["passed"]) for row in rows),
        "failed": sum(not bool(row["passed"]) for row in rows),
        "dead_prefix_detection_recall": sum(bool(row["detected"]) for row in rows) / len(rows),
        "lean_agreement_rate": sum(bool(row["lean_verified"]) for row in rows) / len(rows),
        "results": rows,
    }
    write_json(args.output, payload)
    print(json.dumps({key: payload[key] for key in ("case_count", "passed", "failed", "dead_prefix_detection_recall", "lean_agreement_rate")}, ensure_ascii=False))
    return 0 if payload["failed"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
