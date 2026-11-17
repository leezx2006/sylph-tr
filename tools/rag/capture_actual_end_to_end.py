#!/usr/bin/env python3
"""Capture existing host end-to-end artifacts into unreviewed RAG runs."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.actual_end_to_end_capture import capture_native_end_to_end_runs  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-spec", type=Path, required=True)
    parser.add_argument("--expected-run-spec-sha256", required=True)
    parser.add_argument("--capture-plan", type=Path, required=True)
    parser.add_argument("--expected-capture-plan-sha256", required=True)
    parser.add_argument("--host-artifacts-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = capture_native_end_to_end_runs(
            args.run_spec, args.expected_run_spec_sha256,
            args.capture_plan, args.expected_capture_plan_sha256,
            args.host_artifacts_root, args.output_dir)
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, KeyError,
            ValueError) as exc:
        parser.error(f"native end-to-end capture rejected: {exc}")
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
