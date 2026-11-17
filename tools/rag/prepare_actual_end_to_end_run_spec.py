#!/usr/bin/env python3
"""Prepare a native RAG run spec for external pre-submission registration."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.actual_end_to_end_preparation import prepare_actual_end_to_end_run_spec  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--expected-plan-sha256", required=True)
    parser.add_argument("--selected-config", type=Path, required=True)
    parser.add_argument("--expected-selected-config-sha256", required=True)
    parser.add_argument("--bm25-config", type=Path, required=True)
    parser.add_argument("--expected-bm25-config-sha256", required=True)
    parser.add_argument("--host-artifacts-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = prepare_actual_end_to_end_run_spec(
            args.plan, args.expected_plan_sha256,
            args.selected_config, args.expected_selected_config_sha256,
            args.bm25_config, args.expected_bm25_config_sha256,
            args.host_artifacts_root, args.output_dir)
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, KeyError,
            ValueError) as exc:
        parser.error(f"run-spec preparation rejected: {exc}")
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
