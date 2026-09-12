"""Retired semantic_v3 CLI: help remains available; execution is refused."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.legacy_v3 import LegacyV3RetiredError  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pilot_id")
    parser.add_argument("--requirement", required=True)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--model", default="gpt-5.6-sol")
    parser.add_argument("--reasoning-effort", default="low", choices=("low", "medium", "high", "xhigh"))
    parser.add_argument("--codex-cli", type=Path, default=None)
    parser.add_argument("--model-timeout", type=int, default=1800)
    parser.add_argument("--proof-timeout", type=float, default=180.0)
    parser.add_argument("--rule-seal-timeout", type=float, default=180.0)
    parser.add_argument("--static-timeout", type=float, default=180.0)
    parser.add_argument("--tamarin", default=str(ROOT / "tools" / "environment" / "tamarin-wsl.cmd"))
    parser.add_argument("--selection-file", type=Path, help="legacy replay option (execution retired)")
    parser.add_argument("--host-default-selection", action="store_true", help="legacy smoke option (execution retired)")
    parser.add_argument("--blind-benchmark", action="store_true")
    parser.add_argument("--exclude-family", action="append", default=[])
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts" / "semantic-v3-canonical")
    parser.parse_args()
    # Keep argument compatibility, but never discover a provider, read a replay
    # selection, load a catalog or create an output directory for retired runs.
    error = LegacyV3RetiredError()
    print(json.dumps({"error": error.code, "message": str(error), "accepted": False}),
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
