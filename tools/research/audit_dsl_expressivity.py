"""Materialize the executable Typed DSL expressivity audit."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sylph_tr.adequacy.expressivity import audit_protocol_dsl_expressivity


ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts/research/protocol-dsl-expressivity-v1.json",
    )
    args = parser.parse_args()
    report = audit_protocol_dsl_expressivity()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"passed": report["passed"], "critical_gaps": report["critical_gaps"]}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
