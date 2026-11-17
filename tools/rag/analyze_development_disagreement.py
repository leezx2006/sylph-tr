#!/usr/bin/env python3
"""Create a pinned, machine-label-only paired retrieval error report."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.development_disagreement import (  # noqa: E402
    analyze_development_disagreement,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--queries", type=Path, required=True)
    parser.add_argument("--comparison", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.report.exists():
            raise ValueError("development disagreement report already exists")
        inputs = {name: json.loads(path.read_text(encoding="utf-8"))
                  for name, path in (("spec", args.spec), ("queries", args.queries),
                                     ("comparison", args.comparison))}
        report = analyze_development_disagreement(inputs["spec"], inputs["queries"],
                                                  inputs["comparison"])
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        print(json.dumps({"report": str(args.report),
                          "sha256": hashlib.sha256(args.report.read_bytes()).hexdigest(),
                          "query_count": report["query_count"],
                          "status": report["status"]}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, UnicodeError) as exc:
        print(f"development disagreement analysis rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
