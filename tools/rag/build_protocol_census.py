from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.protocol_census import build_protocol_census  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the reproducible protocol/property census")
    parser.add_argument("--catalog", type=Path, default=ROOT / "knowledge_base/active/models.jsonl")
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/protocol-census")
    args = parser.parse_args()
    summary = build_protocol_census(ROOT, args.catalog, args.output)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
