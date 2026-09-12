from __future__ import annotations

import argparse
import json
from pathlib import Path

from sylph_tr.training import AdapterSmokeModel


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("dataset", type=Path)
    args = parser.parse_args()
    model = AdapterSmokeModel.load(args.checkpoint)
    rows = [json.loads(line) for line in args.dataset.read_text(encoding="utf-8").splitlines() if line.strip()]
    results = []
    for row in rows:
        text = json.dumps({"instruction": row["instruction"], "input": row["input"]}, sort_keys=True)
        results.append({"id": row["id"], "expected": row["task"], "base": model.predict(text, adapter=False), "adapter": model.predict(text, adapter=True)})
    print(json.dumps({"samples": len(results), "base_accuracy": sum(row["base"] == row["expected"] for row in results) / len(results), "adapter_accuracy": sum(row["adapter"] == row["expected"] for row in results) / len(results), "results": results}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
