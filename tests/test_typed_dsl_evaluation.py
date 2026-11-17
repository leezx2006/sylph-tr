from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


def canonical_hash(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


class TypedDslEvaluationTests(unittest.TestCase):
    def test_frozen_set_has_40_hash_bound_isolated_cases(self) -> None:
        path = ROOT / "benchmarks/effectiveness/typed-dsl-evaluation-v1.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        observed_dataset_hash = document.pop("dataset_sha256")
        self.assertEqual(observed_dataset_hash, canonical_hash(document))
        self.assertEqual(document["case_count"], 40)
        self.assertEqual(len(document["cases"]), 40)
        self.assertEqual(Counter(row["split"] for row in document["cases"]), {"dev": 10, "test": 20, "ood": 10})
        self.assertEqual(len({row["protocol_family"] for row in document["cases"]}), 8)
        for row in document["cases"]:
            observed = row.pop("case_sha256")
            self.assertEqual(observed, canonical_hash(row))
            self.assertEqual(
                row["isolation"],
                {"train_allowed": False, "rag_allowed": False, "benchmark_oracle_allowed": False},
            )


if __name__ == "__main__":
    unittest.main()
