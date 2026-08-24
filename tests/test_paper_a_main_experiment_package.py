from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from sylph_tr.adequacy import validate_blind_annotation_packet
from tools.research.build_paper_a_main_experiment_package import (
    GENERATION_SEEDS,
    MODEL_SLOTS,
    build,
    build_corpus,
)


class PaperAMainExperimentPackageTests(unittest.TestCase):
    def test_corpus_is_family_disjoint_and_has_confirmatory_scale(self) -> None:
        corpus = build_corpus()
        self.assertEqual(len(corpus), 160)
        self.assertEqual(len({row["case_id"] for row in corpus}), 160)
        self.assertEqual(len({row["family"] for row in corpus}), 10)
        by_family: dict[str, set[str]] = {}
        for row in corpus:
            by_family.setdefault(row["family"], set()).add(row["split"])
        self.assertTrue(all(len(splits) == 1 for splits in by_family.values()))
        self.assertEqual(sum(row["split"] == "development" for row in corpus), 32)
        self.assertEqual(sum(row["split"] == "test" for row in corpus), 96)
        self.assertEqual(sum(row["split"] == "ood" for row in corpus), 32)

    def test_package_is_candidate_blind_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            summary = build(root / "package", root / "package.zip")
            self.assertFalse(summary["confirmatory_execution_unlocked"])
            self.assertEqual(summary["candidate_blocks"], 160 * len(MODEL_SLOTS) * len(GENERATION_SEEDS))
            self.assertEqual(summary["condition_runs"], summary["candidate_blocks"] * 3)
            left = json.loads((root / "package/annotation/annotator-a/packet-index.json").read_text(encoding="utf-8"))
            right = json.loads((root / "package/annotation/annotator-b/packet-index.json").read_text(encoding="utf-8"))
            self.assertEqual(len(left), 160)
            self.assertEqual(len(right), 160)
            self.assertNotEqual([row["packet_id"] for row in left], [row["packet_id"] for row in right])
            packet = json.loads((root / "package" / left[0]["path"]).read_text(encoding="utf-8"))
            self.assertTrue(validate_blind_annotation_packet(packet)["passed"])
            serialized = json.dumps(packet, ensure_ascii=False).lower()
            self.assertNotIn("model_spthy", serialized)
            self.assertNotIn("tamarin_output", serialized)
            readiness = json.loads((root / "package/RUN-READINESS.json").read_text(encoding="utf-8"))
            self.assertEqual(readiness["fail_closed_decision"], "BLOCKED_NOT_RUN")
            self.assertTrue((root / "package/HASHES.json").is_file())
            self.assertTrue((root / "package.zip").is_file())


if __name__ == "__main__":
    unittest.main()
