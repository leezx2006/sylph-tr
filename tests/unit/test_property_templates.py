from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from sylph_tr.rag.property_templates import (
    build_property_template_index,
    load_property_templates,
    retrieve_property_templates,
)


ROOT = Path(__file__).resolve().parents[2]
LIBRARY = ROOT / "knowledge_base" / "security_property_templates"


class PropertyTemplateTests(unittest.TestCase):
    def test_historical_verified_label_without_bound_receipts_is_not_default_eligible(self) -> None:
        index = LIBRARY / "property_templates.sqlite3"
        hits = retrieve_property_templates(index, "event reachability exists trace", top_k=10)
        self.assertEqual(hits, [])
        audit_hits = retrieve_property_templates(
            index, "event reachability exists trace", verified_only=False, top_k=10,
        )
        self.assertTrue(audit_hits)

    def test_historical_library_retains_old_pair_labels_for_audit(self) -> None:
        templates = load_property_templates(LIBRARY / "templates.jsonl")
        self.assertEqual(len(templates), 10)
        self.assertEqual({item["family"] for item in templates}, {"A", "B", "C", "D"})
        self.assertTrue(all(item["validation"]["status"] == "verified_pair" for item in templates))
        self.assertTrue(all(item["validation"]["tamarin_binary_sha256"] is None for item in templates))

        evidence = {
            item["template_id"]: item
            for item in (
                json.loads(line)
                for line in (LIBRARY / "validation_results.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()
            )
        }
        self.assertEqual(set(evidence), {item["template_id"] for item in templates})
        for template in templates:
            record = evidence[template["template_id"]]
            self.assertTrue(record["pair_passed"])
            for polarity, expected in (("positive", "verified"), ("negative", "falsified")):
                fixture = template["fixtures"][polarity]
                result = record["fixtures"][polarity]
                self.assertTrue((LIBRARY / fixture["path"]).is_file())
                self.assertEqual(result["observed"], expected)
                self.assertTrue(result["syntax_ok"])
                self.assertTrue(result["wellformed_ok"])

    def test_historical_index_is_healthy_and_audit_selects_the_right_property(self) -> None:
        index = LIBRARY / "property_templates.sqlite3"
        with sqlite3.connect(index) as connection:
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        hits = retrieve_property_templates(
            index, "long term key compromise forward secrecy", verified_only=False, top_k=3,
        )
        self.assertTrue(hits)
        self.assertEqual(hits[0]["template_id"], "C_FORWARD_SECRECY")
        chinese_hits = retrieve_property_templates(
            index, "前向保密", families=["C"], verified_only=False, top_k=1,
        )
        self.assertEqual(chinese_hits[0]["template_id"], "C_FORWARD_SECRECY")

    def test_pending_templates_are_excluded_by_default(self) -> None:
        templates = load_property_templates(LIBRARY / "templates.jsonl")
        templates[0]["validation"]["status"] = "pending"
        with tempfile.TemporaryDirectory() as directory:
            index = Path(directory) / "templates.sqlite3"
            build_property_template_index(templates, index)
            default_hits = retrieve_property_templates(index, "reachability event", top_k=10)
            self.assertNotIn(templates[0]["template_id"], {item["template_id"] for item in default_hits})
            audit_hits = retrieve_property_templates(index, "reachability event", verified_only=False, top_k=10)
            self.assertIn(templates[0]["template_id"], {item["template_id"] for item in audit_hits})


if __name__ == "__main__":
    unittest.main()
