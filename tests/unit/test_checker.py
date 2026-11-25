from __future__ import annotations

import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.verification.checker import (
    CheckConfig,
    CheckStatus,
    classify_result,
    discover_spthy_files,
    evaluate,
    summarize,
    write_reports,
)


FIXTURES = ROOT / "tests" / "fixtures"
FAKE_TAMARIN = ROOT / "tests" / "fake_tamarin.py"


class SylphTRCheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._adapter_temp = tempfile.TemporaryDirectory()
        if sys.platform == "win32":
            cls._adapter = Path(cls._adapter_temp.name) / "fake_tamarin.cmd"
            cls._adapter.write_text(
                f'@echo off\r\n"{sys.executable}" "{FAKE_TAMARIN}" %*\r\n',
                encoding="utf-8",
            )
        else:
            cls._adapter = Path(cls._adapter_temp.name) / "fake_tamarin"
            shutil.copy2(FAKE_TAMARIN, cls._adapter)
            cls._adapter.chmod(cls._adapter.stat().st_mode | stat.S_IEXEC)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._adapter_temp.cleanup()

    def fake_command(self) -> str:
        return str(self._adapter)

    def test_three_statuses_and_rates(self) -> None:
        files = [
            FIXTURES / "valid.spthy",
            FIXTURES / "parse_error.spthy",
            FIXTURES / "wellformed_error.spthy",
        ]
        config = CheckConfig(tamarin=self.fake_command(), timeout_seconds=5)
        results = evaluate(files, config, jobs=2)
        self.assertEqual(
            [result.status for result in results],
            [
                CheckStatus.PASSED.value,
                CheckStatus.PARSE_ERROR.value,
                CheckStatus.WELLFORMED_ERROR.value,
            ],
        )
        summary = summarize(results)
        self.assertEqual(summary.total_files, 3)
        self.assertEqual(summary.parse_passed, 2)
        self.assertEqual(summary.wellformed_passed, 1)
        self.assertAlmostEqual(summary.pr or 0, 2 / 3, places=6)
        self.assertAlmostEqual(summary.wfr_overall or 0, 1 / 3, places=6)
        self.assertAlmostEqual(summary.wfr_given_parse or 0, 1 / 2, places=6)
        self.assertAlmostEqual(summary.ssr or 0, 1 / 3, places=6)
        self.assertAlmostEqual(summary.pr_scorable or 0, 2 / 3, places=6)

    def test_modular_discovery_prefers_main(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "modules").mkdir()
            (root / "main.spthy").write_text("theory X begin end", encoding="utf-8")
            (root / "modules" / "role.spthy").write_text("rule R: [] --> []", encoding="utf-8")
            default_files = discover_spthy_files([root])
            all_files = discover_spthy_files([root], all_spthy=True)
            self.assertEqual([path.name for path in default_files], ["main.spthy"])
            self.assertEqual(len(all_files), 2)

    def test_mixed_discovery_keeps_standalone_theories(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            project = root / "project"
            project.mkdir()
            (project / "modules").mkdir()
            (project / "main.spthy").write_text("theory M begin end", encoding="utf-8")
            (project / "modules" / "role.spthy").write_text(
                "rule R: [] --> []",
                encoding="utf-8",
            )
            standalone = root / "standalone.spthy"
            standalone.write_text("theory S begin end", encoding="utf-8")

            files = discover_spthy_files([root])
            self.assertEqual(
                [path.relative_to(root).as_posix() for path in files],
                ["project/main.spthy", "standalone.spthy"],
            )

    def test_unknowns_count_in_primary_rate_but_not_scorable_rate(self) -> None:
        config = CheckConfig(tamarin=self.fake_command(), timeout_seconds=5)
        results = evaluate(
            [FIXTURES / "valid.spthy", FIXTURES / "tool_error.spthy"],
            config,
        )
        summary = summarize(results)
        self.assertEqual(summary.total_files, 2)
        self.assertEqual(summary.scorable_files, 1)
        self.assertEqual(summary.unknown_files, 1)
        self.assertAlmostEqual(summary.pr or 0, 1 / 2, places=6)
        self.assertAlmostEqual(summary.pr_scorable or 0, 1.0, places=6)

    def test_timeout_is_classified_and_process_tree_is_terminated(self) -> None:
        config = CheckConfig(tamarin=self.fake_command(), timeout_seconds=0.1)
        result = evaluate([FIXTURES / "timeout.spthy"], config)[0]
        self.assertEqual(result.status, CheckStatus.TIMEOUT.value)
        self.assertIsNone(result.return_code)

    def test_internal_derivation_timeout_is_unknown_not_wellformed_error(self) -> None:
        status, syntax_ok, wellformed_ok, diagnostic = classify_result(
            1,
            "",
            (
                "WARNING: the following wellformedness checks failed!\n"
                "Derivation checks timed out. Use --derivcheck-timeout=N."
            ),
        )
        self.assertEqual(status, CheckStatus.TIMEOUT)
        self.assertTrue(syntax_ok)
        self.assertIsNone(wellformed_ok)
        self.assertIn("Derivation checks timed out", diagnostic)

    def test_reports_are_written(self) -> None:
        config = CheckConfig(tamarin=self.fake_command(), timeout_seconds=5)
        results = evaluate([FIXTURES / "valid.spthy"], config)
        summary = summarize(results)
        with tempfile.TemporaryDirectory() as temp:
            write_reports(
                temp,
                results,
                summary,
                tamarin_version="fake",
                config=config,
            )
            self.assertTrue((Path(temp) / "summary.json").is_file())
            self.assertTrue((Path(temp) / "per_file.jsonl").is_file())
            self.assertTrue((Path(temp) / "results.csv").is_file())
            self.assertEqual(len(list((Path(temp) / "logs").glob("*.log"))), 1)

            (Path(temp) / "logs" / "9999_stale.log").write_text("stale", encoding="utf-8")
            write_reports(
                temp,
                results,
                summary,
                tamarin_version="fake",
                config=config,
            )
            self.assertFalse((Path(temp) / "logs" / "9999_stale.log").exists())


if __name__ == "__main__":
    unittest.main()
