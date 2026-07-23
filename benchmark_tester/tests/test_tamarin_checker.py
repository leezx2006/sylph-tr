from __future__ import annotations

import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tamarin_checker.checker import (
    CheckConfig,
    CheckStatus,
    discover_spthy_files,
    evaluate,
    summarize,
    write_reports,
)


FIXTURES = ROOT / "tests" / "fixtures"
FAKE_TAMARIN = ROOT / "tests" / "fake_tamarin.py"


class TamarinCheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._adapter_temp = None
        if sys.platform != "win32":
            FAKE_TAMARIN.chmod(FAKE_TAMARIN.stat().st_mode | stat.S_IEXEC)
        else:
            cls._adapter_temp = tempfile.TemporaryDirectory()
            cls._adapter = Path(cls._adapter_temp.name) / "fake_tamarin.cmd"
            cls._adapter.write_text(
                f'@echo off\r\n"{sys.executable}" "{FAKE_TAMARIN}" %*\r\n',
                encoding="utf-8",
            )

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._adapter_temp is not None:
            cls._adapter_temp.cleanup()

    def fake_command(self) -> str:
        if sys.platform != "win32":
            return str(FAKE_TAMARIN)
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


if __name__ == "__main__":
    unittest.main()
