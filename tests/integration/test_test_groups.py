from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
import os


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "testing" / "run_test_group.py"
SPEC = importlib.util.spec_from_file_location("test_group_runner", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class TestGroupManifestTests(unittest.TestCase):
    def test_every_test_module_is_assigned_exactly_once(self) -> None:
        MODULE.check_manifest()

    def test_default_command_runs_smoke_not_external_tools(self) -> None:
        with patch.object(MODULE, 'run_group', return_value=0) as run, patch('sys.argv', ['runner']):
            self.assertEqual(MODULE.main(), 0)
        run.assert_called_once_with('smoke', allow_external=False)

    def test_external_groups_require_explicit_opt_in(self) -> None:
        for group in ('vector', 'real-tamarin', 'lean', 'historical'):
            with self.subTest(group=group), patch.object(MODULE, 'check_manifest'), patch.object(MODULE.subprocess, 'run') as run:
                with self.assertRaisesRegex(SystemExit, 'allow-external'):
                    MODULE.run_group(group)
                run.assert_not_called()

    def test_offline_child_does_not_inherit_live_configuration(self) -> None:
        with patch.dict(os.environ, {'DEEPSEEK_API_KEY': 'test-only-secret',
                                    'SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE': 'daily-trust.json',
                                    'TAMARIN_PROVER': 'real-tamarin'}):
            env = MODULE.test_environment(allow_external=False)
        self.assertNotIn('DEEPSEEK_API_KEY', env)
        self.assertNotIn('SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE', env)
        self.assertNotIn('TAMARIN_PROVER', env)
        self.assertEqual(env['SYLPH_TEST_GUARD'], 'offline')

    def test_failed_child_result_is_not_hidden(self) -> None:
        with patch.object(MODULE, 'check_manifest'), patch.object(MODULE.subprocess, 'run') as run:
            run.return_value.returncode = 7
            self.assertEqual(MODULE.run_group('core'), 7)


if __name__ == "__main__":
    unittest.main()
