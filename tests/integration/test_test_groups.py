from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "testing" / "run_test_group.py"
SPEC = importlib.util.spec_from_file_location("test_group_runner", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class TestGroupManifestTests(unittest.TestCase):
    def test_every_test_module_is_assigned_exactly_once(self) -> None:
        MODULE.check_manifest()


if __name__ == "__main__":
    unittest.main()
