from __future__ import annotations

import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/rag/build_full_vector_store.py"


class FullVectorBuildCliTests(unittest.TestCase):
    def test_explicit_output_dir_is_forwarded_to_builder(self) -> None:
        # A 1.0 -> 1.1 migration must be able to build away from the live index.
        spec = importlib.util.spec_from_file_location("full_vector_build_cli", SCRIPT)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "migration-candidate"
            cache = Path(directory) / "cache"
            observed = {}

            def fake_builder(**kwargs):
                observed.update(kwargs)
                return {"schema_version": "1.1", "document_count": 0}

            with patch.object(module, "build_neural_vector_store", side_effect=fake_builder), patch.object(
                sys, "argv", [str(SCRIPT), "--output-dir", str(target), "--model-cache", str(cache)]
            ), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(module.main(), 0)
            self.assertEqual(observed["output_dir"], target)
            self.assertEqual(observed["model_cache"], cache)
            self.assertNotEqual(observed["output_dir"], ROOT / "knowledge_base/vector_store")


if __name__ == "__main__":
    unittest.main()
