from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "reproducibility" / "verify_distribution.py"
SPEC = importlib.util.spec_from_file_location("verify_distribution", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

AUDIT_SCRIPT = ROOT / "tools" / "reproducibility" / "audit_file_ownership.py"
AUDIT_SPEC = importlib.util.spec_from_file_location("audit_file_ownership", AUDIT_SCRIPT)
assert AUDIT_SPEC is not None and AUDIT_SPEC.loader is not None
AUDIT_MODULE = importlib.util.module_from_spec(AUDIT_SPEC)
AUDIT_SPEC.loader.exec_module(AUDIT_MODULE)


class DistributionTests(unittest.TestCase):
    def test_every_worktree_path_has_an_ownership_category(self) -> None:
        report = AUDIT_MODULE.audit()
        # A clean checkout has no dirty records; a development worktree may.
        self.assertTrue(all(item["category"] for item in report["records"]))
        self.assertEqual(
            report["special_paths"],
            {
                "knowledge_base/active/chunks.jsonl": "git_lfs",
                "knowledge_base/hybrid_retrieval/semantic_vectors.sqlite3": "derived_build_output",
                "knowledge_base/security_property_templates/templates.jsonl": "ordinary_git",
                "knowledge_base/vector_store/vectors.faiss": "derived_build_output",
                "knowledge_base/vector_store/model_cache/model_optimized.onnx": "local_cache_or_experiment_output",
                "apps/benchmark-web/pnpm-lock.yaml": "ordinary_git",
                "tools/testing/run_test_group.py": "ordinary_git",
                "docs/engineering-baseline.md": "ordinary_git",
            },
        )

    def test_private_configuration_is_not_a_release_input(self) -> None:
        manifest = json.loads(
            (ROOT / "knowledge_base" / "distribution-manifest.json").read_text(encoding="utf-8")
        )
        local = {item["path"]: item["category"] for item in manifest["derived_or_local"]}
        self.assertEqual(local[".env"], "private_configuration")
        if MODULE._in_git_worktree():
            self.assertNotIn(".env", MODULE._git_output("ls-files").splitlines())

    def test_runtime_snapshot_and_model_are_hash_bound(self) -> None:
        configured = os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE")
        cache = Path(configured) if configured else ROOT / "knowledge_base" / "vector_store" / "model_cache"
        report = MODULE.verify(
            require_tracked=False,
            require_model=True,
            model_cache=cache,
        )
        self.assertTrue(report["ok"], json.dumps(report["errors"], ensure_ascii=False))
        self.assertTrue(all(not item["lfs_pointer"] for item in report["artifacts"]))

    def test_distribution_manifests_contain_no_machine_absolute_paths(self) -> None:
        report = MODULE.verify(
            require_tracked=False,
            require_model=False,
            model_cache=None,
        )
        absolute_errors = [
            error for error in report["errors"] if error.startswith("machine-absolute path")
        ]
        self.assertEqual(absolute_errors, [])


if __name__ == "__main__":
    unittest.main()
