from __future__ import annotations

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class CiContractTests(unittest.TestCase):
    def test_vm_service_uses_vector_venv_preflight_and_stable_state(self) -> None:
        service = (ROOT / "tools/environment/sylph-tr-benchmark-api.service").read_text(encoding="utf-8")
        deploy_service = (ROOT / "deploy/systemd/user/sylph-tr-benchmark-api.service").read_text(encoding="utf-8")
        drop_in = (ROOT / "deploy/systemd/user/sylph-tr-benchmark-api.service.d/vector-runtime.conf").read_text(encoding="utf-8")
        self.assertIn("%h/.venvs/sylph-tr/bin/python", service)
        self.assertIn("benchmark doctor --json", service)
        self.assertIn("EnvironmentFile=-%h/.config/sylph-tr/backend.env", service)
        self.assertIn("%h/.local/state/sylph-tr/benchmark-api", service)
        self.assertEqual(service, deploy_service)
        self.assertIn("%h/.venvs/sylph-tr/bin/python", drop_in)
        self.assertNotIn("/home/leezx", drop_in)
        for directive in (
            "MemoryHigh=2G",
            "MemoryMax=3G",
            "CPUQuota=300%",
            "TasksMax=512",
            "ProtectSystem=strict",
            "ProtectHome=read-only",
            "ReadWritePaths=%h/.local/state/sylph-tr",
            "UMask=0077",
        ):
            self.assertIn(directive, service)

    def test_ci_uses_existing_inputs_and_matching_dependency_layers(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertNotIn("benchmark/cases", workflow)
        self.assertNotIn("continue-on-error", workflow)
        self.assertIn('benchmarks/sylph_tr_legacy/cases', workflow)
        self.assertIn('-c constraints/core.txt -e .', workflow)
        self.assertIn('-c constraints/vector.txt -e ".[vector]"', workflow)
        self.assertIn('python tools/testing/run_test_group.py core', workflow)
        self.assertIn('python tools/testing/run_test_group.py vector', workflow)
        self.assertIn('python tools/testing/run_test_group.py search', workflow)
        self.assertIn('python tools/testing/run_test_group.py api', workflow)
        self.assertIn('python tools/testing/run_test_group.py real-tamarin', workflow)
        for relative in (
            "pyproject.toml",
            "constraints/core.txt",
            "constraints/vector.txt",
            "tools/testing/run_test_group.py",
            "tools/crypformbench/fetch_snapshot.py",
            "tools/rag/prepare_embedding_model.py",
            "tools/rag/build_property_template_index.py",
            "tools/rag/build_hybrid_semantic_index.py",
            "tools/rag/build_full_vector_store.py",
            "tools/rag/validate_vector_store.py",
            "tools/reproducibility/verify_distribution.py",
            "knowledge_base/active/chunks.jsonl",
            "knowledge_base/active/models.jsonl",
            "knowledge_base/security_property_templates/templates.jsonl",
            "knowledge_base/vector_store/manifest.json",
            "benchmarks/sylph_tr_legacy/cases",
            "apps/benchmark-web/pnpm-lock.yaml",
        ):
            self.assertTrue((ROOT / relative).exists(), relative)


if __name__ == "__main__":
    unittest.main()
