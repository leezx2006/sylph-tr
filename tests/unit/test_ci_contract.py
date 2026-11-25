from __future__ import annotations

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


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
        self.assertIn('-c constraints/core.txt -c constraints/test.txt -e ".[test]"', workflow)
        self.assertIn('-c constraints/core.txt -c constraints/vector.txt -c constraints/test.txt -e ".[vector,test]"', workflow)
        self.assertIn('python tools/testing/run_test_group.py core', workflow)
        self.assertIn('python tools/testing/run_test_group.py vector', workflow)
        self.assertIn('python tools/testing/run_test_group.py search', workflow)
        self.assertIn('python tools/testing/run_test_group.py api', workflow)
        self.assertIn('python tools/testing/run_test_group.py real-tamarin', workflow)
        for relative in (
            "pyproject.toml",
            "constraints/core.txt",
            "constraints/vector.txt",
            "constraints/test.txt",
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

    def test_fresh_ci_builds_required_indexes_and_validates_pinned_model(self) -> None:
        import yaml
        workflow = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        for job_name in ('offline', 'vector'):
            steps = workflow['jobs'][job_name]['steps']
            runs = '\n'.join(str(step.get('run', '')) for step in steps)
            self.assertIn('python tools/rag/build_property_template_index.py', runs)
            self.assertIn('build_semantic_vector_index(', runs)
            # The old CLI also overwrites the frozen semantic manifest. CI
            # builds only the derived DB and preserves the archived contract.
            self.assertNotIn('python tools/rag/build_hybrid_semantic_index.py', runs)
        offline = workflow['jobs']['offline']['steps']
        dependency_install = next(step for step in offline if 'pip install' in step.get('run', ''))
        self.assertIn('-c constraints/test.txt', dependency_install['run'])
        self.assertIn('-e ".[test]"', dependency_install['run'])
        node = next(step for step in offline if step.get('uses') == 'actions/setup-node@v4')
        self.assertEqual(node['with']['node-version'], '24.19.0')
        run_index = next(i for i, step in enumerate(offline) if '${{ matrix.command }}' in step.get('run', ''))
        lean_install = next(step for step in offline if 'elan toolchain install' in step.get('run', ''))
        lean_build = next(step for step in offline if 'python tools/reproducibility/reproduce.py formal' in step.get('run', ''))
        self.assertIn('formal/lean-toolchain', lean_install['run'])
        self.assertEqual(lean_build.get('working-directory', '.'), '.')
        self.assertIn('--output .local/reproduce/formal-${{ matrix.group }}', lean_build['run'])
        import ast
        profile = ast.parse((ROOT/'tools/reproducibility/reproduce.py').read_text(encoding='utf-8'))
        audits = next(ast.literal_eval(node.value) for node in profile.body if isinstance(node,ast.Assign)
            and any(isinstance(t,ast.Name) and t.id=='AUDITS' for t in node.targets))
        self.assertEqual(set(audits), {p.name for p in (ROOT/'formal').glob('*Audit.lean')})
        self.assertEqual(len(audits),7)
        self.assertLess(offline.index(lean_install), offline.index(lean_build))
        self.assertLess(offline.index(lean_build), run_index, 'real Lean tests fail rather than skip if the kernel is absent')
        self.assertLess(offline.index(node), run_index, 'API proxy integration needs Node before the formal group')
        package_managers = [step for step in offline if step.get('run') == 'npm install --global pnpm@11.19.0']
        self.assertEqual(len(package_managers), 1, 'API rendering integration needs a fixed pnpm installation')
        frontend_installs = [step for step in offline if step.get('run') == 'pnpm install --frozen-lockfile']
        self.assertEqual(len(frontend_installs), 1, 'API rendering integration imports real TypeScript and React dependencies')
        package_manager, frontend_install = package_managers[0], frontend_installs[0]
        self.assertEqual(package_manager.get('if'), "matrix.group == 'api'")
        self.assertEqual(frontend_install.get('if'), "matrix.group == 'api'")
        self.assertEqual(frontend_install.get('working-directory'), 'apps/benchmark-web')
        self.assertLess(offline.index(node), offline.index(package_manager))
        self.assertLess(offline.index(package_manager), offline.index(frontend_install))
        self.assertLess(offline.index(frontend_install), run_index, 'Install rendering dependencies before the API formal group')
        vector = '\n'.join(str(step.get('run', '')) for step in workflow['jobs']['vector']['steps'])
        self.assertIn('verify_distribution.py --require-model', vector)
        self.assertIn('validate_vector_store.py --root', vector)
        for job_name, option in (('real-tamarin', 'real_tamarin'), ('historical-resources', 'historical_resources')):
            condition = workflow['jobs'][job_name]['if']
            self.assertIn("github.event_name == 'workflow_dispatch'", condition)
            self.assertIn('inputs.' + option, condition)
        historical = '\n'.join(str(step.get('run', '')) for step in workflow['jobs']['historical-resources']['steps'])
        self.assertLess(historical.index('check_historical_resources.py'), historical.index('run_test_group.py historical-resources'))


if __name__ == "__main__":
    unittest.main()
