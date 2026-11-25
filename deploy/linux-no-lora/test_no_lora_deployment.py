"""Offline no-LoRA deployment boundaries; unique name for combined deployment tests."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]


def load(name):
    spec = importlib.util.spec_from_file_location("nolora_" + name, Path(__file__).parent / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NoLoraDeployment(unittest.TestCase):
    def test_configuration_preserves_credentials_and_does_not_create_lora_assets(self):
        m = load("manage")
        with tempfile.TemporaryDirectory() as tmp, patch.object(m, "ROOT", Path(tmp)), patch.object(m, "STATE", Path(tmp) / ".local/server-deployment"):
            m.configure()
            token = Path(tmp) / ".local/console-auth/backend-token.txt"
            before = token.read_bytes()
            provider = m.STATE / "provider.env"
            provider.write_text("DEEPSEEK_API_KEY=local-test-placeholder\n")
            m.configure()
            self.assertEqual(token.read_bytes(), before)
            self.assertIn("local-test-placeholder", provider.read_text())
            self.assertFalse((Path(tmp) / ".local/lora").exists())
            self.assertFalse((Path(tmp) / ".local/console-auth/browser-session-token.txt").exists())
            from sylph_tr.runtime.providers.local_lora_provider import load_runtime_config
            with patch.dict(os.environ, {"SYLPH_TR_LORA_CONFIG": str(m.STATE / "lora-disabled.json")}):
                with self.assertRaisesRegex(ValueError, "lora.runtime_disabled"):
                    load_runtime_config(Path(tmp))

    def test_reconfigure_rejects_enabled_runtime_without_overwriting_it(self):
        m = load("manage")
        with tempfile.TemporaryDirectory() as tmp, patch.object(m, "ROOT", Path(tmp)), patch.object(m, "STATE", Path(tmp) / ".local/server-deployment"):
            m.configure()
            path = m.STATE / "lora-disabled.json"
            original = json.loads(path.read_text())
            original["enabled"] = True
            path.write_text(json.dumps(original))
            with self.assertRaisesRegex(ValueError, "configuration changed"):
                m.configure()
            self.assertTrue(json.loads(path.read_text())["enabled"])

    def test_environment_rejects_provider_overriding_authority_or_lora(self):
        m = load("manage")
        with tempfile.TemporaryDirectory() as tmp, patch.object(m, "ROOT", Path(tmp)), patch.object(m, "STATE", Path(tmp) / ".local/server-deployment"):
            m.configure()
            for key in ("SYLPH_TR_LORA_CONFIG", "SYLPH_TR_CONSOLE_TOKEN", "PYTHONPATH"):
                (m.STATE / "provider.env").write_text(key + "=untrusted\n")
                with self.assertRaisesRegex(ValueError, "Unknown provider setting"):
                    m.environment()

    def test_no_public_listener_or_backend_port_collision(self):
        m = load("manage")
        m.validate_listener("127.0.0.1", 3000)
        for host, port in [("0.0.0.0", 3000), ("127.0.0.1", 8788), ("127.0.0.1", 0)]:
            with self.subTest(host=host, port=port), self.assertRaises(ValueError):
                m.validate_listener(host, port)

    def test_manifest_tamper_and_wrong_profile_fail(self):
        verifier = load("verify_bundle")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "payload").write_bytes(b"current-source")
            manifest = {"profile": "no-lora", "files": [{"path": "payload", "bytes": 14,
                         "sha256": verifier.digest(root / "payload"), "group": "source"}]}
            (root / "BUNDLE-MANIFEST.json").write_text(json.dumps(manifest))
            self.assertTrue(verifier.verify(root)["verified"])
            (root / "payload").write_bytes(b"modified-source")
            with self.assertRaisesRegex(ValueError, "identity mismatch"):
                verifier.verify(root)
            manifest["profile"] = "full-lora"
            (root / "BUNDLE-MANIFEST.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "no-lora"):
                verifier.verify(root)

    def test_manifest_rejects_escape_duplicate_and_lora_resource(self):
        verifier = load("verify_bundle")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "payload").write_bytes(b"x")
            row = {"path": "payload", "bytes": 1, "sha256": verifier.digest(root / "payload"), "group": "source"}
            for rows in ([dict(row, path="../payload")], [row, row], [dict(row, group="base_model")]):
                (root / "BUNDLE-MANIFEST.json").write_text(json.dumps({"profile": "no-lora", "files": rows}))
                with self.assertRaises(ValueError):
                    verifier.verify(root)

    def test_installer_uses_existing_contracts_without_model_environment(self):
        text = (Path(__file__).parent / "install.sh").read_text()
        self.assertNotIn("pip install torch", text)
        self.assertNotIn(".venv-lora", text)
        self.assertIn("prepare_rag.py", text)
        self.assertIn("--frozen-lockfile", text)
        self.assertIn("lake build", text)
        self.assertLess(text.index("verify_bundle.py"), text.index("apt-get update"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
