from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from sylph_tr.refinement.artifact import (
    ASSET_CATALOG,
    METADATA_CATALOG,
    ArtifactError,
    ArtifactIntegrityError,
    _safe_extract,
    fetch_artifact,
    inspect_tamigloo_profile,
    prepare_compiled_protocol_job,
    prepare_io_spec_job,
    run_io_spec_generator,
)
from sylph_tr.refinement.profile import (
    TAMIGLOO_PROFILE_ID,
    tamigloo_refinement_profile,
)


class RefinementArtifactTests(unittest.TestCase):
    def test_provenance_registry_matches_runtime_pins(self) -> None:
        root = Path(__file__).resolve().parents[1]
        provenance = json.loads(
            (root / "third_party/protocol-verification-refinement/PROVENANCE.json").read_text(
                encoding="utf-8"
            )
        )
        for name, spec in ASSET_CATALOG.items():
            self.assertEqual(provenance["distribution"][name]["sha256"], spec["sha256"])
            self.assertEqual(provenance["distribution"][name]["url"], spec["url"])
        for name, spec in METADATA_CATALOG.items():
            self.assertEqual(provenance["metadata_files"][name]["sha256"], spec["sha256"])

    def test_fetch_materializes_hash_verified_component_and_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            archive = root / "source.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("demo/source.txt", "verified")
            archive_bytes = archive.read_bytes()
            readme = b"readme\n"
            license_text = b"license\n"
            payloads = {"asset": archive_bytes, "readme": readme, "license": license_text}

            def downloader(url: str, target: Path) -> None:
                target.write_bytes(payloads[url])

            report = fetch_artifact(
                root / "install",
                components=("demo",),
                asset_catalog={
                    "demo": {
                        "url": "asset",
                        "sha256": hashlib.sha256(archive_bytes).hexdigest(),
                        "size": len(archive_bytes),
                        "archive_root": "demo",
                    }
                },
                metadata_catalog={
                    "UPSTREAM_README.md": {
                        "url": "readme",
                        "sha256": hashlib.sha256(readme).hexdigest(),
                    },
                    "LICENSE": {
                        "url": "license",
                        "sha256": hashlib.sha256(license_text).hexdigest(),
                    },
                },
                downloader=downloader,
            )
            self.assertTrue(report["ok"])
            self.assertEqual(
                (root / "install/demo/source.txt").read_text(encoding="utf-8"), "verified"
            )

    def test_tamigloo_profile_accepts_initialized_role_state_names(self) -> None:
        report = inspect_tamigloo_profile(
            "rule Init: [ Fr(~rid) ] --> [ Setup_Alice(~rid) ]\n"
            "rule Step: [ Setup_Alice(rid) ] --> [ St_Alice_1(rid) ]\n"
        )
        self.assertTrue(report["passed"])
        self.assertEqual(report["profile_id"], TAMIGLOO_PROFILE_ID)
        self.assertEqual(report["setup_roles"], ["Alice"])
        self.assertEqual(report["initialized_roles"], ["Alice"])
        self.assertEqual(report["state_facts"], [{"role": "Alice", "step": 1}])
        self.assertEqual(
            [(row["name"], row["kind"]) for row in report["rules"]],
            [("Init", "setup"), ("Step", "state")],
        )
        self.assertEqual(report["rules"][0]["span"], {"line_start": 1, "line_end": 1})

    def test_tamigloo_profile_is_machine_readable_and_content_addressed(self) -> None:
        profile = tamigloo_refinement_profile()
        recorded = profile.pop("profile_sha256")
        encoded = json.dumps(
            profile,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        self.assertEqual(recorded, hashlib.sha256(encoded).hexdigest())
        self.assertEqual(profile["profile_id"], TAMIGLOO_PROFILE_ID)
        self.assertIn("term_and_equational_theory_fragment", profile["declared_not_yet_enforced"])

    def test_tamigloo_profile_ignores_fact_names_in_comments(self) -> None:
        report = inspect_tamigloo_profile(
            "// Setup_Alice(rid) and St_Alice_1(rid) are only prose\n"
            "rule Env: [ Fr(~x) ] --> [ Out(~x) ]\n"
        )
        self.assertFalse(report["passed"])
        self.assertEqual(report["setup_roles"], [])
        self.assertEqual(report["state_facts"], [])
        self.assertEqual(
            {row["code"] for row in report["diagnostics"]},
            {
                "tamigloo.profile.missing_setup_fact",
                "tamigloo.profile.missing_state_fact",
            },
        )

    def test_tamigloo_profile_reports_upstream_rule_shape_failures(self) -> None:
        report = inspect_tamigloo_profile(
            "rule BadSetup:\n"
            "  [ Fr(~rid) ] --[ Initialized() ]-> [ Setup_Alice(f(~rid)) ]\n"
            "rule MixedRole:\n"
            "  [ Setup_Alice(rid) ] --> [ St_Bob_1(rid) ]\n"
            "rule Terminal:\n"
            "  [ St_Bob_1(rid) ] --> [ Out(rid) ]\n"
        )
        self.assertFalse(report["passed"])
        codes = {row["code"] for row in report["diagnostics"]}
        self.assertTrue(
            {
                "tamigloo.profile.setup_rule.empty_actions",
                "tamigloo.profile.setup_rule.literal_conclusion_terms",
                "tamigloo.profile.state_rule.mixed_roles",
                "tamigloo.profile.rule.invalid_shape",
                "tamigloo.profile.uninitialized_role",
            }.issubset(codes)
        )
        for row in report["diagnostics"]:
            self.assertTrue(
                {
                    "code",
                    "severity",
                    "path",
                    "span",
                    "actual",
                    "expected",
                    "backend_impact",
                    "message",
                }.issubset(row)
            )

    def test_tamigloo_profile_requires_run_identifier_arguments(self) -> None:
        report = inspect_tamigloo_profile(
            "rule Init: [ Fr(~rid) ] --> [ Setup_Alice() ]\n"
            "rule Step: [ Setup_Alice() ] --> [ St_Alice_1() ]\n"
        )
        self.assertFalse(report["passed"])
        self.assertEqual(
            {row["code"] for row in report["diagnostics"]},
            {
                "tamigloo.profile.setup.missing_rid",
                "tamigloo.profile.state.missing_rid",
            },
        )

    def test_tamigloo_profile_reports_backend_mismatch_without_dsl_violation(self) -> None:
        report = inspect_tamigloo_profile("rule R: [ State_session(x) ] --> []")
        self.assertFalse(report["passed"])
        self.assertEqual(
            {row["code"] for row in report["diagnostics"]},
            {
                "tamigloo.profile.missing_setup_fact",
                "tamigloo.profile.missing_state_fact",
            },
        )

    def test_prepare_job_binds_model_config_and_profile(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            model = root / "model.spthy"
            model.write_text(
                "theory X begin\nrule I: [Fr(~r)] --> [Setup_A(~r)]\n"
                "rule S: [Setup_A(r)] --> [St_A_1(r)]\nend\n",
                encoding="utf-8",
            )
            report = prepare_io_spec_job(model, root / "job", module="demo")
            self.assertTrue(report["profile"]["passed"])
            self.assertEqual(report["model_sha256"], hashlib.sha256(model.read_bytes()).hexdigest())
            config = Path(report["config"]).read_text(encoding="utf-8")
            self.assertIn(f"input_file {model.resolve()}\n", config)
            self.assertIn("verifier gobra\n", config)
            manifest = json.loads(Path(report["manifest"]).read_text(encoding="utf-8"))
            self.assertEqual(manifest["config_sha256"], report["config_sha256"])
            self.assertEqual(manifest["profile"]["profile_id"], TAMIGLOO_PROFILE_ID)
            self.assertEqual(
                manifest["profile"]["profile_sha256"],
                tamigloo_refinement_profile()["profile_sha256"],
            )

    def test_compiled_protocol_bridge_rejects_unbound_model(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            with self.assertRaises(ArtifactIntegrityError):
                prepare_compiled_protocol_job(
                    {"model_spthy": "theory X begin end\n", "model_sha256": "0" * 64},
                    Path(name) / "job",
                    module="demo",
                )

    def test_compiled_protocol_bridge_preserves_sylph_hash_binding(self) -> None:
        source = (
            "theory X\nbegin\nrule I: [Fr(~r)] --> [Setup_A(~r)]\n"
            "rule S: [Setup_A(r)] --> [St_A_1(r)]\nend\n"
        )
        digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
        compiled = {
            "model_spthy": source,
            "model_sha256": digest,
            "protocol_dsl_sha256": "d" * 64,
            "compiler_report": {"artifact_binding": "b" * 64},
        }
        with tempfile.TemporaryDirectory() as name:
            report = prepare_compiled_protocol_job(compiled, Path(name) / "job", module="demo")
            self.assertEqual(report["sylph_tr_binding"]["model_sha256"], digest)
            manifest = json.loads(Path(report["manifest"]).read_text(encoding="utf-8"))
            self.assertEqual(manifest["sylph_tr_binding"]["protocol_dsl_sha256"], "d" * 64)

    def test_zip_traversal_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            archive = root / "bad.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("../escape.txt", "bad")
            with self.assertRaises(ArtifactIntegrityError):
                _safe_extract(archive, root / "out")

    def test_safe_relative_zip_symlink_is_materialized_as_a_file(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            archive = root / "links.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("root/target.txt", "content")
                link = zipfile.ZipInfo("root/link.txt")
                link.create_system = 3
                link.external_attr = 0o120777 << 16
                bundle.writestr(link, "target.txt")
            output = root / "out"
            _safe_extract(archive, output)
            self.assertEqual((output / "root/link.txt").read_text(encoding="utf-8"), "content")

    def test_dangling_relative_zip_symlink_preserves_its_payload(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            archive = root / "links.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                link = zipfile.ZipInfo("root/link.txt")
                link.create_system = 3
                link.external_attr = 0o120777 << 16
                bundle.writestr(link, "missing.txt")
            output = root / "out"
            _safe_extract(archive, output)
            self.assertEqual((output / "root/link.txt").read_text(encoding="utf-8"), "missing.txt")

    def test_generator_fails_closed_on_profile_mismatch_before_execution(self) -> None:
        with self.assertRaisesRegex(ArtifactError, "lexical profile"):
            run_io_spec_generator(
                ".",
                {"profile": {"passed": False}, "config": "missing", "config_sha256": "x"},
            )


if __name__ == "__main__":
    unittest.main()
