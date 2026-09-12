from __future__ import annotations

import importlib.util
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

from sylph_tr.verification.imported_model_refinement import (
    build_imported_ir,
    render_imported_ir,
)


ROOT = Path(__file__).resolve().parents[1]
LIBRARY = ROOT / "knowledge_base" / "verified_sketches-v2"


def test_v2_registry_has_24_honest_statuses() -> None:
    registry = json.loads((LIBRARY / "family-registry.json").read_text(encoding="utf-8"))
    families = registry["families"]
    assert len(families) == 24
    assert len({row["family_id"] for row in families}) == 24
    certificate_ids = {
        path.parent.name for path in (LIBRARY / "families").glob("*/certificate.json")
    }
    assert all(row["status"] in {"candidate", "certified_pair"} for row in families)
    assert {row["family_id"] for row in families if row["certified"]} == certificate_ids
    assert {row["family_id"] for row in families if row["llm_eligible"]} == certificate_ids


def test_v2_public_catalog_contains_only_certified_entries_and_fails_closed() -> None:
    catalog = json.loads((LIBRARY / "public-llm-catalog.json").read_text(encoding="utf-8"))
    certificate_ids = {
        path.parent.name for path in (LIBRARY / "families").glob("*/certificate.json")
    }
    assert {row["family_id"] for row in catalog["certified_sketches"]} == certificate_ids
    branches = catalog["selection_contract"]["oneOf"]
    assert any(
        row["properties"].get("decision", {}).get("const") == "no_applicable_sketch"
        for row in branches
    )


def test_v2_governance_audit_passes_with_valid_certificates() -> None:
    spec = importlib.util.spec_from_file_location(
        "audit_verified_sketches_v2",
        ROOT / "tools" / "generation" / "audit_verified_sketches_v2.py",
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    report = module.audit(LIBRARY)
    assert report["passed"] is True
    assert report["counts"]["candidate_families"] == 24
    assert report["counts"]["valid_certificates"] == len(
        list((LIBRARY / "families").glob("*/certificate.json"))
    )


def _tree_hashes(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in root.rglob("*")
        if path.is_file()
    }


def test_v2_builder_is_reproducible(tmp_path: Path) -> None:
    isolated_library = tmp_path / "verified_sketches-v2"
    shutil.copytree(LIBRARY, isolated_library)
    fixed_built_at = "2000-01-01T00:00:00+00:00"
    repository_before = _tree_hashes(LIBRARY)

    def build_isolated() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "generation" / "build_verified_sketches_v2.py"),
                "--output",
                str(isolated_library),
                "--built-at",
                fixed_built_at,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    completed = build_isolated()
    assert completed.returncode == 0, completed.stderr
    report = json.loads((isolated_library / "BUILD_REPORT.json").read_text(encoding="utf-8"))
    assert report["built_at"] == fixed_built_at
    first_build = _tree_hashes(isolated_library)
    completed = build_isolated()
    assert completed.returncode == 0, completed.stderr
    assert _tree_hashes(isolated_library) == first_build
    assert _tree_hashes(LIBRARY) == repository_before
    assert report["candidate_protocol_families"] == 24
    assert report["concrete_pairs_materialized"] >= 2
    certified = len(list((LIBRARY / "families").glob("*/certificate.json")))
    assert report["correct_models_fully_proved"] == certified
    assert report["certified_for_llm"] == certified


def test_imported_ir_ignores_hyphenated_quoted_public_names() -> None:
    source = """theory QuotedNames
begin

rule Emit:
  [ Fr( ~x ) ] --> [ Out( <'iae-require-interaction', ~x> ) ]

end
"""
    ir = build_imported_ir(
        source,
        family_id="quoted-names",
        variant="correct",
        source_model_sha256="0" * 64,
        tamarin_version="test",
    )
    assert ir["derivability"]["passed"] is True
    assert render_imported_ir(ir) == source


def test_imported_ir_preserves_generated_restrictions_between_rules() -> None:
    source = """theory Interstitial
begin

rule First:
  [ Fr( ~x ) ] --[ Restr_First( ~x ) ]-> [ Mid( ~x ) ]

restriction Restr_First_1:
  "All x #i. Restr_First(x) @ i ==> x = x"

rule Second:
  [ Mid( x ) ] --> [ Out( x ) ]

end
"""
    ir = build_imported_ir(
        source,
        family_id="interstitial",
        variant="correct",
        source_model_sha256="1" * 64,
        tamarin_version="test",
    )
    assert ir["derivability"]["passed"] is True
    assert "restriction Restr_First_1" in ir["segments"]["rules"][0]["source"]
    assert render_imported_ir(ir) == source


def test_imported_ir_rejects_unconstructible_output_variable() -> None:
    source = """theory MissingSource
begin

rule Bad:
  [ Fr( ~x ) ] --> [ Out( y ) ]

end
"""
    ir = build_imported_ir(
        source,
        family_id="missing-source",
        variant="mutant",
        source_model_sha256="2" * 64,
        tamarin_version="test",
    )
    assert ir["derivability"]["passed"] is False
    assert ir["derivability"]["violations"][0]["variable"] == "y"
