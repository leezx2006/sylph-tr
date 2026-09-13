import copy

import pytest

from sylph_tr.generation.certified_protocol_sketch import (
    CertifiedSketchError,
    compile_certified_protocol_sketch,
    list_certified_protocol_sketches,
    validate_completion,
)
from sylph_tr.generation.protocol_sketch_library import verified_sketch_library


def test_signed_catalog_yields_exactly_fifteen_executable_families() -> None:
    rows = list_certified_protocol_sketches()
    assert len(rows) == 15
    assert len({row["source_family_id"] for row in rows}) == 15
    assert all(row["authority"] == "design_template_only_instance_requires_fresh_proof" for row in rows)
    assert all(row["certificate"]["instance_proof_inherited"] is False for row in rows)


def test_all_default_instances_compile_deterministically_to_typed_ir() -> None:
    for sketch in list_certified_protocol_sketches():
        first = compile_certified_protocol_sketch(sketch["sketch_id"], {})
        second = compile_certified_protocol_sketch(sketch["sketch_id"], {})
        assert first["model_sha256"] == second["model_sha256"]
        assert first["instance_sha256"] == second["instance_sha256"]
        assert first["scoped_ir"]["preservation_checks"]["property_ast_preserved"]
        assert first["local_derivability"]["passed"]
        assert first["tamarin_plan"]["fresh_reverification_required"]
        assert first["proof_authority"] == "none_until_real_tamarin_reverification"


def test_completion_rejects_code_injection_and_role_aliasing() -> None:
    sketch = next(row for row in list_certified_protocol_sketches() if row["sketch_id"] == "wpa3_sae/v2")
    defaults = {row["id"]: row["default"] for row in sketch["holes"]}
    with pytest.raises(CertifiedSketchError, match="undeclared holes"):
        validate_completion(sketch["sketch_id"], {**defaults, "raw_tamarin": "rule Escape"})
    role_holes = [row["id"] for row in sketch["holes"] if row["kind"] == "public_role_variable"]
    aliased = copy.deepcopy(defaults)
    for hole in role_holes:
        aliased[hole] = "SamePeer"
    with pytest.raises(CertifiedSketchError, match="pairwise distinct"):
        validate_completion(sketch["sketch_id"], aliased)


def test_every_sketch_exposes_applicability_negative_conditions_and_proof_obligations() -> None:
    for row in list_certified_protocol_sketches():
        assert row["applicability"]["requires"]
        assert row["applicability"]["supports"]
        assert row["negative_conditions"] or row["unsupported_requirements"]
        assert "rule_seal" in row["proof_obligations"]
        assert "tamarin_wellformedness" in row["proof_obligations"]
        assert row["no_applicable_sketch_when"]


def test_public_role_holes_are_bijective_alpha_renamings() -> None:
    sketch = next(
        row
        for row in list_certified_protocol_sketches()
        if row["sketch_id"] == "needham_schroeder_lowe/v2"
    )
    completion = {row["id"]: row["default"] for row in sketch["holes"]}
    role_holes = [
        row["id"]
        for row in sketch["holes"]
        if row["kind"] == "public_role_variable"
    ]
    assert len(role_holes) >= 2
    left, right = role_holes[:2]
    completion[left], completion[right] = completion[right], completion[left]
    compiled = compile_certified_protocol_sketch(sketch["sketch_id"], completion)
    checks = compiled["scoped_ir"]["preservation_checks"]
    assert checks["alpha_renaming_round_trip_exact"] is True
    assert checks["trace_isomorphism_preserved_by_bijective_alpha_renaming"] is True


def test_every_sketch_has_two_machine_rejected_negative_completions() -> None:
    for sketch in list_certified_protocol_sketches():
        defaults = {row["id"]: row["default"] for row in sketch["holes"]}
        examples = sketch["negative_completion_examples"]
        assert len(examples) >= 2
        for example in examples:
            with pytest.raises(CertifiedSketchError):
                validate_completion(
                    sketch["sketch_id"],
                    {**defaults, **example["completion_patch"]},
                )


def test_family_certificate_and_artifact_isolation_fail_closed() -> None:
    target = next(row for row in list_certified_protocol_sketches() if row["source_family_id"] == "5g-aka")
    for isolation in (
        {"evaluation_case_id": "loo-family", "excluded_family_ids": ["5g-aka"]},
        {"evaluation_case_id": "loo-cert", "excluded_certificate_sha256": [target["certificate"]["sha256"]]},
        {"evaluation_case_id": "loo-model", "excluded_artifact_sha256": [target["certificate"]["source_model_sha256"]]},
    ):
        library = verified_sketch_library(isolation=isolation)
        assert target["sketch_id"] not in {row["sketch_id"] for row in library["executable_sketches"]}
        assert library["counts"]["executable_sketches"] == 14
