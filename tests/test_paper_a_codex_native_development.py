from __future__ import annotations

import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_development_design_is_candidate_free_disjoint_and_eight_family() -> None:
    module = _load(
        "build_dev_design", "tools/research/build_paper_a_development_32_design.py"
    )
    design = module.build_design()
    rows = design["requirements"]
    assert len(rows) == 32
    assert len({row["family"] for row in rows}) == 8
    assert all(row["split"] == "development" for row in rows)
    assert all("candidate" not in row for row in rows)
    assert design["family_partition"]["overlap"] == []
    assert all(
        row["input_packet_sha256"] == module.canonical_hash(row["input_packet"])
        for row in rows
    )


def test_native_generation_prompt_exposes_only_public_requirement() -> None:
    design_module = _load(
        "build_dev_design_prompt", "tools/research/build_paper_a_development_32_design.py"
    )
    runner = _load(
        "run_codex_dev", "tools/research/run_codex_native_development_v1.py"
    )
    row = design_module.build_design()["requirements"][0]
    messages = runner.prompt_messages(row)
    joined = "\n".join(message["content"] for message in messages)
    assert row["input_packet"]["natural_language"] in joined
    assert "private contract" not in joined.lower()
    assert "reference candidate" not in joined.lower()
    assert "Never claim that Tamarin verified it" in joined
    assert "Return a single self-contained .spthy theory" in joined


def test_native_source_validation_rejects_markdown_and_accepts_theory() -> None:
    runner = _load(
        "run_codex_dev_validation", "tools/research/run_codex_native_development_v1.py"
    )
    assert runner.validate_model_source("theory X\nbegin\nend") == "theory X\nbegin\nend\n"
    try:
        runner.validate_model_source("```tamarin\ntheory X\nbegin\nend\n```")
    except ValueError as exc:
        assert "Markdown" in str(exc)
    else:
        raise AssertionError("Markdown-fenced source must be rejected")
