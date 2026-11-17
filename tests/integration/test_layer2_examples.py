"""Runnable hand-authored interface examples, not protocol research results."""
import importlib.util
from pathlib import Path

from sylph_tr.training import export_sft_rows, validate_dataset


def test_three_examples_have_aligned_public_sources_and_host_valid_targets():
    location = Path(__file__).resolve().parents[2] / "examples/layer1-structured-handoff/build_examples.py"
    assert location.is_file(), "three reusable structured examples are missing"
    spec = importlib.util.spec_from_file_location("layer2_examples", location)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rows = module.build_samples()
    report = validate_dataset(rows)
    assert report["passed"], report["violations"]
    assert len(export_sft_rows(rows)) == 3
    assert {r["task"] for r in rows} == {"SemanticPlanGenerate", "SemanticPlanRepair", "SemanticPlanClarify"}
    for row in rows:
        assert row["audit"]["annotation_status"] == "test_fixture_only"
        assert row["audit"]["layer1_input_kind"] == "synthetic_fixture"
        modules = row["input"]["layer1_output"]["structure"]["modules"]
        assert all(any(bucket for bucket in value.values()) for value in modules.values())
        assert "auth_transcript" in row["input"]["source_context"]["documents"][0]["text"]
    clarification = rows[2]
    assert "environment_public" not in clarification["input"]
    assert any(u["id"] == "verification_key/trust_basis" for u in clarification["input"]["layer1_output"]["unresolved_items"])


def test_training_cannot_approve_output_drift_by_changing_the_validation_environment():
    import json
    from sylph_tr.generation.planning.semantic_action_context import public_requirement_environment
    location = Path(__file__).resolve().parents[2] / "examples/layer1-structured-handoff/samples.jsonl"
    row = json.loads(location.read_text(encoding="utf-8").splitlines()[0])
    row["audit"]["validation_environment"]["messages"][1]["fields"].append("challenge")
    row["input"]["environment_public"] = public_requirement_environment(row["audit"]["validation_environment"])
    report = validate_dataset([row])
    assert not report["passed"], "matching output and label environment cannot override the source handoff"
    assert any("alignment" in v.get("message", "") for v in report["violations"])
