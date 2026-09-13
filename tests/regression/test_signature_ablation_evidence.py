from copy import deepcopy

import pytest

from tools.evaluation.compile_signature_operator_ablation_report import _comparison_rows, _markdown


def reports():
    cases = [
        {"case_id": "left", "executability_proved": True, "security_goal_proved": False,
         "semantic_fidelity_passed": False, "strict_three_endpoint": False},
        {"case_id": "right", "executability_proved": False, "security_goal_proved": True,
         "semantic_fidelity_passed": False, "strict_three_endpoint": False},
    ]
    counts = {"total": 2, "positive": 2, "executability_proved": 1, "security_goal_proved": 1,
              "positive_executability_proved": 1, "positive_security_goal_proved": 1,
              "machine_two_endpoint": 1, "strict_three_endpoint": 0,
              "model_calls": 0, "total_tokens": 0, "cegis_activations": 0}
    normal = {"counts": counts, "cases": cases}
    strict = {"counts": {"strict_three_endpoint": 2}, "records": [
        {**case, "strict_three_endpoint": True, "signed_evidence_verified": True,
         "review_passed": True, "status": "verified"} for case in cases
    ]}
    return {"llm": {"counts": counts, "records": deepcopy(cases)},
            "fixed": deepcopy(normal), "atomic": deepcopy(normal), "cegis": deepcopy(normal),
            "fixed_strict": deepcopy(strict), "atomic_strict": deepcopy(strict), "cegis_strict": deepcopy(strict)}


def test_disjoint_endpoint_successes_never_become_joint_success():
    rows = _comparison_rows(**reports())
    assert [row["machine_two_endpoint"] for row in rows] == [0, 0, 0, 0]
    assert [row["executability_proved"] for row in rows] == [1, 1, 1, 1]
    assert [row["security_goal_proved"] for row in rows] == [1, 1, 1, 1]


def test_strict_flags_and_aggregate_counts_cannot_override_missing_proof_endpoint():
    rows = _comparison_rows(**reports())
    assert [row["strict_three_endpoint"] for row in rows] == [0, 0, 0, 0]


@pytest.mark.parametrize("fault", ["duplicate", "different_review_ids", "missing_cases", "different_arm_ids"])
def test_comparison_rejects_unjoinable_case_evidence(fault):
    data = reports()
    if fault == "duplicate":
        data["fixed"]["cases"][1]["case_id"] = "left"
    elif fault == "different_review_ids":
        data["fixed_strict"]["records"][1]["case_id"] = "alien"
    elif fault == "different_arm_ids":
        data["llm"]["records"][1]["case_id"] = "alien"
    else:
        del data["fixed"]["cases"]
    with pytest.raises(ValueError):
        _comparison_rows(**data)


def test_markdown_does_not_invent_five_successes_from_an_empty_comparison():
    markdown = _markdown({"comparison": [], "git": {"branch": "test", "head": "test", "dirty": True}})
    assert "5/5" not in markdown
    assert "3/5" not in markdown


def test_markdown_labels_unequal_inputs_as_not_a_fair_effect_comparison():
    markdown = _markdown({"comparison": _comparison_rows(**reports()),
                          "git": {"branch": "test", "head": "test", "dirty": True}})
    assert "不能据此判断方法优劣或成功率提升" in markdown
    assert "0/2" in markdown


def test_report_main_records_unfair_comparison_without_hardcoded_success(tmp_path, monkeypatch):
    import argparse
    import json
    from tools.evaluation import compile_signature_operator_ablation_report as compiler
    data = reports()
    for report in data.values():
        rows = report.get("cases", report.get("records"))
        rows.extend({"case_id": str(i), "executability_proved": False, "security_goal_proved": False} for i in range(3))
    data.update(negative={"counts": {"negative_correctly_rejected": 0, "negative": 5}},
                cegis_probe={"counts": {"total": 1, "cegis_activations": 1, "cegis_round_records": 2, "machine_two_endpoint": 1}},
                cegis_probe_strict={"counts": {"strict_three_endpoint": 1}})
    args = {}
    for key, body in data.items():
        path = tmp_path / (key + ".json")
        path.write_text(json.dumps(body), encoding="utf-8")
        args[key] = path
    args.update(output=tmp_path / "comparison.json", markdown=tmp_path / "comparison.md")
    monkeypatch.setattr(compiler, "parse_args", lambda: argparse.Namespace(**args))
    assert compiler.main() == 0
    result = json.loads(args["output"].read_text(encoding="utf-8"))
    assert result["effect_comparison_admissible"] is False
    assert all(row["strict_three_endpoint"] == 0 for row in result["comparison"])
    assert "five candidates passed" not in result["supported_claim"]
    original = args["output"].read_bytes()
    with pytest.raises(ValueError, match="exist"):
        compiler.main()
    assert args["output"].read_bytes() == original
