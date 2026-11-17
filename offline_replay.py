"""Offline, deterministic replay of the upstream RARR orchestration.

The upstream editor, question generator, and agreement gate run unchanged. Their
external language-model responses and search results are replaced by fixtures.
This verifies control flow only; it is not a semantic or paper-score replication.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import types
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
UPSTREAM = ROOT / "upstream"
FIXTURES = ROOT / "fixtures.json"
RESULTS = ROOT / "offline-results.json"


class FakeOpenAIError(Exception):
    pass


class Completion:
    responses: list[str] = []
    calls: list[dict] = []

    @classmethod
    def create(cls, **kwargs):
        cls.calls.append({"model": kwargs["model"], "temperature": kwargs["temperature"]})
        if not cls.responses:
            raise AssertionError("Unexpected model call: fixture response queue is empty")
        response = types.SimpleNamespace(text=cls.responses.pop(0))
        return types.SimpleNamespace(choices=[response])


def install_external_fixtures():
    openai = types.ModuleType("openai")
    openai.Completion = Completion
    openai.error = types.SimpleNamespace(OpenAIError=FakeOpenAIError)
    sys.modules["openai"] = openai

    search = types.ModuleType("utils.search")
    search.evidence = None

    def run_search(*, query, **_kwargs):
        assert search.evidence is not None
        return [{"text": search.evidence, "query": query, "source": "fixed_fixture"}]

    search.run_search = run_search
    sys.modules["utils.search"] = search

    selection = types.ModuleType("utils.evidence_selection")

    def select_evidences(result):
        return [{"text": e["text"]} for e in result["revisions"][0]["evidences"]]

    selection.select_evidences = select_evidences
    sys.modules["utils.evidence_selection"] = selection
    return search


def load_upstream_editor():
    sys.path.insert(0, str(UPSTREAM))
    spec = importlib.util.spec_from_file_location(
        "upstream_rarr_editor", UPSTREAM / "run_editor_sequential.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    search = install_external_fixtures()
    upstream = load_upstream_editor()
    fixtures = json.loads(FIXTURES.read_text(encoding="utf-8"))
    results = []

    for case in fixtures["cases"]:
        search.evidence = case["evidence"]
        Completion.responses = [case["question_response"], case["gate_response"]]
        if case.get("edit_response"):
            Completion.responses.append(case["edit_response"])
        Completion.calls = []

        output = upstream.run_editor_one_instance(
            claim=case["claim"],
            model="offline-scripted-responses",
            num_rounds_qgen=1,
            max_edit_ratio=case["max_edit_ratio"],
        )
        revised = output["revisions"][0]["revised_text"]
        gate = output["revisions"][0]["agreement_gates"][0]
        expected_calls = case["expected_model_calls"]
        assert revised == case["expected_revised_text"], (case["id"], revised)
        assert gate["is_open"] == case["expected_gate_open"], (case["id"], gate)
        assert len(Completion.calls) == expected_calls, (case["id"], Completion.calls)
        assert not Completion.responses, (case["id"], "unused fixture response")
        assert output["selected_evidences"] == [{"text": case["evidence"]}]
        results.append(
            {
                "id": case["id"],
                "passed": True,
                "gate_open": gate["is_open"],
                "original_text": case["claim"],
                "revised_text": revised,
                "evidence": case["evidence"],
                "scripted_model_calls": len(Completion.calls),
                "revision_steps": output["revisions"][0]["revision_steps"],
            }
        )

    cli_case = fixtures["cases"][0]
    cli_input = ROOT / "cli-input.jsonl"
    cli_output = ROOT / "cli-output.jsonl"
    cli_input.write_text(
        json.dumps({"input_info": {"claim": cli_case["claim"]}}) + "\n",
        encoding="utf-8",
    )
    search.evidence = cli_case["evidence"]
    Completion.responses = [
        cli_case["question_response"],
        cli_case["gate_response"],
        cli_case["edit_response"],
    ]
    Completion.calls = []
    old_argv = sys.argv
    try:
        sys.argv = [
            str(UPSTREAM / "run_editor_sequential.py"),
            "--input_file", str(cli_input),
            "--output_file", str(cli_output),
            "--claim_field", "claim",
            "--model", "offline-scripted-responses",
            "--num_rounds_qgen", "1",
            "--max_edit_ratio", str(cli_case["max_edit_ratio"]),
        ]
        upstream.main()
    finally:
        sys.argv = old_argv
    cli_result = json.loads(cli_output.read_text(encoding="utf-8").splitlines()[0])
    assert cli_result["result"]["revisions"][0]["revised_text"] == cli_case[
        "expected_revised_text"
    ]
    assert len(Completion.calls) == cli_case["expected_model_calls"]
    assert not Completion.responses

    revision = subprocess.check_output(
        ["git", "-C", str(UPSTREAM), "rev-parse", "HEAD"], text=True
    ).strip()
    report = {
        "kind": "offline_scripted_replay_not_semantic_validation",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "upstream_commit": revision,
        "python": sys.version.split()[0],
        "external_model_calls": 0,
        "external_search_calls": 0,
        "case_count": len(results),
        "passed_count": sum(r["passed"] for r in results),
        "cli_replay_passed": True,
        "cli_output": str(cli_output),
        "cases": results,
    }
    RESULTS.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Offline replay: {report['passed_count']}/{report['case_count']} passed")
    print(f"Results: {RESULTS}")


if __name__ == "__main__":
    main()
