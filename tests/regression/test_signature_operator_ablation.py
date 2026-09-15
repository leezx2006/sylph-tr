from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
import threading
import pytest

from sylph_tr.benchmark.signature_operator_pilot import (
    build_signature_operator_pilot_cases,
)
from tools.evaluation.run_signature_operator_llm_baseline import (
    _build_workflow_payload,
    _is_terminal_state,
    _request_json,
    _summarize_workflow,
)
from tools.evaluation.run_signature_operator_fixed_baseline import (
    _summarize_pipeline,
)
from tools.evaluation.run_signature_operator_canonical_cegis import (
    _build_operator_workflow_payload,
    _build_replayable_state_probe_case,
    _summarize_operator_workflow,
)
from tools.evaluation.compile_signature_operator_ablation_report import (
    _comparison_rows,
    _markdown,
)
from unit.test_signature_goal_search import signature_goal
from tools.evaluation import run_signature_operator_canonical_cegis as canonical_runner
from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph


def test_llm_baseline_payload_hides_frozen_requirement_environment() -> None:
    case = build_signature_operator_pilot_cases()[0]

    payload = _build_workflow_payload(case)

    assert payload["workflow_kind"] == "semantic_action"
    assert payload["natural_language"] == case["natural_language"]
    assert "requirement_environment" not in payload
    assert payload["provider"] == "codex_app_cli"
    assert payload["model"] == "gpt-5.6-sol"
    assert payload["reasoning_effort"] == "low"
    assert payload["executable_operator_mode"] is False
    assert payload["text_rag_enabled"] is False


def test_llm_baseline_terminal_states_include_fidelity_boundary() -> None:
    assert _is_terminal_state("awaiting_fidelity") is True
    assert _is_terminal_state("succeeded") is True
    assert _is_terminal_state("failed") is True
    assert _is_terminal_state("timeout") is True
    assert _is_terminal_state("running") is False
    assert _is_terminal_state("queued") is False


def test_llm_baseline_summary_never_counts_missing_fidelity_as_strict_success() -> None:
    workflow = {
        "state": "awaiting_fidelity",
        "semantic_fidelity_passed": False,
        "executability_proved": True,
        "security_goal_proved": True,
        "terminal_reason": "semantic_fidelity_required",
        "model_usage_summary": {
            "call_count": 2,
            "total_tokens": 1234,
        },
    }

    summary = _summarize_workflow("case-a", workflow)

    assert summary["semantic_fidelity_passed"] is False
    assert summary["executability_proved"] is True
    assert summary["security_goal_proved"] is True
    assert summary["strict_three_endpoint"] is False
    assert summary["model_calls"] == 2
    assert summary["total_tokens"] == 1234


def test_llm_baseline_http_client_identifies_as_benchmark_console() -> None:
    observed: dict[str, str | None] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - stdlib callback name
            observed["client"] = self.headers.get("X-Sylph-TR-Client")
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = json.dumps({"ok": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        _request_json(
            "POST",
            f"http://127.0.0.1:{server.server_address[1]}/workflows",
            {},
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert observed["client"] == "benchmark-console"


def test_fixed_baseline_summary_requires_all_three_endpoints() -> None:
    summary = _summarize_pipeline(
        "case-b",
        {
            "status": "semantic_fidelity_required",
            "semantic_fidelity_passed": False,
            "executability_proved": True,
            "security_goal_proved": True,
            "accepted": False,
            "rule_seal_report": {"passed": True},
        },
    )

    assert summary == {
        "case_id": "case-b",
        "status": "semantic_fidelity_required",
        "rule_seal_passed": True,
        "semantic_fidelity_passed": False,
        "executability_proved": True,
        "security_goal_proved": True,
        "strict_three_endpoint": False,
        "strict_acceptance_source": "service_unified_verdict",
        "strict_acceptance_trust_boundary": "configured service projection; not an independent receipt, signature or proof verifier",
    }


def test_canonical_cegis_payload_hides_all_declared_message_edges() -> None:
    case = build_signature_operator_pilot_cases()[1]

    payload = _build_operator_workflow_payload(case)

    assert payload["workflow_kind"] == "semantic_action"
    assert payload["requirement_environment"]["messages"] == []
    assert case["requirement_environment"]["messages"]
    assert payload["executable_operator_mode"] is True
    assert payload["text_rag_enabled"] is False


def test_goal_only_workflow_payload_does_not_send_a_precomputed_environment():
    case = {"natural_language": "Authenticate and agree on scope.", "signature_goal": signature_goal()}

    payload = _build_operator_workflow_payload(case)

    assert "requirement_environment" not in payload
    assert payload["signature_goal"] == signature_goal()
    assert payload["executable_operator_mode"] is True


def test_goal_runner_keeps_original_input_separate_from_derived_environment(tmp_path, monkeypatch):
    dataset = tmp_path / "goals.json"
    dataset.write_text(json.dumps({"cases": [{
        "case_id": "goal-only", "natural_language": "Authenticate scope and context.",
        "signature_goal": signature_goal(),
    }]}), encoding="utf-8")
    output = tmp_path / "results"
    composition = synthesize_signature_operator_graph(signature_goal())

    def request(method, url, payload=None):
        # Only the HTTP boundary is replaced; execute real payload, persistence and scoring.
        assert method == "POST"
        assert "requirement_environment" not in payload
        assert payload["signature_goal"]["agreement_fields"] == ["scope", "context"]
        return {
            "workflow_id": "goal-workflow", "state": "awaiting_fidelity",
            "options": {"operator_cegis_enabled": True},
            "semantic_fidelity_passed": False, "executability_proved": True,
            "security_goal_proved": True, "operator_composition": composition,
        }

    monkeypatch.setattr(canonical_runner, "_request_json", request)
    monkeypatch.setattr(sys, "argv", ["runner", "--signature-goals", str(dataset), "--artifact-dir", str(output)])
    assert canonical_runner.main() == 0
    saved_goal = json.loads((output / "goal-only/public-signature-goal.json").read_text())
    assert saved_goal["before_challenge"] == []
    assert (output / "goal-only/derived-requirement-environment.json").exists()
    assert not (output / "goal-only/public-requirement-environment.json").exists()
    report = json.loads((output / "REPORT.json").read_text())
    assert report["arm"] == "goal_only_atomic_search_functionality"
    assert report["counts"]["strict_three_endpoint"] == 0
    assert report["counts"]["machine_two_endpoint"] == 1


@pytest.mark.parametrize("case_ids", [[], ["duplicate", "duplicate"], ["../escape"]])
def test_goal_runner_rejects_invalid_case_inventory_before_model_or_prover_calls(tmp_path, monkeypatch, case_ids):
    dataset = tmp_path / "goals.json"
    dataset.write_text(json.dumps({"cases": [{
        "case_id": name, "natural_language": "Authenticate scope.", "signature_goal": signature_goal(),
    } for name in case_ids]}), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["runner", "--signature-goals", str(dataset), "--artifact-dir", str(tmp_path / "out")])
    def no_request(*args, **kwargs):
        pytest.fail("invalid inventory reached the API")
    monkeypatch.setattr(canonical_runner, "_request_json", no_request)
    with pytest.raises(ValueError, match="inventory"):
        canonical_runner.main()


def test_goal_runner_rejects_changed_frozen_inputs_on_resume(tmp_path, monkeypatch):
    dataset = tmp_path / "goals.json"
    dataset.write_text(json.dumps({"cases": [{
        "case_id": "goal", "natural_language": "Authenticate scope.", "signature_goal": signature_goal(),
    }]}), encoding="utf-8")
    output = tmp_path / "out"
    output.mkdir()
    (output / "experiment-state.json").write_text(json.dumps({"input_sha256": "old-input", "cases": {}}))
    monkeypatch.setattr(sys, "argv", ["runner", "--signature-goals", str(dataset), "--artifact-dir", str(output)])
    def no_request(*args, **kwargs):
        pytest.fail("changed frozen input reached the API")
    monkeypatch.setattr(canonical_runner, "_request_json", no_request)
    with pytest.raises(ValueError, match="frozen"):
        canonical_runner.main()


def test_canonical_cegis_summary_reports_zero_activation_when_first_proof_passes() -> None:
    summary = _summarize_operator_workflow(
        "case-d",
        {
            "state": "awaiting_fidelity",
            "semantic_fidelity_passed": False,
            "executability_proved": True,
            "security_goal_proved": True,
            "operator_cegis": [],
            "model_usage_summary": {"call_count": 0, "total_tokens": 0},
            "operator_composition": {
                "search": {
                    "topology_mode": "synthesized_from_semantic_obligations"
                }
            },
        },
    )

    assert summary["machine_two_endpoint"] is True
    assert summary["strict_three_endpoint"] is False
    assert summary["cegis_activations"] == 0
    assert summary["model_calls"] == 0
    assert summary["topology_mode"] == "synthesized_from_semantic_obligations"


def test_real_cegis_probe_exposes_no_messages_but_declares_replayable_state() -> None:
    case = _build_replayable_state_probe_case()
    payload = _build_operator_workflow_payload(case)

    assert payload["requirement_environment"]["messages"] == []
    assert payload["requirement_environment"]["states"] == []
    assert payload["synthesis_constraints"]["explore_state_reuse_first"] is True


def test_canonical_cegis_runner_is_executable_from_repository_root() -> None:
    root = Path(__file__).resolve().parents[2]
    completed = subprocess.run(
        [
            sys.executable,
            "tools/evaluation/run_signature_operator_canonical_cegis.py",
            "--help",
        ],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr


def test_goal_runner_cegis_probe_flag_is_bound_into_hashed_payload(monkeypatch, tmp_path):
    dataset = tmp_path / "goals.json"
    dataset.write_text(json.dumps({"cases": [{
        "case_id": "probe", "natural_language": "Authenticate.", "signature_goal": signature_goal(),
    }]}), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["runner", "--signature-goals", str(dataset), "--explore-state-reuse-first"])
    args = canonical_runner.parse_args()
    cases = canonical_runner._load_cases(args)
    assert cases[0]["synthesis_constraints"] == {"explore_state_reuse_first": True}
    assert _build_operator_workflow_payload(cases[0])["synthesis_constraints"] == {"explore_state_reuse_first": True}


def test_goal_runner_interleaving_and_probe_options_both_reach_payload(monkeypatch, tmp_path):
    dataset = tmp_path / "goals.json"
    dataset.write_text(json.dumps({"cases": [{
        "case_id": "probe", "natural_language": "Authenticate.", "signature_goal": signature_goal(),
    }]}), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["runner", "--signature-goals", str(dataset),
                                    "--derivation-policy", "interleaved", "--explore-state-reuse-first"])
    args = canonical_runner.parse_args()
    payload = _build_operator_workflow_payload(canonical_runner._load_cases(args)[0])
    assert payload["synthesis_constraints"] == {"derivation_policy": "interleaved", "explore_state_reuse_first": True}


def test_goal_cegis_probe_requires_attack_activation_and_two_rounds():
    assert canonical_runner._goal_probe_passed({
        "total": 1, "machine_two_endpoint": 1, "cegis_activations": 1, "cegis_round_records": 2,
    }) is True
    assert canonical_runner._goal_probe_passed({
        "total": 1, "machine_two_endpoint": 1, "cegis_activations": 0, "cegis_round_records": 1,
    }) is False


def test_comparison_rows_keep_machine_and_strict_endpoints_separate() -> None:
    passed = [{"case_id": str(i), "executability_proved": True, "security_goal_proved": True,
               "semantic_fidelity_passed": False, "strict_three_endpoint": False} for i in range(5)]
    direct = [dict(row, executability_proved=i < 3, security_goal_proved=i < 3,
                   model_calls=23 if i == 0 else 0, total_tokens=424767 if i == 0 else 0)
              for i, row in enumerate(passed)]
    review = [{"case_id": str(i), "executability_proved": True, "security_goal_proved": True,
               "signed_evidence_verified": True, "review_passed": True,
               "strict_three_endpoint": True, "status": "verified"} for i in range(5)]
    rows = _comparison_rows(
        llm={"records": direct}, fixed={"cases": passed}, fixed_strict={"records": review},
        atomic={"cases": passed}, atomic_strict={"records": review},
        cegis={"cases": passed}, cegis_strict={"records": review},
    )
    assert [(row["arm"], row["machine_two_endpoint"], row["strict_three_endpoint"]) for row in rows] == [
        ("A", 3, 0), ("B", 5, 5), ("C", 5, 5), ("D", 5, 5),
    ]
    assert rows[0]["model_calls"] == 23
    assert rows[3]["cegis_activations"] == 0


def test_ablation_markdown_separates_cegis_probe_from_efficacy_arms() -> None:
    report = {
        "comparison": [],
        "cegis_functionality_probe": {
            "activations": 1,
            "verification_rounds": 2,
            "strict_three_endpoint": 1,
            "total": 1,
        },
        "git": {"branch": "test", "head": "abc", "dirty": True},
    }

    markdown = _markdown(report)

    assert "独立 CEGIS 功能探针" in markdown
    assert "不并入五任务成功率" in markdown
    assert "1 次真实 Tamarin 反例激活" in markdown
