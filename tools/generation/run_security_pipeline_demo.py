"""Run a real-Tamarin counterexample-to-repair security pipeline demo."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.paper_b_experiment import write_json  # noqa: E402
from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider  # noqa: E402
from sylph_tr.generation import (  # noqa: E402
    RetrievalScope,
    ScriptedSecurityRepairModel,
    SecurityPipelineConfig,
    run_security_repair_loop,
    validate_security_protocol_ast,
    verify_security_chain,
    VerifierConditionedRag,
)
from sylph_tr.rag import HybridTamarinRetriever  # noqa: E402


def _load_local_env() -> None:
    path = ROOT / ".env"
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        row = raw.strip()
        if not row or row.startswith("#") or "=" not in row:
            continue
        key, value = row.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def leaky_protocol() -> dict:
    return {
        "schema_version": "1.0",
        "theory_name": "SecurityPipelineRepairDemo",
        "builtins": [],
        "functions": [],
        "action_facts": [
            {"name": "Reached", "arity": 1, "parameters": ["value"]},
            {"name": "Secret", "arity": 1, "parameters": ["value"]},
        ],
        "state_facts": [],
        "rules": [
            {
                "kind": "rule",
                "name": "GenerateAndLeak",
                "let_bindings": [],
                "premises": [
                    {"name": "Fr", "arguments": ["~value"], "persistent": False}
                ],
                "actions": [
                    {"name": "Reached", "arguments": ["~value"], "persistent": False},
                    {"name": "Secret", "arguments": ["~value"], "persistent": False},
                ],
                "conclusions": [
                    {"name": "Out", "arguments": ["~value"], "persistent": False}
                ],
            }
        ],
        "required_lemmas": ["executable", "message_secrecy"],
        "goal_lemma_map": [
            {"goal": "the generated value remains secret", "lemma": "message_secrecy"}
        ],
        "threat_model": {
            "attacker": "dolev_yao",
            "compromise_actions": [],
            "assumptions": [],
        },
    }


def frozen_properties() -> dict:
    return {
        "schema_version": "1.0",
        "properties": [
            {
                "kind": "reachability",
                "lemma_name": "executable",
                "goal": None,
                "events": [{"action": "Reached", "arguments": ["value"]}],
                "ordered": False,
            },
            {
                "kind": "secrecy",
                "lemma_name": "message_secrecy",
                "goal": "the generated value remains secret",
                "secret_event": {"action": "Secret", "arguments": ["value"]},
                "secret_variable": "value",
                "compromise_exceptions": [],
            },
        ],
    }


def authentication_protocol() -> dict:
    return {
        "schema_version": "1.0",
        "theory_name": "SecurityPipelineAuthenticationDemo",
        "builtins": [],
        "functions": [],
        "action_facts": [
            {"name": "Running", "arity": 3, "parameters": ["peer", "actor", "session"]},
            {"name": "Commit", "arity": 3, "parameters": ["actor", "peer", "session"]},
        ],
        "state_facts": [{"name": "Pending", "arity": 3, "persistent": False}],
        "rules": [
            {
                "kind": "rule",
                "name": "StartSession",
                "let_bindings": [],
                "premises": [{"name": "Fr", "arguments": ["~sid"], "persistent": False}],
                "actions": [{"name": "Running", "arguments": ["'bob'", "'alice'", "~sid"], "persistent": False}],
                "conclusions": [{"name": "Pending", "arguments": ["'alice'", "'bob'", "~sid"], "persistent": False}],
            },
            {
                "kind": "rule",
                "name": "FinishSession",
                "let_bindings": [],
                "premises": [{"name": "Pending", "arguments": ["actor", "peer", "sid"], "persistent": False}],
                "actions": [{"name": "Commit", "arguments": ["actor", "peer", "sid"], "persistent": False}],
                "conclusions": [],
            },
        ],
        "required_lemmas": ["authentication_executable", "noninjective_agreement"],
        "goal_lemma_map": [{"goal": "Alice authenticates Bob on the session identifier", "lemma": "noninjective_agreement"}],
        "threat_model": {"attacker": "dolev_yao", "compromise_actions": [], "assumptions": []},
    }


def authentication_properties() -> dict:
    return {
        "schema_version": "1.0",
        "properties": [
            {
                "kind": "reachability",
                "lemma_name": "authentication_executable",
                "goal": None,
                "events": [
                    {"action": "Running", "arguments": ["peer", "actor", "session"]},
                    {"action": "Commit", "arguments": ["actor", "peer", "session"]},
                ],
                "ordered": True,
            },
            {
                "kind": "agreement",
                "lemma_name": "noninjective_agreement",
                "goal": "Alice authenticates Bob on the session identifier",
                "trigger": {"action": "Commit", "arguments": ["actor", "peer", "session"]},
                "witness": {"action": "Running", "arguments": ["peer", "actor", "session"]},
                "agreement_variables": ["actor", "peer", "session"],
                "injective": False,
                "unique_by": [],
            },
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tamarin",
        type=Path,
        default=ROOT / "tools" / "environment" / "tamarin-wsl.cmd",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "artifacts" / "security-pipeline-demo",
    )
    parser.add_argument(
        "--repair-provider",
        choices=("scripted", "codex_app_cli"),
        default="scripted",
    )
    parser.add_argument(
        "--codex-cli",
        type=Path,
        default=ROOT / "tools" / "environment" / "codex-app-cli.exe",
    )
    parser.add_argument("--codex-model", default="gpt-5.6-sol")
    parser.add_argument("--disable-rag", action="store_true")
    parser.add_argument("--evaluation-case-id", default="security-pipeline-repair-demo")
    args = parser.parse_args()
    _load_local_env()
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    protocol = leaky_protocol()
    base_hash = validate_security_protocol_ast(protocol)["protocol_ast_sha256"]
    replacement = json.loads(json.dumps(protocol["rules"][0]))
    replacement["conclusions"] = []
    provider = None
    if args.repair_provider == "scripted":
        model = ScriptedSecurityRepairModel(
            [
                {
                    "schema_version": "1.0",
                    "base_protocol_ast_sha256": base_hash,
                    "operation": "replace_rule",
                    "rule_name": "GenerateAndLeak",
                    "replacement_rule": replacement,
                    "rationale": (
                        "Tamarin's counterexample derives attacker knowledge from the "
                        "Out(value) conclusion; preserve the honest event but remove the leak."
                    ),
                }
            ]
        )
    else:
        provider = CodexCliProvider(
            cli_path=args.codex_cli,
            artifacts_root=output / "provider-runtime",
            model=args.codex_model,
            reasoning_effort="low",
        )
        workflow_id = "security-pipeline-repair-demo"
        provider._model_call_ledgers[workflow_id] = []
        provider._model_call_context.workflow_id = workflow_id
        provider._model_call_context.model_call_budget = 1
        provider._model_call_context.node = "security_repair"
        provider._model_call_context.purpose = "repair_falsified_secrecy"

        def model(messages, response_schema):  # type: ignore[no-redef]
            return provider.call_json(
                messages=messages,
                response_schema=response_schema,
                timeout_seconds=600,
            )
    hybrid_rag = None if args.disable_rag else HybridTamarinRetriever.from_repository(ROOT)
    conditioned_rag = None if hybrid_rag is None else VerifierConditionedRag(hybrid_rag)

    def retrieval_update(evidence):
        if provider is not None:
            provider._model_call_context.retrieval_payload = dict(evidence)

    try:
        result = run_security_repair_loop(
            protocol,
            frozen_properties(),
            SecurityPipelineConfig(
                tamarin=str(args.tamarin.resolve()),
                artifact_dir=output / "candidates",
                static_timeout_seconds=120,
                proof_timeout_seconds=120,
            ),
            model=model,
            max_repair_rounds=1,
            retriever=conditioned_rag,
            retrieval_scope=RetrievalScope(
                evaluation_case_id=args.evaluation_case_id,
            ),
            on_retrieval=retrieval_update,
        )
    finally:
        if hybrid_rag is not None:
            hybrid_rag.close()
    authentication = verify_security_chain(
        authentication_protocol(),
        authentication_properties(),
        SecurityPipelineConfig(
            tamarin=str(args.tamarin.resolve()),
            artifact_dir=output / "authentication",
            static_timeout_seconds=120,
            proof_timeout_seconds=120,
        ),
    )
    write_json(output / "result.json", result)
    write_json(output / "authentication-result.json", authentication)
    write_json(output / "input-protocol.json", protocol)
    write_json(output / "frozen-properties.json", frozen_properties())
    if provider is not None:
        write_json(
            output / "provider-summary.json",
            provider._model_ledger_snapshot("security-pipeline-repair-demo"),
        )
    initial = result["rounds"][0]["result"]
    print(
        json.dumps(
            {
                "status": result["status"],
                "accepted": result["accepted"],
                "initial_status": initial["status"],
                "initial_attack_traces": len(initial["attack_traces"]),
                "final_security_goal_proved": result["security_goal_proved"],
                "authentication_proved": authentication["security_goal_proved"],
                "repair_rounds_used": result["repair_rounds_used"],
                "repair_provider": args.repair_provider,
                "result": str(output / "result.json"),
            },
            ensure_ascii=False,
        )
    )
    return 0 if result["accepted"] and authentication["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
