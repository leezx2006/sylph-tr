#!/usr/bin/env python3
"""Run the complete online-build, attack, causal-repair, and reproof chain.

The initial defective protocol is a controlled benchmark mutation.  Its
construction actions are replayed through the production online constraint
engine and the real Lean kernel.  Hidden properties are host-owned.  A real
Tamarin counterexample is then supplied to the ChatGPT-authenticated Codex App
provider for bounded, rule-only repair.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider  # noqa: E402
from sylph_tr.benchmark.repair_assurance import (  # noqa: E402
    build_conservative_relevance_range,
    build_counterfactual_repair_evidence,
    build_semantic_preservation_certificate,
)
from sylph_tr.benchmark.security_benchmark import canonical_sha256  # noqa: E402
from sylph_tr.generation import (  # noqa: E402
    LeanKernelClient,
    ProofBackedConstraintEngine,
    RequiredActionSpec,
    RetrievalScope,
    ScriptedDirectModel,
    SecurityPipelineConfig,
    run_direct_generation,
    run_security_repair_loop,
    validate_security_protocol_ast,
    VerifierConditionedRag,
)
from sylph_tr.rag import HybridTamarinRetriever  # noqa: E402
from sylph_tr.generation.direct_tamarin_types import (  # noqa: E402
    App1Term,
    App2Term,
    FactKind,
    PairTerm,
    PublicConstantTerm,
    RulePosition,
    VariableTerm,
)


DIRECT_SCHEMA = "sylph-tr.direct-tamarin-action/1.0"


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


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


def _action(operation: str, **parameters: Any) -> dict[str, Any]:
    return {"schema_version": DIRECT_SCHEMA, "kind": operation, "parameters": parameters}


def _online_reference_actions() -> list[dict[str, Any]]:
    variable = {"kind": "variable", "binder_id": 0, "sort": "fresh"}
    return [
        _action("DeclareFact", fact_id=0, name="Reached", arity=1, persistent=False, kind="ordinary"),
        _action("DeclareFact", fact_id=1, name="Secret", arity=1, persistent=False, kind="ordinary"),
        _action("DeclareFact", fact_id=2, name="Fr", arity=1, persistent=False, kind="fresh"),
        _action("DeclareFact", fact_id=3, name="Out", arity=1, persistent=False, kind="output"),
        _action("OpenRule", rule_id=0, name="GenerateAndLeak"),
        _action("DeclareBinder", binder_id=0, name="value", sort="fresh"),
        _action("AddPremise", fact_id=2, arguments=[variable]),
        _action("AddAction", fact_id=0, arguments=[variable]),
        _action("AddAction", fact_id=1, arguments=[variable]),
        _action("AddConclusion", fact_id=3, arguments=[variable]),
        _action("SealRule"),
        _action("Finish"),
    ]


def _term_to_security(term: Any, binders: Mapping[int, Any], functions: Mapping[int, Any]) -> dict[str, Any]:
    if isinstance(term, VariableTerm):
        binder = binders[term.binder_id]
        return {"kind": "variable", "name": binder.name, "sort": term.sort.value}
    if isinstance(term, PublicConstantTerm):
        return {"kind": "constant", "value": f"'c{term.constant_id}'"}
    if isinstance(term, PairTerm):
        return {
            "kind": "tuple",
            "items": [
                _term_to_security(term.left, binders, functions),
                _term_to_security(term.right, binders, functions),
            ],
        }
    if isinstance(term, App1Term):
        function = functions[term.function_id]
        return {
            "kind": "function",
            "name": function.name,
            "arguments": [_term_to_security(term.argument, binders, functions)],
        }
    if isinstance(term, App2Term):
        function = functions[term.function_id]
        return {
            "kind": "function",
            "name": function.name,
            "arguments": [
                _term_to_security(term.left, binders, functions),
                _term_to_security(term.right, binders, functions),
            ],
        }
    raise TypeError(f"unsupported direct term: {type(term)!r}")


def _direct_state_to_security_protocol(state: Any) -> dict[str, Any]:
    functions = {row.function_id: row for row in state.functions}
    action_ids = {
        occurrence.signature.fact_id
        for rule in state.sealed_rules
        for occurrence in rule.facts
        if occurrence.position is RulePosition.ACTION
    }
    state_ids = {
        occurrence.signature.fact_id
        for rule in state.sealed_rules
        for occurrence in rule.facts
        if occurrence.position is not RulePosition.ACTION
        and occurrence.signature.kind is FactKind.ORDINARY
    }
    fact_by_id = {row.fact_id: row for row in state.fact_signatures}
    action_facts = [
        {
            "name": fact_by_id[fact_id].name,
            "arity": fact_by_id[fact_id].arity,
            "parameters": [f"arg{index}" for index in range(fact_by_id[fact_id].arity)],
        }
        for fact_id in sorted(action_ids)
    ]
    state_facts = [
        {
            "name": fact_by_id[fact_id].name,
            "arity": fact_by_id[fact_id].arity,
            "persistent": fact_by_id[fact_id].persistent,
        }
        for fact_id in sorted(state_ids)
    ]
    special_names = {
        FactKind.FRESH: "Fr",
        FactKind.INPUT: "In",
        FactKind.OUTPUT: "Out",
    }
    position_names = {
        RulePosition.PREMISE: "premises",
        RulePosition.ACTION: "actions",
        RulePosition.CONCLUSION: "conclusions",
    }
    rules = []
    for rule in state.sealed_rules:
        binders = {row.binder_id: row for row in rule.binders}
        projected: dict[str, Any] = {
            "kind": "rule",
            "name": rule.name,
            "let_bindings": [],
            "premises": [],
            "actions": [],
            "conclusions": [],
        }
        for occurrence in rule.facts:
            signature = occurrence.signature
            name = special_names.get(signature.kind, signature.name)
            projected[position_names[occurrence.position]].append(
                {
                    "name": name,
                    "arguments": [
                        _term_to_security(term, binders, functions)
                        for term in occurrence.arguments
                    ],
                    "persistent": signature.persistent,
                }
            )
        rules.append(projected)
    return {
        "schema_version": "1.0",
        "theory_name": state.theory_name,
        "builtins": [],
        "functions": [
            {"name": row.name, "arity": row.arity, "private": False}
            for row in state.functions
        ],
        "action_facts": action_facts,
        "state_facts": state_facts,
        "rules": rules,
        "required_lemmas": ["executable", "message_secrecy"],
        "goal_lemma_map": [
            {"goal": "the fresh generated value remains secret", "lemma": "message_secrecy"}
        ],
        "threat_model": {
            "attacker": "dolev_yao",
            "compromise_actions": [],
            "assumptions": [],
        },
    }


def _frozen_properties() -> dict[str, Any]:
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
                "goal": "the fresh generated value remains secret",
                "secret_event": {"action": "Secret", "arguments": ["value"]},
                "secret_variable": "value",
                "compromise_exceptions": [],
            },
        ],
    }


def _proof_rows(result: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "lemma": row.get("lemma"),
            "status": row.get("status"),
            "category": "executability" if row.get("lemma") == "executable" else "secrecy",
        }
        for row in result.get("proofs", [])
        if isinstance(row, Mapping)
    ]


def _semantic_contract() -> str:
    return """schema_version: \"2.0\"
summary: A fresh value is generated and remains absent from direct network output.
constraints:
  - id: secret_is_fresh
    type: action_arg_fresh
    description: Secret marks a value originating from Fr.
    parameters: {action: Secret, arg: 0}
  - id: secret_not_directly_output
    type: action_arg_not_directly_output
    description: The value marked Secret is not directly sent to the attacker.
    parameters: {action: Secret, arg: 0}
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "v13-codex-app-full-security" / "probe-01",
    )
    parser.add_argument("--codex-cli", type=Path, default=ROOT / "tools" / "environment" / "codex-app-cli.exe")
    parser.add_argument("--tamarin", type=Path, default=ROOT / "tools" / "environment" / "tamarin-wsl.cmd")
    parser.add_argument("--lake", type=Path, default=Path(r"D:\Lean4\elan\bin\lake.exe"))
    parser.add_argument("--model", default="gpt-5.6-sol")
    parser.add_argument("--reasoning-effort", choices=("low", "medium", "high", "xhigh"), default="medium")
    parser.add_argument("--max-repair-rounds", type=int, default=8)
    parser.add_argument("--model-timeout", type=int, default=600)
    parser.add_argument("--tamarin-timeout", type=float, default=120.0)
    parser.add_argument("--disable-rag", action="store_true")
    parser.add_argument("--evaluation-case-id", default="controlled-secret-mutation-v1")
    parser.add_argument("--retrieval-exclude-source-sha256", action="append", default=[])
    args = parser.parse_args()
    _load_local_env()

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    kernel = LeanKernelClient.discover(
        formal_root=ROOT / "formal",
        lake_path=str(args.lake.resolve()),
        timeout_seconds=60,
    )
    online = run_direct_generation(
        theory_name="CodexAppFullSecurityProbe",
        natural_language_requirement=(
            "Controlled mutation fixture: generate a fresh value, emit Reached(value) and "
            "Secret(value), and expose the same value through Out(value)."
        ),
        required_actions=[RequiredActionSpec("Reached", 1), RequiredActionSpec("Secret", 1)],
        model=ScriptedDirectModel(_online_reference_actions()),
        engine=ProofBackedConstraintEngine(kernel),
        max_model_calls=32,
        max_rejected_proposals=0,
    )
    if online.status != "completed":
        raise RuntimeError(f"online reference construction failed: {online.error}")
    protocol = _direct_state_to_security_protocol(online.state)
    protocol_validation = validate_security_protocol_ast(protocol)
    if not protocol_validation["passed"]:
        raise RuntimeError(f"security projection failed: {protocol_validation['violations']}")
    properties = _frozen_properties()

    workflow_id = "codex-app-full-security-probe"
    provider = CodexCliProvider(
        cli_path=args.codex_cli,
        artifacts_root=output / "provider-runtime",
        model=args.model,
        reasoning_effort=args.reasoning_effort,
    )
    provider._model_call_ledgers[workflow_id] = []
    provider._model_call_context.workflow_id = workflow_id
    provider._model_call_context.model_call_budget = args.max_repair_rounds
    provider._model_call_context.node = "security_repair"
    provider._model_call_context.purpose = "attack_guided_rule_repair"
    repair_call = 0

    def model(messages: Any, response_schema: Any) -> Mapping[str, Any]:
        nonlocal repair_call
        repair_call += 1
        provider._model_call_context.round_index = repair_call
        return provider.call_json(
            messages=messages,
            response_schema=response_schema,
            timeout_seconds=args.model_timeout,
        )

    hybrid_rag = None if args.disable_rag else HybridTamarinRetriever.from_repository(ROOT)
    conditioned_rag = None if hybrid_rag is None else VerifierConditionedRag(hybrid_rag)

    def retrieval_update(evidence: Mapping[str, Any]) -> None:
        provider._model_call_context.retrieval_payload = dict(evidence)

    try:
        result = run_security_repair_loop(
            protocol,
            properties,
            SecurityPipelineConfig(
                tamarin=str(args.tamarin.resolve()),
                artifact_dir=output / "candidates",
                static_timeout_seconds=args.tamarin_timeout,
                proof_timeout_seconds=args.tamarin_timeout,
            ),
            model=model,
            max_repair_rounds=args.max_repair_rounds,
            generation_ledger=online.trace,
            generation_state=online.state.to_data(),
            retriever=conditioned_rag,
            retrieval_scope=RetrievalScope(
                evaluation_case_id=args.evaluation_case_id,
                excluded_source_sha256=tuple(args.retrieval_exclude_source_sha256),
            ),
            on_retrieval=retrieval_update,
        )
    finally:
        if hybrid_rag is not None:
            hybrid_rag.close()
    provider_summary = provider._model_ledger_snapshot(workflow_id)
    initial = result["rounds"][0]["result"]
    final = result["final_result"]
    initial_source = Path(initial["source_path"]).read_text(encoding="utf-8")
    final_source = Path(final["source_path"]).read_text(encoding="utf-8")
    semantic_contract = _semantic_contract()
    preservation = build_semantic_preservation_certificate(
        initial_source,
        final_source,
        semantic_contract_source=semantic_contract,
        required_actions=[{"name": "Reached", "arity": 1}, {"name": "Secret", "arity": 1}],
        requirement_packet_sha256=canonical_sha256({"requirement": "controlled-secret-mutation-v1"}),
        property_oracle_sha256=canonical_sha256(properties),
        threat_model_sha256=canonical_sha256(protocol["threat_model"]),
        after_proof_results=_proof_rows(final),
    )
    relevance = [
        build_conservative_relevance_range(initial_source, trace)
        for trace in initial.get("attack_traces", [])
    ]
    before_rules = {row["name"]: row for row in protocol["rules"]}
    after_rules = {row["name"]: row for row in result["final_protocol_ast"]["rules"]}
    changed_rules = sorted(
        name for name in set(before_rules) | set(after_rules)
        if before_rules.get(name) != after_rules.get(name)
    )
    counterfactual = build_counterfactual_repair_evidence(
        mutation_ground_truth={"fault_rule_names": ["GenerateAndLeak"]},
        relevance_ranges=relevance,
        before_proof_results=_proof_rows(initial),
        after_proof_results=_proof_rows(final),
        actual_changed_rule_names=changed_rules,
        preservation_certificate=preservation,
    )
    causal = initial.get("causal_analyses", [])
    model_records = provider_summary["model_call_records"]
    repair_rounds = [row for row in result["rounds"] if row.get("kind") == "repair"]
    chain = {
        "online_action_construction_completed": online.status == "completed",
        "lean_boundary_exercised": online.lean_checks >= 2,
        "security_protocol_ast_projected": protocol_validation["passed"] is True,
        "hidden_property_ast_attached": initial.get("property_validation", {}).get("passed") is True,
        "initial_executability_proved": initial.get("executability_proved") is True,
        "initial_security_goal_falsified": any(row.get("status") == "falsified" for row in initial.get("proofs", [])),
        "real_attack_trace_extracted": bool(initial.get("attack_traces")),
        "conservative_backward_slice_produced": bool(causal) and all(row.get("backward_slice", {}).get("node_ids") for row in causal),
        "auditable_rollback_selected": bool(causal) and all(row.get("status") == "rollback_selected" for row in causal),
        "codex_app_repair_invoked": bool(model_records) and all(row.get("provider") == "codex_app_cli" for row in model_records),
        "all_model_calls_tool_free": bool(model_records) and all(row.get("tool_call_count") == 0 for row in model_records),
        "hash_bound_rule_patch_applied": bool(repair_rounds) and all(row.get("application", {}).get("passed") is True for row in repair_rounds),
        "final_executability_proved": final.get("executability_proved") is True,
        "final_security_goal_proved": final.get("security_goal_proved") is True,
        "bounded_semantic_preservation_proved": preservation.get("passed") is True,
        "counterfactual_causal_evidence_passed": counterfactual.get("passed") is True,
    }
    body = {
        "schema_version": "sylph-tr.codex-app-full-security-chain/1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "configuration": {
            "model": args.model,
            "reasoning_effort": args.reasoning_effort,
            "max_repair_rounds": args.max_repair_rounds,
            "model_timeout": args.model_timeout,
            "tamarin_timeout": args.tamarin_timeout,
        },
        "chain": chain,
        "full_security_repair_chain_passed": all(chain.values()),
        "online_construction": online.to_data(),
        "initial_protocol_ast": protocol,
        "frozen_property_ast": properties,
        "repair_loop": result,
        "provider": provider_summary,
        "semantic_preservation_certificate": preservation,
        "conservative_relevance_ranges": relevance,
        "counterfactual_repair_evidence": counterfactual,
        "changed_rule_names": changed_rules,
        "claim_boundary": (
            "One controlled injected-mutation probe. Semantic preservation is finite-contract-relative; "
            "the attack slice is a conservative relevance range, not a unique or minimal root cause."
        ),
    }
    report = {**body, "record_sha256": canonical_sha256(body)}
    _write_json(output / "full-chain-report.json", report)
    _write_json(output / "provider-summary.json", provider_summary)
    (output / "REPORT.md").write_text(
        "\n".join(
            [
                "# Codex App full security-chain probe",
                "",
                f"- Full chain passed: `{str(report['full_security_repair_chain_passed']).lower()}`",
                f"- Repair rounds used: {result['repair_rounds_used']}/{args.max_repair_rounds}",
                f"- Real Codex App calls: {provider_summary['model_calls']}",
                f"- Initial attack traces: {len(initial.get('attack_traces', []))}",
                f"- Final executability proved: `{str(final.get('executability_proved')).lower()}`",
                f"- Final security goal proved: `{str(final.get('security_goal_proved')).lower()}`",
                f"- Bounded semantic preservation: `{str(preservation.get('passed')).lower()}`",
                f"- Counterfactual causal evidence: `{str(counterfactual.get('passed')).lower()}`",
                f"- Record SHA-256: `{report['record_sha256']}`",
                "",
                "## Chain checks",
                "",
                *[f"- {name}: `{str(passed).lower()}`" for name, passed in chain.items()],
                "",
                report["claim_boundary"],
                "",
            ]
        ),
        encoding="utf-8",
        newline="\n",
    )
    print(
        json.dumps(
            {
                "output": str(output / "full-chain-report.json"),
                "full_security_repair_chain_passed": report["full_security_repair_chain_passed"],
                "repair_rounds_used": result["repair_rounds_used"],
                "model_calls": provider_summary["model_calls"],
                "record_sha256": report["record_sha256"],
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    return 0 if report["full_security_repair_chain_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
