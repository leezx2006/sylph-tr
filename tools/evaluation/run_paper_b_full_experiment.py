"""Run the frozen 720-workflow Paper-B matrix with resumable evidence.

The runner is deliberately serialized. Every provider call, generated action,
canonical source, Lean boundary, and real-Tamarin verdict is retained. A failed
or timed-out workflow remains in the denominator.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.paper_b_experiment import write_json  # noqa: E402
from sylph_tr.benchmark.canonical_pipeline import (  # noqa: E402
    CanonicalPipelineConfig,
    run_canonical_pipeline,
)
from sylph_tr.benchmark.phase4_contract import normalized_tamarin_ast  # noqa: E402
from sylph_tr.benchmark.server import BenchmarkApiRuntime  # noqa: E402
from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider  # noqa: E402
from sylph_tr.benchmark.paper_b_security_endpoint import (  # noqa: E402
    evaluate_paper_b_security_endpoint,
    load_semantic_fidelity_trust_store,
    paper_b_property_bundle,
)
from sylph_tr.generation.canonical_spthy import render_canonical_spthy  # noqa: E402
from sylph_tr.generation.direct_tamarin_actions import (  # noqa: E402
    DecisionStatus,
    apply_direct_action,
    contract_covered,
)
from sylph_tr.generation.direct_tamarin_generator import (  # noqa: E402
    RequiredActionSpec,
    run_direct_generation,
)
from sylph_tr.generation.direct_tamarin_state import (  # noqa: E402
    DirectTamarinState,
    new_direct_tamarin_state,
)
from sylph_tr.generation.json_schema import validate_json_schema  # noqa: E402
from sylph_tr.generation.lean_kernel_client import LeanKernelClient  # noqa: E402
from sylph_tr.generation.online_constraint_engine import (  # noqa: E402
    ProofBackedConstraintEngine,
    check_with_constraints,
)
from sylph_tr.generation.stable_certificates import static_good  # noqa: E402
from sylph_tr.generation.verifier_conditioned_rag import (  # noqa: E402
    RetrievalScope,
    VerifierConditionedRag,
)
from sylph_tr.rag.hybrid import HybridTamarinRetriever  # noqa: E402
from sylph_tr.verification.checker import CheckConfig, check_file  # noqa: E402
from sylph_tr.evaluation.execution_budget import (ExecutionBudget, execution_budget_scope,
    experiment_budgets, check_execution_deadline, current_budget_reports, ExecutionBudgetExceeded)



ACTION_SCHEMA_VERSION = "sylph-tr.direct-tamarin-action/1.0"
TERMINAL_STATES = {"completed", "failed"}


class LocalConstraintEngine:
    def check(self, state: DirectTamarinState, action: Any) -> dict[str, Any]:
        result = check_with_constraints(state, action)
        result["proof_boundary"] = {
            "lean_checked": False,
            "formal_theorems": {},
        }
        return result


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_sha256(value: Any) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def action_sequence_schema() -> dict[str, Any]:
    """A closed state-independent schema with exact per-action parameters."""

    term_ref = {"$ref": "#/$defs/term"}
    parameters: dict[str, dict[str, Any]] = {
        "DeclareFunction": {
            "function_id": {"type": "integer", "minimum": 0},
            "name": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_]*$"},
            "arity": {"enum": [1, 2]},
        },
        "DeclareFact": {
            "fact_id": {"type": "integer", "minimum": 0},
            "name": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_]*$"},
            "arity": {"type": "integer", "minimum": 0, "maximum": 64},
            "persistent": {"type": "boolean"},
            "kind": {"enum": ["ordinary", "fresh", "input", "output"]},
        },
        "OpenRule": {
            "rule_id": {"type": "integer", "minimum": 0},
            "name": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_]*$"},
        },
        "DeclareBinder": {
            "binder_id": {"type": "integer", "minimum": 0},
            "name": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_]*$"},
            "sort": {"enum": ["message", "fresh", "public", "nat"]},
        },
        "SealRule": {},
        "Finish": {},
    }
    for operation in ("AddPremise", "AddAction", "AddConclusion"):
        parameters[operation] = {
            "fact_id": {"type": "integer", "minimum": 0},
            "arguments": {"type": "array", "items": term_ref, "maxItems": 64},
        }
    variants = [
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["schema_version", "kind", "parameters"],
            "properties": {
                "schema_version": {"const": ACTION_SCHEMA_VERSION},
                "kind": {"const": operation},
                "parameters": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": list(properties),
                    "properties": properties,
                },
            },
        }
        for operation, properties in parameters.items()
    ]
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["actions"],
        "properties": {
            "actions": {
                "type": "array",
                "minItems": 1,
                "maxItems": 32,
                "items": {"oneOf": variants},
            }
        },
        "$defs": {
            "term": {
                "oneOf": [
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "binder_id", "sort"],
                        "properties": {
                            "kind": {"const": "variable"},
                            "binder_id": {"type": "integer", "minimum": 0},
                            "sort": {"enum": ["message", "fresh", "public", "nat", "time"]},
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "constant_id"],
                        "properties": {
                            "kind": {"const": "public_constant"},
                            "constant_id": {"type": "integer", "minimum": 0},
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "left", "right"],
                        "properties": {"kind": {"const": "pair"}, "left": term_ref, "right": term_ref},
                    },
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "function_id", "argument"],
                        "properties": {
                            "kind": {"const": "app1"},
                            "function_id": {"type": "integer", "minimum": 0},
                            "argument": term_ref,
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "function_id", "left", "right"],
                        "properties": {
                            "kind": {"const": "app2"},
                            "function_id": {"type": "integer", "minimum": 0},
                            "left": term_ref,
                            "right": term_ref,
                        },
                    },
                ]
            }
        },
    }


def raw_source_schema() -> dict[str, Any]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["model_spthy"],
        "properties": {
            "model_spthy": {"type": "string", "minLength": 1, "maxLength": 100000}
        },
    }


def requirement_with_repetition(
    task: Mapping[str, Any],
    seed: int,
    *,
    security_bundle: Mapping[str, Any] | None = None,
) -> str:
    base = (
        str(task["natural_language"]).strip()
        + f"\nConfirmatory repetition identifier: {seed}. This identifier changes no requirement."
    )
    if security_bundle is None:
        return (
            base
            + "\nBounded construction policy: declare every host-required event fact, open one rule, "
            "emit every required event with distinct public_constant arguments of the declared "
            "arity, seal the rule, then finish. Do not use variables in this bounded evaluation."
        )
    if security_bundle.get("security_interface_version") == "2.0":
        return (
            base
            + "\nSecurity-interface policy: implement the concrete cryptographic message flow "
            "described by the task and use the host-owned event signatures with their declared "
            "parameter meanings. Events are audit labels, not substitutes for signature, MAC, "
            "encryption, transcript, identity, freshness, or compromise checks. The backend owns "
            "hidden security lemmas and an independent semantic-fidelity gate."
        )
    return (
        base
        + "\nProof-endpoint construction policy: preserve the frozen event parameter semantics "
        + json.dumps(security_bundle["parameter_semantics"], ensure_ascii=False, sort_keys=True)
        + ". Use one fresh session variable consistently across Started, Sent, Completed, "
        "Running, Commit, and Secret when present. Emit Running in a rule strictly before the "
        "rule that emits Commit, connected by a linear state fact. A Secret argument must be "
        "fresh and must never be sent to Out or otherwise made attacker-known. Reveal is an "
        "explicit compromise event, not an instruction to leak the session secret. The backend "
        "owns all lemmas; generate protocol rules only."
    )


def provider_messages(
    task: Mapping[str, Any],
    required: Sequence[RequiredActionSpec],
    *,
    method: str,
    seed: int,
    schema: Mapping[str, Any],
    security_bundle: Mapping[str, Any] | None = None,
) -> list[dict[str, str]]:
    security_v2 = bool(
        security_bundle
        and security_bundle.get("security_interface_version") == "2.0"
    )
    if security_bundle is None:
        if method == "raw_text":
            semantic_rules = (
                "Use the minimal well-formed construction: emit every host-required action "
                "fact in one rule with ground public constants of the required arity. Do not "
                "add security lemmas because the backend owns evaluation."
            )
        else:
            semantic_rules = (
                "Use unique numeric IDs. Declare every fact before use. Model actions cannot emit "
                "RequireAction because the host owns the contract. Open only one draft rule at a "
                "time. Seal a rule before opening another. Every action argument must match fact "
                "arity. For bounded event-contract rules, use public_constant arguments rather than "
                "variables. Use the minimal construction: declare every host-required ordinary fact, "
                "open one rule, add every required event as an action, seal the rule, then Finish. "
                "Do not declare functions, binders, premises, conclusions, or extra facts."
            )
    elif security_v2:
        common_security_rules = (
            "Implement the protocol's concrete cryptographic operations and adversary-facing "
            "message flow. Preserve the host-owned event parameter meanings. Running and Commit "
            "are audit events and must be justified by modeled verification and state transitions; "
            "placing them in a convenient order is not sufficient. Bind roles, peer identity, "
            "session identifier, transcript, and session key consistently. Do not emit backend "
            "lemmas or semantic-fidelity judgments."
        )
        if method == "raw_text":
            semantic_rules = common_security_rules
        else:
            semantic_rules = (
                "Use unique numeric IDs and declare every fact before use. The host owns "
                "RequireAction. Open only one draft rule at a time and seal each rule only "
                "after all variables are premise-derivable. " + common_security_rules
            )
    else:
        common_security_rules = (
            "The backend owns every security lemma. Preserve the supplied event-parameter "
            "semantics. Introduce the session with Fr in its origin rule, carry it through a "
            "linear state fact, and place Running in a rule strictly earlier than Commit when "
            "both are required. In a later rule, a session read from a state premise is an "
            "ordinary message variable, not a fresh-sort variable and not a second Fr value. "
            "Never output a value marked by Secret. Reveal records compromise but must not "
            "output the session secret."
        )
        if method == "raw_text":
            semantic_rules = common_security_rules
        else:
            semantic_rules = (
                "Use unique numeric IDs and declare every fact before use. The host owns "
                "RequireAction. Open only one draft rule at a time and seal each rule only "
                "after all variables are premise-derivable. " + common_security_rules
            )
    if method == "raw_text":
        system = (
            "Generate one complete Tamarin theory. Return only the JSON envelope required "
            "by the supplied schema; model_spthy must contain source without Markdown fences. "
            + semantic_rules
        )
    elif method == "static_action_schema":
        system = (
            "Return a complete sequence of structured Tamarin construction actions. Obey "
            "the static JSON shape. No online state or rejection feedback will be provided. "
            + semantic_rules
        )
    else:
        system = (
            "Return a complete sequence of structured Tamarin construction actions that can "
            "be replayed from an empty state. " + semantic_rules
        )
    context = {
        "method": method,
        "repetition": seed,
        "natural_language_requirement": task["natural_language"],
        "host_owned_required_actions": [row.to_data() for row in required],
        "trusted_fragment_note": (
            "The direct fragment evaluates structural and bounded event-contract completion; "
            "it does not support arbitrary lemma text."
        ),
        "required_output_json_schema": schema,
        "backend_owned_security_contract": (
            None
            if security_bundle is None
            else (
                {
                    "security_interface_version": "2.0",
                    "public_contract": security_bundle["public_contract"],
                    "hidden_property_ast_sha256": security_bundle["property_ast_sha256"],
                    "security_contract_sha256": security_bundle["security_contract_sha256"],
                    "claim_boundary": security_bundle["claim_boundary"],
                }
                if security_v2
                else {
                "parameter_semantics": security_bundle["parameter_semantics"],
                "property_ast": security_bundle["property_ast"],
                "property_ast_sha256": security_bundle["property_ast_sha256"],
                "required_lemmas": security_bundle["required_lemmas"],
                "claim_boundary": security_bundle["claim_boundary"],
                }
            )
        ),
    }
    return [
        {"role": "system", "content": system},
        {
            "role": "user",
            "content": json.dumps(
                context, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ),
        },
    ]


def required_specs(task: Mapping[str, Any]) -> tuple[RequiredActionSpec, ...]:
    return tuple(
        RequiredActionSpec(str(row["name"]), int(row["arity"]))
        for row in task["required_actions"]
    )


def theory_name(run_id: str) -> str:
    return "Eval" + hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:20]


def replay_action_sequence(
    actions: Any,
    *,
    run_id: str,
    required: Sequence[RequiredActionSpec],
) -> tuple[DirectTamarinState, list[dict[str, Any]], str]:
    state = new_direct_tamarin_state(theory_name(run_id))
    trace: list[dict[str, Any]] = []
    if not isinstance(actions, list):
        return state, trace, "actions must be an array"
    required_by_signature = {(row.name, row.arity): row for row in required}
    registered: set[tuple[str, int]] = set()
    for index, action in enumerate(actions, 1):
        before = state
        decision = apply_direct_action(state, action)
        trace.append(
            {
                "index": index,
                "action": action,
                "status": decision.status.value,
                "reason": decision.reason,
                "state_before_sha256": before.state_sha256,
                "state_after_sha256": decision.state.state_sha256,
                "diagnostics": [row.to_data() for row in decision.diagnostics],
                "certificates": [row.to_data() for row in decision.certificates],
            }
        )
        if decision.status not in {
            DecisionStatus.ACCEPT,
            DecisionStatus.FINISH_READY,
        }:
            return state, trace, f"action {index} rejected: {decision.reason}"
        state = decision.state
        if isinstance(action, Mapping) and action.get("kind") == "DeclareFact":
            parameters = action.get("parameters")
            if isinstance(parameters, Mapping):
                signature = (
                    str(parameters.get("name")),
                    int(parameters.get("arity", -1)),
                )
                if signature in required_by_signature and signature not in registered:
                    fact_id = parameters.get("fact_id")
                    host = {
                        "schema_version": ACTION_SCHEMA_VERSION,
                        "kind": "RequireAction",
                        "parameters": {
                            "fact_id": fact_id,
                            "arity": signature[1],
                        },
                    }
                    host_decision = apply_direct_action(state, host)
                    trace.append(
                        {
                            "index": f"{index}.host",
                            "action": host,
                            "status": host_decision.status.value,
                            "reason": host_decision.reason,
                            "state_before_sha256": state.state_sha256,
                            "state_after_sha256": host_decision.state.state_sha256,
                            "diagnostics": [row.to_data() for row in host_decision.diagnostics],
                            "certificates": [row.to_data() for row in host_decision.certificates],
                        }
                    )
                    if host_decision.status is not DecisionStatus.ACCEPT:
                        return state, trace, "host contract registration failed"
                    state = host_decision.state
                    registered.add(signature)
    if not state.completed:
        return state, trace, "action sequence ended without an accepted Finish"
    return state, trace, ""


def contract_coverage_from_source(
    source: str, required: Sequence[RequiredActionSpec]
) -> tuple[bool, dict[str, Any]]:
    try:
        ast = normalized_tamarin_ast(source)
    except Exception as exc:
        return False, {"error": f"{type(exc).__name__}: {exc}"}
    observed: set[tuple[str, int]] = set()
    for rule in ast.get("rules", []):
        for fact in rule.get("actions", []):
            observed.add((str(fact.get("name")), len(fact.get("arguments", []))))
    expected = {(row.name, row.arity) for row in required}
    return expected <= observed, {
        "expected": sorted([list(row) for row in expected]),
        "observed": sorted([list(row) for row in observed]),
        "missing": sorted([list(row) for row in expected - observed]),
    }


def tamarin_check(
    source: str,
    *,
    run_id: str,
    tamarin: str,
    timeout_seconds: float,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="sylph-tr-paper-b-eval-") as temporary:
        path = Path(temporary) / f"{theory_name(run_id)}.spthy"
        path.write_text(source, encoding="utf-8", newline="\n")
        result = check_file(
            path,
            CheckConfig(
                tamarin=tamarin,
                timeout_seconds=timeout_seconds,
                extra_args=("--prove",),
            ),
        )
    return asdict(result)


def summarize_records(records: Sequence[Mapping[str, Any]], experiment: Mapping[str, Any]) -> dict[str, Any]:
    methods: dict[str, dict[str, Any]] = {}
    for method in experiment["methods"]:
        rows = [row for row in records if row.get("method") == method]
        completed = len(rows)
        methods[method] = {
            "completed_workflows": completed,
            "recorded_workflows": completed,
            "expected_workflows": int(experiment["workflow_count"]) // len(experiment["methods"]),
            "successful_workflows": sum(row.get("primary_endpoint_passed") is True and row.get("status") == "completed" for row in rows),
            "failed_or_inconclusive_workflows": sum(not (row.get("primary_endpoint_passed") is True and row.get("status") == "completed") for row in rows),
            "cancelled_workflows": sum(row.get("status") == "cancelled" for row in rows),
            "bounded_strict_completion": sum(bool(row.get("bounded_strict_completion")) for row in rows),
            "static_good": sum(bool(row.get("static_good")) for row in rows),
            "contract_covered": sum(bool(row.get("contract_covered")) for row in rows),
            "tamarin_accepted": sum(bool(row.get("tamarin_accepted")) for row in rows),
            "executability_proved": sum(bool(row.get("executability_proved")) for row in rows),
            "security_goal_proved": sum(bool(row.get("security_goal_proved")) for row in rows),
            "primary_endpoint_passed": sum(bool(row.get("primary_endpoint_passed")) for row in rows),
            "model_calls": sum(int(row.get("model_usage", {}).get("call_count", 0)) for row in rows),
            "total_tokens": sum(int(row.get("model_usage", {}).get("total_tokens", 0)) for row in rows),
        }
    return {
        "schema_version": "sylph-tr.paper-b-full-results/1.0",
        "generated_at": utc_now(),
        "experiment_sha256": experiment["experiment_sha256"],
        "expected_workflows": experiment["workflow_count"],
        "completed_workflows": len(records),
        "methods": methods,
    }


def restore_experiment_budget(budget: ExecutionBudget, experiment: Mapping[str, Any], paths: Sequence[Path]) -> None:
    """Archived infrastructure retries remain real resource usage."""
    records = [json.loads(path.read_text(encoding="utf-8")) for path in paths]
    for previous in records:
        body = {key: value for key, value in previous.items() if key != "record_sha256"}
        if previous.get("record_sha256") != canonical_sha256(body):
            raise ValueError("cannot resume an unsealed or altered workflow record")
        if previous.get("experiment_sha256") != experiment["experiment_sha256"]:
            raise ValueError("existing records belong to a different frozen experiment")
        if not isinstance(previous.get("execution_budget"), Mapping) or not isinstance(previous.get("experiment_budget"), Mapping):
            raise ValueError("historical records lack aggregate budget evidence; preserve them and select a new output directory")
    budget.restore(
        model_calls=sum(_attempt_usage(row, "host_model_calls") for row in records),
        tamarin_calls=sum(_attempt_usage(row, "tamarin_calls") for row in records),
        elapsed_seconds=max((row["experiment_budget"]["elapsed_seconds"] for row in records), default=0),
        observed_tokens=sum(_attempt_usage(row, "observed_provider_tokens") for row in records),
        usage_missing_calls=sum(_attempt_usage(row, "usage_missing_host_calls") for row in records),
    )
    budget.remaining()


def _attempt_usage(record: Mapping[str, Any], key: str):
    report = record["execution_budget"]
    return report.get("invocation_" + key, report[key])


def restore_workflow_budget(budget: ExecutionBudget, run_id: str, paths: Sequence[Path]) -> None:
    attempts = [json.loads(path.read_text(encoding="utf-8")) for path in paths if path.stem == run_id]
    budget.restore(model_calls=sum(_attempt_usage(row, "host_model_calls") for row in attempts),
        tamarin_calls=sum(_attempt_usage(row, "tamarin_calls") for row in attempts),
        observed_tokens=sum(_attempt_usage(row, "observed_provider_tokens") for row in attempts),
        usage_missing_calls=sum(_attempt_usage(row, "usage_missing_host_calls") for row in attempts),
        elapsed_seconds=sum(row["execution_budget"].get("invocation_elapsed_seconds", row["execution_budget"]["elapsed_seconds"]) for row in attempts))


def write_budget_checkpoint(path: Path, experiment: Mapping[str, Any], budget: ExecutionBudget,
                            *, status: str = "running", error: str | None = None) -> None:
    reports = current_budget_reports()
    body = {"schema_version": "sylph-tr.experiment-execution-budget/1.0",
            "experiment_sha256": experiment["experiment_sha256"], "status": status, "error": error,
            "budget": budget.report(),
            "active_workflow": next((row["name"] for row in reports if row["name"] != "experiment"), None)}
    body["checkpoint_sha256"] = canonical_sha256(body)
    fd, name = tempfile.mkstemp(prefix=".execution-budget-", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(body, handle, ensure_ascii=False, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def restore_budget_checkpoint(path: Path, experiment: Mapping[str, Any], budget: ExecutionBudget,
                              record_paths: Sequence[Path]) -> None:
    if not path.exists():
        return
    saved = json.loads(path.read_text(encoding="utf-8"))
    if (saved.get("checkpoint_sha256") != canonical_sha256({k: v for k, v in saved.items() if k != "checkpoint_sha256"})
            or saved.get("experiment_sha256") != experiment["experiment_sha256"]):
        raise ValueError("invalid or altered experiment budget checkpoint")
    if saved.get("active_workflow") and not (path.parent / "records" / f"{saved['active_workflow']}.json").is_file():
        raise ValueError("interrupted workflow has no terminal record; preserve provider/proof artifacts and reconcile before resuming")
    report = saved["budget"]
    # A checkpoint taken before an unrecorded external call is conservative:
    # never refund it just because the process died before writing its record.
    prior_elapsed = budget.previous_elapsed_seconds
    budget.deadline += prior_elapsed
    budget.restore(model_calls=max(budget.model_calls, report["host_model_calls"]),
        tamarin_calls=max(budget.tamarin_calls, report["tamarin_calls"]),
        elapsed_seconds=max(prior_elapsed, report["elapsed_seconds"]),
        observed_tokens=max(budget.observed_tokens, report["observed_provider_tokens"]),
        usage_missing_calls=max(budget.usage_missing_calls, report["usage_missing_host_calls"]))
    budget.remaining()


def infrastructure_exclusion_reason(record: Mapping[str, Any]) -> str | None:
    """Classify failures that are not outcomes of the evaluated method.

    These exact signatures were observed during V4 execution.  They are
    archived and rerun in the same frozen matrix; generation/schema/Tamarin
    failures remain endpoints and are never retried by this mechanism.
    """

    error = str(record.get("error", ""))
    if "DeepSeek API returned HTTP 402" in error and "Insufficient Balance" in error:
        return "provider_balance_exhausted"
    if "No such file or directory" in error and ".request.json." in error:
        return "windows_evidence_staging_path_exhausted"
    return None


def archive_infrastructure_failures(output_dir: Path, records_dir: Path) -> dict[str, Any]:
    candidates: list[tuple[Path, str]] = []
    for path in sorted(records_dir.glob("*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        reason = infrastructure_exclusion_reason(record)
        if reason is not None:
            candidates.append((path, reason))
    if not candidates:
        return {"archived": 0, "reasons": {}}

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archive = output_dir / "excluded-infrastructure-attempts" / stamp / "records"
    archive.mkdir(parents=True, exist_ok=False)
    reasons: dict[str, int] = {}
    manifest_rows: list[dict[str, str]] = []
    for source, reason in candidates:
        target = archive / source.name
        shutil.move(str(source), str(target))
        reasons[reason] = reasons.get(reason, 0) + 1
        manifest_rows.append({"record": source.name, "reason": reason})
    manifest = {
        "schema_version": "sylph-tr.paper-b-infrastructure-exclusion/1.0",
        "created_at": utc_now(),
        "experiment_policy": "rerun same frozen cell; do not count infrastructure attempt as method endpoint",
        "archived": len(manifest_rows),
        "reasons": reasons,
        "records": manifest_rows,
    }
    write_json(archive.parent / "manifest.json", manifest)
    return {"archived": len(manifest_rows), "reasons": reasons, "archive": str(archive.parent)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--experiment",
        type=Path,
        default=ROOT / "benchmarks" / "paper-b" / "full-experiment-v7-security-endpoint.json",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "confirmatory-canonical-v1",
    )
    parser.add_argument(
        "--tamarin",
        type=Path,
        default=ROOT / "tools" / "environment" / "tamarin-wsl.cmd",
    )
    parser.add_argument(
        "--lake", type=Path, default=Path(os.environ.get("LAKE", ROOT / "tools" / "environment" / "lake-wsl.cmd"))
    )
    parser.add_argument("--methods", nargs="*", default=None)
    parser.add_argument(
        "--task-ids",
        nargs="*",
        default=None,
        help="run only these frozen task IDs; scheduling filter only",
    )
    parser.add_argument("--max-workflows", type=int, default=None)
    parser.add_argument(
        "--provider",
        choices=("deepseek", "codex_app_cli"),
        default="deepseek",
    )
    parser.add_argument(
        "--codex-cli",
        type=Path,
        default=ROOT / "tools" / "environment" / "codex-app-cli.exe",
    )
    parser.add_argument("--codex-model", default="gpt-5.6-sol")
    parser.add_argument("--codex-reasoning-effort", default="low")
    parser.add_argument(
        "--semantic-fidelity-evidence-dir",
        type=Path,
        default=None,
        help=(
            "directory of independently produced <run-id>.json candidate-bound "
            "semantic-fidelity evidence; mandatory for endpoint v2 success"
        ),
    )
    parser.add_argument(
        "--semantic-fidelity-trust-store",
        type=Path,
        default=None,
        help="allowlisted evaluator public keys used to verify signed fidelity evidence",
    )
    parser.add_argument(
        "--retry-infrastructure-failures",
        action="store_true",
        help="archive known balance/path failures and rerun only those frozen cells",
    )
    args = parser.parse_args()

    if args.semantic_fidelity_evidence_dir is not None and args.semantic_fidelity_trust_store is None:
        parser.error("--semantic-fidelity-evidence-dir requires --semantic-fidelity-trust-store")
    trusted_fidelity_evaluators = (
        load_semantic_fidelity_trust_store(args.semantic_fidelity_trust_store.resolve())
        if args.semantic_fidelity_trust_store is not None
        else {}
    )

    experiment = json.loads(args.experiment.resolve().read_text(encoding="utf-8"))
    requested_methods = list(args.methods or experiment["methods"])
    unknown = set(requested_methods) - set(experiment["methods"])
    if unknown:
        raise ValueError(f"unknown methods: {sorted(unknown)}")
    all_task_ids = [str(task["task_id"]) for task in experiment["tasks"]]
    requested_task_ids = list(args.task_ids or all_task_ids)
    unknown_tasks = set(requested_task_ids) - set(all_task_ids)
    if unknown_tasks:
        raise ValueError(f"unknown task IDs: {sorted(unknown_tasks)}")
    selected_tasks = [
        task for task in experiment["tasks"] if str(task["task_id"]) in requested_task_ids
    ]
    budget = experiment["budget"]
    global_budget, workflow_limits = experiment_budgets(dict(budget), experiment["workflow_count"])
    output_dir = args.output_dir.resolve()
    records_dir = output_dir / "records"
    sources_dir = output_dir / "sources"
    proof_sources_dir = output_dir / "proof-sources"
    records_dir.mkdir(parents=True, exist_ok=True)
    sources_dir.mkdir(parents=True, exist_ok=True)
    proof_sources_dir.mkdir(parents=True, exist_ok=True)
    if args.retry_infrastructure_failures:
        report = archive_infrastructure_failures(output_dir, records_dir)
        print(json.dumps({"infrastructure_retry": report}, ensure_ascii=False), flush=True)

    budget_record_paths = [*sorted(records_dir.glob("*.json")),
        *sorted((output_dir / "excluded-infrastructure-attempts").glob("*/records/*.json"))]
    restore_experiment_budget(global_budget, experiment, budget_record_paths)
    budget_checkpoint_path = output_dir / "execution-budget.json"
    restore_budget_checkpoint(budget_checkpoint_path, experiment, global_budget, budget_record_paths)
    global_budget.checkpoint = lambda: write_budget_checkpoint(budget_checkpoint_path, experiment, global_budget)
    global_budget.checkpoint()
    if args.provider == "deepseek":
        runtime: Any = BenchmarkApiRuntime(
            repository_root=ROOT,
            cases_path=ROOT / "benchmarks" / "sylph_tr_legacy" / "cases",
            artifacts_root=output_dir / "provider-runtime",
            tamarin=str(args.tamarin.resolve()),
            allowed_origins=frozenset(),
        )
        if not runtime.deepseek_api_key:
            raise RuntimeError("DeepSeek is not configured")
    else:
        runtime = CodexCliProvider(
            cli_path=args.codex_cli,
            artifacts_root=output_dir / "provider-runtime",
            model=str(args.codex_model),
            reasoning_effort=str(args.codex_reasoning_effort),
        )
    rag_backend = (
        runtime.rag
        if isinstance(runtime, BenchmarkApiRuntime)
        else HybridTamarinRetriever.from_repository(ROOT)
    )
    canonical_retriever = VerifierConditionedRag(rag_backend)
    kernel = LeanKernelClient.discover(
        formal_root=ROOT / "formal",
        lake_path=str(args.lake.resolve()),
        timeout_seconds=60,
    )
    proof_engine = ProofBackedConstraintEngine(kernel)
    local_engine = LocalConstraintEngine()
    static_schema = action_sequence_schema()
    raw_schema = raw_source_schema()
    executed_this_invocation = 0

    matrix = [
        (task, method, seed)
        for task in selected_tasks
        for method in requested_methods
        for seed in experiment["seeds"]
    ]
    experiment_stop = None
    experiment_cancelled = False
    try:
        with execution_budget_scope(global_budget):
            for matrix_index, (task, method, seed) in enumerate(matrix, 1):
                run_id = f"{task['task_id']}--{method}--s{seed}"
                record_path = records_dir / f"{run_id}.json"
                if record_path.is_file():
                    continue
                if args.max_workflows is not None and executed_this_invocation >= args.max_workflows:
                    break
                executed_this_invocation += 1
                check_execution_deadline()
                workflow_budget = ExecutionBudget(run_id, **workflow_limits)
                restore_workflow_budget(workflow_budget, run_id, budget_record_paths)
                workflow_scope = execution_budget_scope(workflow_budget)
                started = time.perf_counter()
                required = required_specs(task)
                security_bundle = (
                    paper_b_property_bundle(task)
                    if isinstance(experiment.get("security_endpoint"), Mapping)
                    else None
                )
                runtime._model_call_ledgers[run_id] = []
                runtime._model_call_context.workflow_id = run_id
                runtime._model_call_context.model_call_budget = int(budget["max_model_calls_per_workflow"])
                runtime._model_call_context.source_text = str(task["natural_language"])
                runtime._model_call_context.retrieval_payload = {}
                runtime._model_call_context.node = "paper_b_confirmatory"
                runtime._model_call_context.purpose = method
                runtime._model_call_context.round_index = 0
                call_index = 0

                def call_provider(
                    messages: Sequence[Mapping[str, str]],
                    schema: Mapping[str, Any],
                ) -> Mapping[str, Any]:
                    nonlocal call_index
                    check_execution_deadline()
                    token_ceiling = int(budget["max_total_tokens_per_workflow"])
                    usage_before = runtime._model_ledger_snapshot(run_id)[
                        "model_usage_summary"
                    ]
                    if int(usage_before["total_tokens"]) >= token_ceiling:
                        raise RuntimeError(
                            f"observed provider token ceiling exhausted (limit={token_ceiling})"
                        )
                    call_index += 1
                    runtime._model_call_context.round_index = call_index
                    if args.provider == "deepseek":
                        response = runtime._call_deepseek_chat(
                            messages=[dict(row) for row in messages],
                            model=str(runtime.deepseek_model),
                            temperature=float(budget["temperature"]),
                            max_tokens=4096,
                            timeout_seconds=check_execution_deadline(600),
                            response_schema=schema,
                            schema_name="paper_b_" + re.sub(r"[^A-Za-z0-9_]", "_", method),
                        )
                        result = runtime._extract_deepseek_result(response)
                    else:
                        result = runtime.call_json(
                            messages=messages,
                            response_schema=schema,
                            timeout_seconds=check_execution_deadline(600),
                        )
                    usage_after = runtime._model_ledger_snapshot(run_id)[
                        "model_usage_summary"
                    ]
                    if int(usage_after["total_tokens"]) > token_ceiling:
                        raise RuntimeError(
                            "atomic provider call crossed the observed token ceiling; "
                            f"limit={token_ceiling}, observed={usage_after['total_tokens']}"
                        )
                    return result

                record: dict[str, Any] = {
                    "schema_version": "sylph-tr.paper-b-workflow-record/1.0",
                    "experiment_sha256": experiment["experiment_sha256"],
                    "run_id": run_id,
                    "task_id": task["task_id"],
                    "protocol_family": task["protocol_family"],
                    "method": method,
                    "seed": seed,
                    "started_at": utc_now(),
                    "required_actions": [row.to_data() for row in required],
                    "status": "failed",
                    "static_good": False,
                    "contract_covered": False,
                    "tamarin_accepted": False,
                    "bounded_strict_completion": False,
                    "security_goal_proved": False,
                    "executability_proved": False,
                    "semantic_fidelity_passed": False,
                    "primary_endpoint_passed": False,
                    "provider": args.provider,
                    "model": (
                        str(runtime.deepseek_model)
                        if args.provider == "deepseek"
                        else str(args.codex_model)
                    ),
                }
                source = ""
                canonical_result: Mapping[str, Any] | None = None
                workflow_scope.__enter__()
                try:
                    if method == "raw_text":
                        proposal = call_provider(
                            provider_messages(task, required, method=method, seed=seed, schema=raw_schema, security_bundle=security_bundle),
                            raw_schema,
                        )
                        schema_report = validate_json_schema(proposal, raw_schema)
                        if not schema_report["passed"]:
                            raise RuntimeError("raw source envelope failed schema")
                        source = str(proposal["model_spthy"])
                        covered, coverage = contract_coverage_from_source(source, required)
                        record["contract_covered"] = covered
                        record["contract_report"] = coverage
                        record["static_good"] = False
                        record["static_good_applicable"] = False
                    elif method in {"static_action_schema", "posthoc_action_sequence"}:
                        proposal = call_provider(
                            provider_messages(task, required, method=method, seed=seed, schema=static_schema, security_bundle=security_bundle),
                            static_schema,
                        )
                        schema_report = validate_json_schema(proposal, static_schema)
                        record["schema_report"] = schema_report
                        if not schema_report["passed"]:
                            raise RuntimeError("action sequence envelope failed static schema")
                        state, trace, replay_error = replay_action_sequence(
                            proposal["actions"], run_id=run_id, required=required
                        )
                        record["trace"] = trace
                        record["replay_error"] = replay_error
                        record["static_good"] = state.completed and static_good(state)
                        record["static_good_applicable"] = True
                        record["contract_covered"] = state.completed and contract_covered(state)
                        if not state.completed:
                            raise RuntimeError(replay_error or "posthoc sequence did not complete")
                        source = render_canonical_spthy(state).source
                        record["final_state_sha256"] = state.state_sha256
                    else:
                        engine = local_engine if method == "online_local" else proof_engine
                        retry_budget = 8 if method in {"online_local", "online_proof_backed_retry"} else 0
                        excluded_hash = str(task.get("source_content_sha256", "")).lower()
                        if not re.fullmatch(r"[0-9a-f]{64}", excluded_hash):
                            raise RuntimeError("benchmark task is missing source_content_sha256 for RAG isolation")

                        def fidelity_provider(
                            _candidate_source: str,
                            _bundle: Mapping[str, Any],
                        ) -> Mapping[str, Any] | None:
                            if args.semantic_fidelity_evidence_dir is None:
                                return None
                            path = args.semantic_fidelity_evidence_dir.resolve() / f"{run_id}.json"
                            return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None

                        canonical_result = run_canonical_pipeline(
                            run_id=run_id,
                            theory_name=theory_name(run_id),
                            natural_language_requirement=requirement_with_repetition(
                                task, seed, security_bundle=security_bundle
                            ),
                            task=task,
                            required_actions=required,
                            model=call_provider,
                            engine=engine,  # type: ignore[arg-type]
                            retriever=canonical_retriever,
                            retrieval_scope=RetrievalScope(
                                evaluation_case_id=str(task["task_id"]),
                                excluded_source_sha256=(excluded_hash,),
                                excluded_path_tokens=(str(task["task_id"]).lower(),),
                                benchmark_isolation_required=True,
                            ),
                            config=CanonicalPipelineConfig(
                                tamarin=str(args.tamarin.resolve()),
                                artifact_dir=output_dir / "canonical-pipeline" / run_id,
                                static_timeout_seconds=float(budget["per_tamarin_timeout_seconds"]),
                                proof_timeout_seconds=float(budget["per_tamarin_timeout_seconds"]),
                                max_model_calls=int(budget["max_model_calls_per_workflow"]),
                                max_rejected_proposals=retry_budget,
                                benchmark_mode=True,
                                max_wall_seconds=float(budget["max_wall_seconds_per_workflow"]),
                                max_tamarin_calls=int(budget["max_tamarin_calls_per_workflow"]),
                            ),
                            fidelity_evidence_provider=fidelity_provider,
                            trusted_semantic_fidelity_evaluators=trusted_fidelity_evaluators,
                        )
                        record["canonical_pipeline"] = canonical_result
                        record["generation"] = canonical_result.get("generation", {})
                        state = DirectTamarinState.from_data(record["generation"]["state"])
                        record["static_good"] = state.completed and static_good(state)
                        record["static_good_applicable"] = True
                        record["contract_covered"] = state.completed and contract_covered(state)
                        source = str(record["generation"].get("rendered", {}).get("source", ""))
                        if not source:
                            raise RuntimeError(str(record["generation"].get("error") or "online generation did not complete"))
                        record["final_state_sha256"] = state.state_sha256

                    source_path = sources_dir / f"{run_id}.spthy"
                    source_path.write_text(source, encoding="utf-8", newline="\n")
                    record["source_sha256"] = hashlib.sha256(source.encode("utf-8")).hexdigest()
                    record["source_path"] = source_path.relative_to(output_dir).as_posix()
                    if canonical_result is not None:
                        record["tamarin"] = canonical_result["static_check"]
                        record["tamarin_accepted"] = canonical_result["static_check"]["status"] == "passed"
                    else:
                        tamarin_report = tamarin_check(
                            source,
                            run_id=run_id,
                            tamarin=str(args.tamarin.resolve()),
                            timeout_seconds=float(budget["per_tamarin_timeout_seconds"]),
                        )
                        record["tamarin"] = tamarin_report
                        record["tamarin_accepted"] = tamarin_report["status"] == "passed"
                    if method == "raw_text":
                        record["bounded_strict_completion"] = (
                            bool(record["contract_covered"]) and bool(record["tamarin_accepted"])
                        )
                        record["primary_endpoint_mapping"] = (
                            "raw_text has no DirectTamarinState; Tamarin wellformedness is the static proxy"
                        )
                    else:
                        record["bounded_strict_completion"] = all(
                            bool(record[key])
                            for key in ("static_good", "contract_covered", "tamarin_accepted")
                        )
                    if canonical_result is not None:
                        security_endpoint = canonical_result["security_endpoint"]
                        record["security_endpoint"] = security_endpoint
                        record["executability_proved"] = canonical_result["executability_proved"]
                        record["security_goal_proved"] = canonical_result["security_goal_proved"]
                        record["semantic_fidelity_passed"] = canonical_result["semantic_fidelity_passed"]
                        record["primary_endpoint_passed"] = canonical_result["accepted"]
                    elif record["tamarin_accepted"]:
                        fidelity_evidence = None
                        if args.semantic_fidelity_evidence_dir is not None:
                            fidelity_path = (
                                args.semantic_fidelity_evidence_dir.resolve()
                                / f"{run_id}.json"
                            )
                            if fidelity_path.is_file():
                                fidelity_evidence = json.loads(
                                    fidelity_path.read_text(encoding="utf-8")
                                )
                        security_endpoint = evaluate_paper_b_security_endpoint(
                            source,
                            task,
                            output_path=proof_sources_dir / f"{run_id}.spthy",
                            tamarin=str(args.tamarin.resolve()),
                            timeout_seconds=float(budget["per_tamarin_timeout_seconds"]),
                            semantic_fidelity_evidence=fidelity_evidence,
                            trusted_semantic_fidelity_evaluators=trusted_fidelity_evaluators,
                        )
                        record["security_endpoint"] = security_endpoint
                        record["executability_proved"] = bool(
                            security_endpoint["executability_proved"]
                        )
                        record["security_goal_proved"] = bool(
                            security_endpoint["security_goal_proved"]
                        )
                        record["semantic_fidelity_passed"] = bool(
                            security_endpoint.get("semantic_fidelity_passed")
                        )
                        record["primary_endpoint_passed"] = bool(
                            security_endpoint["primary_endpoint_passed"]
                        )
                    else:
                        record["security_endpoint"] = {
                            "schema_version": "sylph-tr.paper-b-security-endpoint/2.0",
                            "status": "skipped_base_tamarin_rejected",
                            "executability_proved": False,
                            "security_goal_proved": False,
                            "proof_endpoint_passed": False,
                            "semantic_fidelity_passed": False,
                            "primary_endpoint_passed": False,
                            "proofs": [],
                            "attack_traces": [],
                        }
                        record["semantic_fidelity_passed"] = False
                    check_execution_deadline()
                    record["status"] = "completed"
                except KeyboardInterrupt:
                    record["primary_endpoint_passed"] = False
                    record["bounded_strict_completion"] = False
                    record["status"] = "cancelled"
                    record["error"] = "KeyboardInterrupt: experiment cancelled by operator"
                    raise
                except Exception as exc:
                    record["primary_endpoint_passed"] = False
                    record["bounded_strict_completion"] = False
                    if isinstance(exc, ExecutionBudgetExceeded):
                        record["status"] = "budget_exhausted"
                    record["error"] = f"{type(exc).__name__}: {exc}"
                    if source:
                        record["source_sha256"] = hashlib.sha256(source.encode("utf-8")).hexdigest()
                finally:
                    record["execution_budget"] = workflow_budget.report()
                    record["experiment_budget"] = global_budget.report()
                    try:
                        workflow_scope.__exit__(None, None, None)
                    except ExecutionBudgetExceeded as exc:
                        record["status"] = "budget_exhausted"
                        record["primary_endpoint_passed"] = False
                        record["bounded_strict_completion"] = False
                        record["budget_stop"] = str(exc)
                        record.setdefault("error", f"{type(exc).__name__}: {exc}")
                    usage = runtime._model_ledger_snapshot(run_id)["model_usage_summary"]
                    record["model_usage"] = usage
                    record["duration_seconds"] = round(time.perf_counter() - started, 6)
                    record["finished_at"] = utc_now()
                    record["record_sha256"] = canonical_sha256(
                        {key: value for key, value in record.items() if key != "record_sha256"}
                    )
                    write_json(record_path, record)
                    records = [
                        json.loads(path.read_text(encoding="utf-8"))
                        for path in sorted(records_dir.glob("*.json"))
                    ]
                    write_json(output_dir / "summary.json", summarize_records(records, experiment))
                    print(
                        json.dumps(
                            {
                                "progress": f"{matrix_index}/{len(matrix)}",
                                "run_id": run_id,
                                "status": record["status"],
                                "bounded_strict_completion": record["bounded_strict_completion"],
                                "primary_endpoint_passed": record["primary_endpoint_passed"],
                                "executability_proved": record["executability_proved"],
                                "security_goal_proved": record["security_goal_proved"],
                                "calls": usage["call_count"],
                                "tokens": usage["total_tokens"],
                                "error": record.get("error"),
                            },
                            ensure_ascii=False,
                        ),
                        flush=True,
                    )
                    runtime._model_call_context.workflow_id = "unbound"
                    runtime._model_call_context.node = "idle"
                    runtime._model_call_context.purpose = "none"
                    runtime._model_call_context.round_index = 0
                    runtime._model_call_context.retrieval_payload = {}
                    runtime._model_call_context.source_text = ""
    except KeyboardInterrupt:
        experiment_stop = "experiment cancelled by operator"
        experiment_cancelled = True
    except ExecutionBudgetExceeded as exc:
        experiment_stop = str(exc)
    finally:
        write_budget_checkpoint(budget_checkpoint_path, experiment, global_budget,
            status="cancelled" if experiment_cancelled else "budget_exhausted" if experiment_stop else "invocation_finished",
            error=experiment_stop)
    summary_path = output_dir / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.is_file() else {}
    print(json.dumps(summary, ensure_ascii=False))
    records = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(records_dir.glob("*.json"))]
    return 2 if experiment_stop or any(row.get("status") != "completed" for row in records) else 0


if __name__ == "__main__":
    raise SystemExit(main())
