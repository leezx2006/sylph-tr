"""Frozen Paper-B benchmark construction and deterministic prefix evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from sylph_tr.generation.direct_tamarin_actions import (
    DecisionStatus,
    apply_direct_action,
)
from sylph_tr.generation.direct_tamarin_generator import (
    RequiredActionSpec,
    model_action_schema,
)
from sylph_tr.domain.msr_state import (
    DirectTamarinState,
    new_direct_tamarin_state,
)
from sylph_tr.domain.msr_types import canonical_sha256
from sylph_tr.domain.msr_types import (
    BinderDecl,
    FactKind,
    FactOccurrence,
    FactSignature,
    PublicConstantTerm,
    RuleFragment,
    RulePosition,
    TamSort,
    VariableTerm,
)
from sylph_tr.domain.json_schema import validate_json_schema
from sylph_tr.generation.online_constraint_engine import (
    ProofBackedConstraintEngine,
)
from sylph_tr.verification.static_certificates import StableCertificateKind


PAPER_B_METHODS = (
    "raw_text",
    "static_action_schema",
    "posthoc_action_sequence",
    "online_local",
    "online_proof_backed",
    "online_proof_backed_retry",
)


def _action(operation: str, **parameters: Any) -> dict[str, Any]:
    return {
        "schema_version": "sylph-tr.direct-tamarin-action/1.0",
        "kind": operation,
        "parameters": parameters,
    }


def required_actions_for_task(task: Mapping[str, Any]) -> tuple[RequiredActionSpec, ...]:
    """Derive a candidate-independent finite event contract from task labels."""

    if str(task.get("security_interface_version", "")) == "2.0":
        from sylph_tr.acceptance.paper_b_security_endpoint import paper_b_required_actions_v2

        return tuple(
            RequiredActionSpec(str(row["name"]), int(row["arity"]))
            for row in paper_b_required_actions_v2(task)
        )
    properties = {str(value) for value in task.get("security_properties", [])}
    rows = [
        RequiredActionSpec("Started", 1),
        RequiredActionSpec("Sent", 2),
        RequiredActionSpec("Completed", 1),
    ]
    if "authentication" in properties:
        rows.extend((RequiredActionSpec("Running", 2), RequiredActionSpec("Commit", 2)))
    if "secrecy" in properties:
        rows.append(RequiredActionSpec("Secret", 1))
    if "forward_secrecy" in properties:
        rows.append(RequiredActionSpec("Reveal", 1))
    return tuple(rows)


def gold_model_actions(
    required_actions: Sequence[RequiredActionSpec],
) -> tuple[dict[str, Any], ...]:
    """Return a canonical model-visible action sequence for the bounded fragment.

    Host-owned ``RequireAction`` steps are intentionally absent. They are applied
    by ``evaluate_gold_prefix`` immediately after the corresponding declaration,
    exactly as in the production generator.
    """

    result: list[dict[str, Any]] = []
    for fact_id, requirement in enumerate(required_actions, 1):
        result.append(
            _action(
                "DeclareFact",
                fact_id=fact_id,
                name=requirement.name,
                arity=requirement.arity,
                persistent=False,
                kind="ordinary",
            )
        )
    result.append(_action("OpenRule", rule_id=1, name="HonestExecution"))
    constant_id = 1
    for fact_id, requirement in enumerate(required_actions, 1):
        arguments = []
        for _ in range(requirement.arity):
            arguments.append({"kind": "public_constant", "constant_id": constant_id})
            constant_id += 1
        result.append(_action("AddAction", fact_id=fact_id, arguments=arguments))
    result.extend((_action("SealRule"), _action("Finish")))
    return tuple(result)


@dataclass(frozen=True, slots=True)
class GoldPrefixResult:
    task_id: str
    passed: bool
    prefix_count: int
    schema_covered_prefixes: int
    accepted_model_actions: int
    host_actions: int
    lean_checks: int
    final_state_sha256: str
    failure: str = ""

    def to_data(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "passed": self.passed,
            "prefix_count": self.prefix_count,
            "schema_covered_prefixes": self.schema_covered_prefixes,
            "accepted_model_actions": self.accepted_model_actions,
            "host_actions": self.host_actions,
            "lean_checks": self.lean_checks,
            "final_state_sha256": self.final_state_sha256,
            "failure": self.failure,
        }


def evaluate_gold_prefix(
    task: Mapping[str, Any],
    *,
    engine: ProofBackedConstraintEngine | None = None,
) -> GoldPrefixResult:
    task_id = str(task["task_id"])
    theory_name = "Gold" + hashlib.sha256(task_id.encode("utf-8")).hexdigest()[:16]
    required = required_actions_for_task(task)
    state = new_direct_tamarin_state(theory_name)
    covered = accepted = host_actions = lean_checks = 0
    actions = gold_model_actions(required)

    def failed(message: str) -> GoldPrefixResult:
        return GoldPrefixResult(
            task_id,
            False,
            len(actions),
            covered,
            accepted,
            host_actions,
            lean_checks,
            state.state_sha256,
            message,
        )

    for action in actions:
        report = validate_json_schema(action, model_action_schema(state, required))
        if not report["passed"]:
            return failed(
                "gold action absent from model schema: "
                + str(action["kind"])
                + " "
                + json.dumps(report["violations"], ensure_ascii=False)
            )
        covered += 1
        if engine is None:
            decision = apply_direct_action(state, action).to_data()
            decision["proof_boundary"] = {"lean_checked": False}
        else:
            decision = engine.check(state, action)
        if decision["status"] not in {
            DecisionStatus.ACCEPT.value,
            DecisionStatus.FINISH_READY.value,
        }:
            return failed("gold action rejected: " + str(decision))
        lean_checks += int(
            bool(decision.get("proof_boundary", {}).get("lean_checked"))
        )
        state = DirectTamarinState.from_data(decision["state"])
        accepted += 1

        if action["kind"] == "DeclareFact":
            fact_id = int(action["parameters"]["fact_id"])
            requirement = required[fact_id - 1]
            host = _action("RequireAction", fact_id=fact_id, arity=requirement.arity)
            if engine is None:
                host_decision = apply_direct_action(state, host).to_data()
            else:
                host_decision = engine.check(state, host)
            if host_decision["status"] != DecisionStatus.ACCEPT.value:
                return failed("host contract registration rejected: " + str(host_decision))
            state = DirectTamarinState.from_data(host_decision["state"])
            host_actions += 1

    return GoldPrefixResult(
        task_id,
        state.completed,
        len(actions),
        covered,
        accepted,
        host_actions,
        lean_checks,
        state.state_sha256,
        "" if state.completed else "gold sequence did not complete",
    )


def materialize_gold_state(
    task: Mapping[str, Any],
    *,
    engine: ProofBackedConstraintEngine | None = None,
) -> DirectTamarinState:
    """Construct the same completed state used by the gold-prefix benchmark."""

    task_id = str(task["task_id"])
    theory_name = "Gold" + hashlib.sha256(task_id.encode("utf-8")).hexdigest()[:16]
    required = required_actions_for_task(task)
    state = new_direct_tamarin_state(theory_name)
    for action in gold_model_actions(required):
        schema_report = validate_json_schema(action, model_action_schema(state, required))
        if not schema_report["passed"]:
            raise RuntimeError(f"gold action is outside the dynamic schema: {schema_report}")
        if engine is None:
            decision = apply_direct_action(state, action).to_data()
        else:
            decision = engine.check(state, action)
        if decision["status"] not in {
            DecisionStatus.ACCEPT.value,
            DecisionStatus.FINISH_READY.value,
        }:
            raise RuntimeError(f"gold action was rejected: {decision}")
        state = DirectTamarinState.from_data(decision["state"])
        if action["kind"] == "DeclareFact":
            fact_id = int(action["parameters"]["fact_id"])
            host = _action(
                "RequireAction", fact_id=fact_id, arity=required[fact_id - 1].arity
            )
            host_decision = (
                apply_direct_action(state, host).to_data()
                if engine is None
                else engine.check(state, host)
            )
            if host_decision["status"] != DecisionStatus.ACCEPT.value:
                raise RuntimeError(f"host contract action was rejected: {host_decision}")
            state = DirectTamarinState.from_data(host_decision["state"])
    if not state.completed:
        raise RuntimeError("gold state did not complete")
    return state


def stable_certificate_benchmark_cases(
) -> tuple[tuple[str, DirectTamarinState, StableCertificateKind], ...]:
    """Return one closed counterexample for each mechanically proved certificate."""

    def occurrence(
        rule_id: int,
        signature: FactSignature,
        position: RulePosition,
        *arguments: Any,
    ) -> FactOccurrence:
        return FactOccurrence(rule_id, position, signature, tuple(arguments))

    arity_left = FactSignature(10, "Arity", 1, False, FactKind.ORDINARY)
    arity_right = FactSignature(10, "Arity", 2, False, FactKind.ORDINARY)
    arity_state = DirectTamarinState(
        "ArityCert",
        sealed_rules=(
            RuleFragment(1, "R1", (), (occurrence(1, arity_left, RulePosition.PREMISE, PublicConstantTerm(1)),)),
            RuleFragment(2, "R2", (), (occurrence(2, arity_right, RulePosition.CONCLUSION, PublicConstantTerm(1), PublicConstantTerm(2)),)),
        ),
    )
    persistent_left = FactSignature(11, "Persistent", 0, False, FactKind.ORDINARY)
    persistent_right = FactSignature(11, "Persistent", 0, True, FactKind.ORDINARY)
    persistence_state = DirectTamarinState(
        "PersistenceCert",
        sealed_rules=(RuleFragment(3, "R3", (), (
            occurrence(3, persistent_left, RulePosition.PREMISE),
            occurrence(3, persistent_right, RulePosition.CONCLUSION),
        )),),
    )
    mismatch_signature = FactSignature(12, "Mismatch", 1, False, FactKind.ORDINARY)
    mismatch_state = DirectTamarinState(
        "MismatchCert",
        sealed_rules=(RuleFragment(4, "R4", (), (occurrence(4, mismatch_signature, RulePosition.PREMISE),)),),
    )
    fresh_signature = FactSignature(13, "Fr", 1, False, FactKind.FRESH)
    illegal_position_state = DirectTamarinState(
        "PositionCert",
        sealed_rules=(RuleFragment(5, "R5", (), (occurrence(5, fresh_signature, RulePosition.CONCLUSION, PublicConstantTerm(1)),)),),
    )
    persistent_action = FactSignature(14, "BadAction", 0, True, FactKind.ORDINARY)
    action_shape_state = DirectTamarinState(
        "ActionCert",
        sealed_rules=(RuleFragment(6, "R6", (), (occurrence(6, persistent_action, RulePosition.ACTION),)),),
    )
    malformed_fresh = FactSignature(18, "Fr", 1, False, FactKind.FRESH)
    special_shape_state = DirectTamarinState(
        "SpecialShapeCert",
        sealed_rules=(RuleFragment(10, "R10", (), (occurrence(10, malformed_fresh, RulePosition.PREMISE, PublicConstantTerm(1)),)),),
    )
    variable_signature = FactSignature(15, "Var", 1, False, FactKind.ORDINARY)
    unbound_state = DirectTamarinState(
        "UnboundCert",
        sealed_rules=(RuleFragment(7, "R7", (), (occurrence(7, variable_signature, RulePosition.PREMISE, VariableTerm(70, TamSort.MESSAGE)),)),),
    )
    fresh_use_signature = FactSignature(16, "FreshUse", 1, False, FactKind.ORDINARY)
    missing_fresh_state = DirectTamarinState(
        "FreshCert",
        sealed_rules=(RuleFragment(8, "R8", (BinderDecl(80, "n", TamSort.FRESH),), (occurrence(8, fresh_use_signature, RulePosition.PREMISE, VariableTerm(80, TamSort.FRESH)),)),),
    )
    output_signature = FactSignature(17, "OutputUse", 1, False, FactKind.ORDINARY)
    unconstructible_state = DirectTamarinState(
        "ConstructibilityCert",
        sealed_rules=(RuleFragment(9, "R9", (BinderDecl(90, "x", TamSort.MESSAGE),), (occurrence(9, output_signature, RulePosition.CONCLUSION, VariableTerm(90, TamSort.MESSAGE)),)),),
    )
    return (
        ("arity_conflict", arity_state, StableCertificateKind.ARITY_CONFLICT),
        ("persistence_conflict", persistence_state, StableCertificateKind.PERSISTENCE_CONFLICT),
        ("argument_arity_mismatch", mismatch_state, StableCertificateKind.ARGUMENT_ARITY_MISMATCH),
        ("illegal_special_position", illegal_position_state, StableCertificateKind.ILLEGAL_SPECIAL_POSITION),
        ("illegal_action_shape", action_shape_state, StableCertificateKind.ILLEGAL_ACTION_SHAPE),
        ("illegal_special_shape", special_shape_state, StableCertificateKind.ILLEGAL_SPECIAL_SHAPE),
        ("unbound_variable", unbound_state, StableCertificateKind.UNBOUND_VARIABLE),
        ("missing_fresh_origin", missing_fresh_state, StableCertificateKind.MISSING_FRESH_ORIGIN),
        ("unconstructible_variable", unconstructible_state, StableCertificateKind.UNCONSTRUCTIBLE_VARIABLE),
    )


def build_frozen_experiment(
    source_dataset: Mapping[str, Any],
    *,
    repetitions: int = 3,
) -> dict[str, Any]:
    tasks = [
        dict(row)
        for row in source_dataset.get("tasks", [])
        if isinstance(row, Mapping) and row.get("split") == "test"
    ]
    if len(tasks) != 40:
        raise ValueError(f"expected exactly 40 held-out test tasks, got {len(tasks)}")
    frozen_tasks = []
    for task in tasks:
        required = required_actions_for_task(task)
        frozen_tasks.append(
            {
                "task_id": task["task_id"],
                "protocol_family": task["protocol_family"],
                "protocol_variant": task["protocol_variant"],
                "task_kind": task["task_kind"],
                "natural_language": task["natural_language"],
                "roles": list(task.get("roles", [])),
                "cryptographic_primitives": task.get("cryptographic_primitives"),
                "security_properties": list(task.get("security_properties", [])),
                "expected_failure_codes": list(task.get("expected_failure_codes", [])),
                "required_actions": [row.to_data() for row in required],
                "source_content_sha256": task.get("content_sha256"),
            }
        )
    body: dict[str, Any] = {
        "schema_version": "sylph-tr.paper-b-full-experiment/1.3",
        "status": "preregistered",
        "runner_protocol_revision": "paper-b-confirmatory-v4",
        "runner_protocol_changes": [
            "exact state-independent parameter schemas with a 32-action ceiling for one-shot baselines",
            "compact online state context to keep the preregistered token ceiling meaningful",
            "diagnostic-aware next-operation recommendation",
            "bounded public-constant construction policy shared by posthoc and online methods",
        ],
        "excluded_provider_runs": {
            "v3": (
                "development run excluded before v4 freeze: HTTP 402 interruption and "
                "pre-freeze schema/recommendation defects"
            )
        },
        "source_dataset_sha256": source_dataset.get("dataset_sha256"),
        "split": "test",
        "split_policy": "protocol-family-disjoint from development tasks",
        "task_count": len(frozen_tasks),
        "method_count": len(PAPER_B_METHODS),
        "methods": list(PAPER_B_METHODS),
        "repetitions": repetitions,
        "seeds": list(range(1, repetitions + 1)),
        "workflow_count": len(frozen_tasks) * len(PAPER_B_METHODS) * repetitions,
        "budget": {
            "max_model_calls_per_workflow": 32,
            "max_total_tokens_per_workflow": 60000,
            "max_tamarin_calls_per_workflow": 12,
            "max_wall_seconds_per_workflow": 600,
            "per_tamarin_timeout_seconds": 120,
            "temperature": 0.0,
        },
        "primary_endpoint": "StaticGood and ContractCovered and TamarinAccepted",
        "primary_endpoint_name": "bounded_strict_completion",
        "secondary_endpoints": [
            "schema_valid",
            "static_good",
            "contract_covered",
            "tamarin_accepted",
            "gold_prefix_false_rejection",
            "dead_prefix_detection",
            "model_calls",
            "total_tokens",
            "tamarin_calls",
            "wall_seconds",
        ],
        "unsupported_endpoints": {
            "positive_trace": "the direct fragment has no restricted lemma AST",
            "security_goals": "the direct fragment has no property AST or BoundVerifier adapter",
        },
        "analysis_policy": {
            "paired_unit": "task and seed",
            "binary_test": "McNemar exact test",
            "uncertainty": "paired task-cluster bootstrap 95% confidence interval",
            "cost_summary": "median and interquartile range",
            "timeouts": "fail closed and remain in the denominator",
            "development_exclusion": "all earlier provider runs are excluded",
            "token_ceiling_semantics": (
                "deny the next call once observed cumulative usage reaches the ceiling; "
                "if one atomic provider call crosses it, the workflow fails"
            ),
            "aggregate_execution_budget": (
                "one monotonic workflow deadline across generation, retries and final verification; "
                "every host Tamarin invocation counts, including failed attempts; "
                "global ceilings default to the full matrix times per-workflow caps and persist across resume; "
                "provider-internal sampling is not a hard-bounded or fully observable host call"
            ),
        },
        "contract_scope": (
            "The required-action contract measures bounded event coverage; it is not "
            "a complete natural-language or security-property oracle."
        ),
        "claim_boundary": (
            "The confirmatory matrix evaluates proof-backed structural and bounded semantic "
            "completion. It does not claim security-lemma synthesis or proof success."
        ),
        "tasks": frozen_tasks,
    }
    body["experiment_sha256"] = canonical_sha256(body)
    body["generated_at"] = datetime.now(timezone.utc).isoformat()
    return body


def write_json(path: str | Path, payload: Mapping[str, Any]) -> None:
    output = Path(path).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


__all__ = [
    "GoldPrefixResult",
    "PAPER_B_METHODS",
    "build_frozen_experiment",
    "evaluate_gold_prefix",
    "gold_model_actions",
    "materialize_gold_state",
    "required_actions_for_task",
    "stable_certificate_benchmark_cases",
    "write_json",
]
