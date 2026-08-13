"""Budgeted verifier-guided test-time search over constrained repair decisions.

The model is a patch proposer only.  Every score component and terminal
decision in this module is derived from deterministic validators, semantic
constraints, or the configured Tamarin verifier.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
import hashlib
import inspect
import json
import time
from typing import Any, Callable, Mapping, Sequence

from .repair_decision import ConstrainedRepairDecisionEngine
from .variable_origin import analyze_theory_variable_origins
from .vost import apply_typed_patch, patch_signature, source_sha256, validate_typed_patch
from .vost_store import VostSearchStore, obligation_status_from_report, search_state_key


PatchProposer = Callable[[Mapping[str, Any]], Mapping[str, Any]]
Verifier = Callable[[str], Mapping[str, Any]]
Checker = Callable[[str], Mapping[str, Any]]
TrajectoryRetriever = Callable[[Mapping[str, Any]], Sequence[Mapping[str, Any]]]

REPAIR_STRATEGIES = (
    "minimal_diagnostic_repair",
    "binding_and_lifecycle_repair",
    "retrieved_verified_repair",
    "structural_alternative",
    "property_mapping_repair",
)


def _canonical_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()


@dataclass(frozen=True)
class SearchBudget:
    beam_width: int = 4
    candidates_per_node: int = 4
    max_depth: int = 6
    max_model_calls: int = 40
    max_tamarin_calls: int = 30
    max_wall_seconds: int = 600
    per_tamarin_timeout: int = 60

    def __post_init__(self) -> None:
        ranges = {
            "beam_width": (self.beam_width, 1, 16),
            "candidates_per_node": (self.candidates_per_node, 1, 8),
            "max_depth": (self.max_depth, 1, 32),
            "max_model_calls": (self.max_model_calls, 1, 1_000),
            "max_tamarin_calls": (self.max_tamarin_calls, 1, 1_000),
            "max_wall_seconds": (self.max_wall_seconds, 1, 86_400),
            "per_tamarin_timeout": (self.per_tamarin_timeout, 1, 3_600),
        }
        for name, (value, lower, upper) in ranges.items():
            if isinstance(value, bool) or not lower <= int(value) <= upper:
                raise ValueError(f"{name} must be between {lower} and {upper}")


def _stage_rows(report: Mapping[str, Any] | None) -> list[Mapping[str, Any]]:
    rows: list[Mapping[str, Any]] = []
    results = report.get("results", []) if isinstance(report, Mapping) else []
    if not isinstance(results, list):
        return rows
    for result in results:
        if not isinstance(result, Mapping) or not isinstance(result.get("stages"), list):
            continue
        rows.extend(stage for stage in result["stages"] if isinstance(stage, Mapping))
    return rows


def _stage_outcome(report: Mapping[str, Any] | None, *names: str) -> str:
    wanted = {name.lower() for name in names}
    outcomes = [
        str(stage.get("outcome", "unknown")).lower()
        for stage in _stage_rows(report)
        if str(stage.get("name", "")).lower() in wanted
    ]
    if "failed" in outcomes:
        return "failed"
    if "timeout" in outcomes:
        return "timeout"
    if "unknown" in outcomes:
        return "unknown"
    return "passed" if outcomes and all(item == "passed" for item in outcomes) else "unknown"


def _verification_facts(report: Mapping[str, Any] | None) -> dict[str, int]:
    facts = {
        "verified": 0,
        "property_verified": 0,
        "adverse": 0,
        "timeouts": 0,
        "cost": 0,
    }
    if not isinstance(report, Mapping):
        return facts
    for stage in _stage_rows(report):
        outcome = str(stage.get("outcome", "unknown")).lower()
        if outcome in {"failed", "unknown", "timeout"}:
            facts["adverse"] += 1
        if outcome == "timeout":
            facts["timeouts"] += 1
        details = stage.get("details")
        if not isinstance(details, Mapping):
            continue
        for key in ("duration_ms", "elapsed_ms", "steps"):
            value = details.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                facts["cost"] += max(0, int(value))
        obligations = details.get("obligations", [])
        if not isinstance(obligations, list):
            continue
        for obligation in obligations:
            if not isinstance(obligation, Mapping):
                continue
            observed = str(obligation.get("observed", "unknown")).lower()
            category = str(obligation.get("category", "")).lower()
            if observed in {"verified", "passed", "true"}:
                facts["verified"] += 1
                if category not in {"executability", "reachability"}:
                    facts["property_verified"] += 1
            elif observed in {"failed", "falsified", "false", "unknown", "timeout"}:
                facts["adverse"] += 1
                if observed == "timeout":
                    facts["timeouts"] += 1
    message = " ".join(
        str(report.get(key, "")) for key in ("message", "stderr", "stdout")
    ).lower()
    if "timeout" in message or "timed out" in message:
        facts["timeouts"] = max(1, facts["timeouts"])
        facts["adverse"] = max(1, facts["adverse"])
    return facts


def _closed(status: Mapping[str, Any]) -> set[str]:
    return {
        str(key)
        for key, value in status.items()
        if isinstance(value, Mapping) and value.get("status") == "closed"
    }


def machine_candidate_score(
    *,
    parent_status: Mapping[str, Any],
    child_status: Mapping[str, Any],
    target_obligation: str,
    invariant_report: Mapping[str, Any],
    static_report: Mapping[str, Any],
    verification_report: Mapping[str, Any] | None,
    semantic_report: Mapping[str, Any],
    patch: Mapping[str, Any],
    parent_source: str,
    child_source: str,
) -> tuple[int, ...]:
    """Machine-only lexicographic score in the order required by VGTTS."""

    parent_closed = _closed(parent_status)
    child_closed = _closed(child_status)
    newly_closed = child_closed - parent_closed
    regressions = parent_closed - child_closed
    vf = _verification_facts(verification_report)
    syntax = _stage_outcome(verification_report, "parse", "syntax", "syntax_wellformed")
    wellformed = _stage_outcome(
        verification_report, "wellformed", "wellformedness", "syntax_wellformed"
    )
    reachability = _stage_outcome(
        verification_report, "executability", "reachability"
    )
    semantic_violations = semantic_report.get("violations", [])
    semantic_count = (
        int(semantic_report.get("constraint_count", 1))
        if semantic_report.get("passed")
        else -len(semantic_violations if isinstance(semantic_violations, list) else [])
    )
    changes = patch.get("changes", [])
    changed_count = len(changes) if isinstance(changes, list) else 99
    return (
        int(bool(invariant_report.get("passed"))),
        int(bool(static_report.get("passed"))),
        int(syntax == "passed"),
        int(wellformed == "passed"),
        int(target_obligation in newly_closed),
        len(newly_closed),
        int(reachability == "passed"),
        vf["property_verified"],
        semantic_count,
        -len(regressions),
        -vf["adverse"],
        -vf["timeouts"],
        -changed_count,
        -abs(len(child_source) - len(parent_source)),
        -vf["cost"],
    )


def _named_frozen_lemma_change(
    patch: Mapping[str, Any], frozen_lemmas: set[str]
) -> list[str]:
    forbidden: list[str] = []
    for change in patch.get("changes", []):
        if not isinstance(change, Mapping):
            continue
        operation = str(change.get("operation", ""))
        target = str(change.get("target_name", ""))
        if "lemma" in operation and target in frozen_lemmas:
            forbidden.append(target)
    return sorted(set(forbidden))


def _fact_signature_violations(
    patch: Mapping[str, Any],
    protocol_ir: Mapping[str, Any],
    tamarin_plan: Mapping[str, Any],
) -> list[dict[str, Any]]:
    action_arities = {
        str(item.get("name")): int(item.get("arity"))
        for item in protocol_ir.get("action_facts", [])
        if isinstance(item, Mapping)
        and isinstance(item.get("name"), str)
        and isinstance(item.get("arity"), int)
    }
    state_arities = {
        str(item.get("name")): int(item.get("arity"))
        for item in protocol_ir.get("state_facts", [])
        if isinstance(item, Mapping)
        and isinstance(item.get("name"), str)
        and isinstance(item.get("arity"), int)
    }
    planned_actions = {
        str(item.get("name")): {
            str(action) for action in item.get("emits_actions", []) if isinstance(action, str)
        }
        for item in tamarin_plan.get("rules", [])
        if isinstance(item, Mapping) and isinstance(item.get("name"), str)
    }
    violations: list[dict[str, Any]] = []
    for change_index, change in enumerate(patch.get("changes", [])):
        if not isinstance(change, Mapping):
            continue
        unit = change.get("unit_ast")
        if not isinstance(unit, Mapping):
            continue
        if unit.get("kind") == "rule":
            observed_actions: set[str] = set()
            for field in ("premises", "actions", "conclusions"):
                rows = unit.get(field, [])
                if not isinstance(rows, list):
                    continue
                for fact_index, fact in enumerate(rows):
                    if not isinstance(fact, Mapping):
                        continue
                    name = str(fact.get("name", ""))
                    arguments = fact.get("arguments", [])
                    arity = len(arguments) if isinstance(arguments, list) else -1
                    expected = action_arities.get(name) if field == "actions" else state_arities.get(name)
                    if field == "actions":
                        observed_actions.add(name)
                        if name not in action_arities or arity != action_arities[name]:
                            violations.append(
                                {
                                    "code": "search.patch.action_signature",
                                    "message": "patch changes or invents an action fact signature",
                                    "facts": {"name": name, "observed_arity": arity, "expected_arity": action_arities.get(name), "change_index": change_index, "fact_index": fact_index},
                                }
                            )
                    elif name not in {"Fr", "In", "Out"} and (
                        name not in state_arities or arity != expected
                    ):
                        violations.append(
                            {
                                "code": "search.patch.state_signature",
                                "message": "patch changes or invents a state fact signature",
                                "facts": {"name": name, "observed_arity": arity, "expected_arity": expected, "change_index": change_index, "fact_index": fact_index},
                            }
                        )
            rule_name = str(unit.get("name", ""))
            required_actions = planned_actions.get(rule_name, set())
            missing = sorted(required_actions - observed_actions)
            if missing:
                violations.append(
                    {
                        "code": "search.patch.honest_action_removed",
                        "message": "replacement removes action facts required by the frozen plan",
                        "facts": {"rule": rule_name, "missing_actions": missing},
                    }
                )
    return violations


def patch_invariant_report(
    patch: Mapping[str, Any],
    *,
    protocol_ir: Mapping[str, Any],
    tamarin_plan: Mapping[str, Any],
    protocol_ir_sha256: str,
    tamarin_plan_sha256: str,
    frozen_lemmas: Sequence[str],
) -> dict[str, Any]:
    violations: list[dict[str, Any]] = []
    if _canonical_hash(protocol_ir) != protocol_ir_sha256:
        violations.append({"code": "search.protocol_ir_hash", "message": "Protocol IR hash changed"})
    if _canonical_hash(tamarin_plan) != tamarin_plan_sha256:
        violations.append({"code": "search.tamarin_plan_hash", "message": "Tamarin Plan hash changed"})
    supplied_ir = patch.get("protocol_ir_sha256")
    if supplied_ir is not None and supplied_ir != protocol_ir_sha256:
        violations.append({"code": "search.patch.protocol_ir_hash", "message": "patch attempted to rebind Protocol IR"})
    supplied_plan = patch.get("tamarin_plan_sha256")
    if supplied_plan is not None and supplied_plan != tamarin_plan_sha256:
        violations.append({"code": "search.patch.tamarin_plan_hash", "message": "patch attempted to rebind Tamarin Plan"})
    frozen_changes = _named_frozen_lemma_change(patch, set(frozen_lemmas))
    if frozen_changes:
        violations.append(
            {
                "code": "search.patch.frozen_lemma",
                "message": "patch modifies a frozen security lemma",
                "facts": {"lemmas": frozen_changes},
            }
        )
    violations.extend(_fact_signature_violations(patch, protocol_ir, tamarin_plan))
    return {"passed": not violations, "violations": violations}


class VerifierGuidedTestTimeSearch:
    """Deterministic beam controller around independent typed-patch proposals."""

    def __init__(
        self,
        *,
        proposer: PatchProposer,
        verifier: Verifier,
        static_checker: Checker,
        semantic_checker: Checker,
        store: VostSearchStore | None = None,
        verifier_fingerprint: str = "tamarin-unknown",
        trajectory_retriever: TrajectoryRetriever | None = None,
        budget: SearchBudget | None = None,
        repair_engine: ConstrainedRepairDecisionEngine | None = None,
        legacy_typed_patch_proposer: bool = False,
    ) -> None:
        self.proposer = proposer
        self.verifier = verifier
        self.static_checker = static_checker
        self.semantic_checker = semantic_checker
        self.store = store
        self.verifier_fingerprint = str(verifier_fingerprint)
        self.trajectory_retriever = trajectory_retriever
        self.budget = budget or SearchBudget()
        self.repair_engine = repair_engine or ConstrainedRepairDecisionEngine()
        self.legacy_typed_patch_proposer = bool(legacy_typed_patch_proposer)

    @staticmethod
    def _strategies(node: Mapping[str, Any], limit: int, frozen: bool) -> list[str]:
        strategies = list(REPAIR_STRATEGIES[:4])
        property_failure = any(
            "property" in str(code).lower() or "lemma" in str(code).lower()
            for code in node.get("failure_codes", [])
        )
        if not frozen and property_failure:
            strategies.insert(0, "property_mapping_repair")
        elif not frozen:
            strategies.append("property_mapping_repair")
        return strategies[:limit]

    @staticmethod
    def _node(
        *,
        node_id: str,
        parent_id: str | None,
        depth: int,
        protocol_ir_sha256: str,
        source: str,
        required_obligations: Sequence[str],
        static_report: Mapping[str, Any],
        verification_report: Mapping[str, Any],
        semantic_report: Mapping[str, Any],
        score: Sequence[int],
        no_progress_streak: int = 0,
        codegen_units: Sequence[Mapping[str, Any]] = (),
        property_ast: Mapping[str, Any] | None = None,
        variable_origin_analysis: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        status = obligation_status_from_report(
            verification_report, static_report=static_report
        )
        closed = _closed(status)
        required = set(required_obligations)
        open_required = sorted(required - closed)
        closed_required = sorted(required & closed)
        failure_codes: list[str] = []
        for report in (static_report, semantic_report):
            for item in report.get("violations", []):
                if isinstance(item, Mapping) and item.get("code"):
                    failure_codes.append(str(item["code"]))
        for obligation, details in status.items():
            if isinstance(details, Mapping) and details.get("status") != "closed":
                failure_codes.append(
                    f"verifier.{obligation}.{details.get('observed', 'unknown')}"
                )
        vf = _verification_facts(verification_report)
        terminal = bool(
            not open_required
            and static_report.get("passed")
            and semantic_report.get("passed")
            and vf["adverse"] == 0
            and vf["timeouts"] == 0
        )
        return {
            "node_id": node_id,
            "parent_id": parent_id,
            "depth": depth,
            "protocol_ir_sha256": protocol_ir_sha256,
            "source_sha256": source_sha256(source),
            "source": source,
            "open_obligations": open_required,
            "closed_obligations": closed_required,
            "failure_codes": list(dict.fromkeys(failure_codes)),
            "static_report": dict(static_report),
            "verification_report": dict(verification_report),
            "semantic_report": dict(semantic_report),
            "obligation_status": status,
            "score": list(score),
            "terminal": terminal,
            "no_progress_streak": no_progress_streak,
            "codegen_units": [dict(item) for item in codegen_units],
            "property_ast": dict(property_ast or {}),
            "variable_origin_analysis": dict(variable_origin_analysis or {}),
        }

    @staticmethod
    def _patched_codegen_units(
        units: Sequence[Mapping[str, Any]], patch: Mapping[str, Any]
    ) -> list[dict[str, Any]]:
        result = [dict(item) for item in units]
        for change in patch.get("changes", []):
            if not isinstance(change, Mapping) or not isinstance(change.get("unit_ast"), Mapping):
                continue
            operation = str(change.get("operation", ""))
            kind = "lemma" if "lemma" in operation else "rule"
            target = str(change.get("target_name", ""))
            replacement = dict(change["unit_ast"])
            replaced = False
            for index, unit in enumerate(result):
                unit_kind = "lemma" if unit.get("kind") == "source_lemma" else unit.get("kind")
                if unit_kind == kind and unit.get("name") == target:
                    result[index] = replacement
                    replaced = True
                    break
            if not replaced and operation.startswith("insert_"):
                result.append(replacement)
        return result

    def _verify(
        self,
        source: str,
        *,
        counters: dict[str, int],
        calls: list[dict[str, Any]],
    ) -> tuple[dict[str, Any] | None, bool, str | None]:
        digest = source_sha256(source)
        if self.store:
            cached = self.store.get_cached_verification(
                source_sha256=digest,
                verifier_key=self.verifier_fingerprint,
                successful_only=False,
            )
            if cached is not None:
                counters["cache_hits"] += 1
                calls.append(
                    {
                        "source_sha256": digest,
                        "verifier_fingerprint": self.verifier_fingerprint,
                        "cache_hit": True,
                        "report": dict(cached),
                    }
                )
                return dict(cached), True, None
        if counters["tamarin_calls"] >= self.budget.max_tamarin_calls:
            return None, False, "max_tamarin_calls"
        counters["tamarin_calls"] += 1
        started = time.monotonic()
        try:
            parameters = inspect.signature(self.verifier).parameters
            accepts_timeout = "timeout_seconds" in parameters or any(
                parameter.kind == inspect.Parameter.VAR_KEYWORD
                for parameter in parameters.values()
            )
            report = dict(
                self.verifier(source, timeout_seconds=self.budget.per_tamarin_timeout)
                if accepts_timeout
                else self.verifier(source)
            )
        except Exception as exc:  # verifier failure is evidence of failure, never success
            report = {
                "return_code": 2,
                "message": f"{type(exc).__name__}: {exc}",
                "results": [],
                "stderr": str(exc),
            }
        elapsed = time.monotonic() - started
        report.setdefault("wall_seconds", elapsed)
        if self.store:
            self.store.put_cached_verification(
                source_sha256=digest,
                verifier_key=self.verifier_fingerprint,
                report=report,
            )
        calls.append(
            {
                "source_sha256": digest,
                "verifier_fingerprint": self.verifier_fingerprint,
                "cache_hit": False,
                "report": report,
            }
        )
        return report, False, None

    def run(
        self,
        *,
        workflow_id: str,
        protocol_ir: Mapping[str, Any],
        tamarin_plan: Mapping[str, Any],
        initial_source: str,
        required_obligations: Sequence[str],
        frozen_lemmas: Sequence[str] = (),
        initial_machine_diagnostics: Mapping[str, Any] | None = None,
        initial_codegen_units: Sequence[Mapping[str, Any]] = (),
        property_ast: Mapping[str, Any] | None = None,
        initial_model_calls: int = 0,
        initial_wall_seconds: float = 0.0,
    ) -> dict[str, Any]:
        started = time.monotonic() - max(0.0, float(initial_wall_seconds))
        ir_hash = _canonical_hash(protocol_ir)
        plan_hash = _canonical_hash(tamarin_plan)
        required = list(dict.fromkeys(str(item) for item in required_obligations))
        frozen = set(str(item) for item in frozen_lemmas)
        counters = {
            "model_calls": max(0, int(initial_model_calls)),
            "tamarin_calls": 0,
            "cache_hits": 0,
            "total_tokens": 0,
        }
        rejected: list[dict[str, Any]] = []
        verifier_calls: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        attempts: list[dict[str, Any]] = []
        seen_states: dict[str, str] = {}
        signatures_by_parent: dict[str, set[str]] = {}
        decisions_by_parent: dict[str, set[str]] = {}

        if self.store:
            self.store.register_workflow(
                workflow_id,
                protocol_ir_sha256=ir_hash,
                required_obligations=required,
            )
        root_static = dict(self.static_checker(initial_source))
        root_semantic = dict(self.semantic_checker(initial_source))
        initial_failure_normalization = self.repair_engine.normalizer.normalize(
            [], initial_machine_diagnostics or {}
        )
        if initial_failure_normalization["classification"] == "upstream_regeneration_required":
            root_verification = {
                "return_code": 2,
                "message": "verification skipped: frozen upstream artifact requires regeneration",
                "results": [],
                "skipped": True,
                "reason_codes": initial_failure_normalization["upstream_codes"],
            }
            exhausted = None
        else:
            root_verification, _, exhausted = self._verify(
                initial_source, counters=counters, calls=verifier_calls
            )
        if root_verification is None:
            root_verification = {"return_code": 2, "message": exhausted, "results": []}
        root_score = machine_candidate_score(
            parent_status={},
            child_status=obligation_status_from_report(root_verification, static_report=root_static),
            target_obligation=required[0] if required else "Tamarin_check",
            invariant_report={"passed": True},
            static_report=root_static,
            verification_report=root_verification,
            semantic_report=root_semantic,
            patch={"changes": []},
            parent_source=initial_source,
            child_source=initial_source,
        )
        root_id = _canonical_hash({"workflow_id": workflow_id, "root": source_sha256(initial_source)})[:24]
        root_origin_analysis = analyze_theory_variable_origins(
            [row for row in initial_codegen_units if isinstance(row, Mapping)],
            protocol_ir=protocol_ir, tamarin_plan=tamarin_plan,
        )
        root = self._node(
            node_id=root_id,
            parent_id=None,
            depth=0,
            protocol_ir_sha256=ir_hash,
            source=initial_source,
            required_obligations=required,
            static_report=root_static,
            verification_report=root_verification,
            semantic_report=root_semantic,
            score=root_score,
            codegen_units=initial_codegen_units,
            property_ast=property_ast,
            variable_origin_analysis=root_origin_analysis,
        )
        root_key = search_state_key(
            protocol_ir_sha256=ir_hash,
            source_sha256=root["source_sha256"],
            open_obligations=root["open_obligations"],
        )
        seen_states[root_key] = root_id
        nodes: dict[str, dict[str, Any]] = {root_id: root}
        if self.store:
            persisted, _ = self.store.upsert_node(
                workflow_id=workflow_id,
                proof_state=root,
                source=initial_source,
                obligation_status=root["obligation_status"],
                selected=True,
            )
            root["node_id"] = persisted
            root_id = persisted
            nodes = {root_id: root}
            seen_states[root_key] = root_id

        beam = [root]
        best = root
        terminal_reason = "verified" if root["terminal"] else "search_exhausted"
        stop = bool(root["terminal"])

        while not stop:
            elapsed = time.monotonic() - started
            if elapsed >= self.budget.max_wall_seconds:
                terminal_reason = "max_wall_seconds"
                break
            expandable = [
                node
                for node in beam
                if not node["terminal"]
                and int(node["depth"]) < self.budget.max_depth
                and int(node.get("no_progress_streak", 0)) < 2
                and node.get("open_obligations")
            ]
            if not expandable:
                terminal_reason = (
                    "max_depth" if any(int(n["depth"]) >= self.budget.max_depth for n in beam)
                    else "no_expandable_nodes"
                )
                break
            proposals: list[
                tuple[dict[str, Any], str, Mapping[str, Any], Mapping[str, Any] | None]
            ] = []
            proposal_jobs: list[
                tuple[dict[str, Any], str, dict[str, Any], Mapping[str, Any] | None]
            ] = []
            for parent in sorted(expandable, key=lambda item: item["node_id"]):
                if self.store and parent["node_id"] not in signatures_by_parent:
                    signatures_by_parent[parent["node_id"]] = set(
                        self.store.failed_patch_signatures(parent["node_id"])
                    )
                remaining = self.budget.max_model_calls - counters["model_calls"]
                if remaining <= 0 and self.legacy_typed_patch_proposer:
                    terminal_reason = "max_model_calls"
                    stop = True
                    break
                strategies = self._strategies(
                    parent,
                    self.budget.candidates_per_node if not self.legacy_typed_patch_proposer else min(self.budget.candidates_per_node, remaining),
                    bool(frozen),
                )
                target = str(parent["open_obligations"][0])
                trajectory_context: Sequence[Mapping[str, Any]] = ()
                if "retrieved_verified_repair" in strategies and self.trajectory_retriever:
                    trajectory_context = self.trajectory_retriever(
                        {
                            "target_obligation": target,
                            "failure_codes": parent["failure_codes"],
                            "proof_state": parent,
                        }
                    )
                for strategy in strategies:
                    remaining_wall = max(
                        1.0,
                        self.budget.max_wall_seconds - (time.monotonic() - started),
                    )
                    diagnostics = (
                        parent["verification_report"]
                        if parent["depth"]
                        else dict(initial_machine_diagnostics or parent["verification_report"])
                    )
                    request: dict[str, Any] = {
                        "schema_version": "1.0",
                        "strategy": strategy,
                        "protocol_ir": dict(protocol_ir),
                        "protocol_ir_sha256": ir_hash,
                        "tamarin_plan": dict(tamarin_plan),
                        "tamarin_plan_sha256": plan_hash,
                        "parent_source_sha256": parent["source_sha256"],
                        "proof_state": {
                            key: value for key, value in parent.items() if key != "source"
                        },
                        "failure_codes": parent["failure_codes"],
                        "target_obligation": target,
                        "machine_diagnostics": diagnostics,
                        "frozen_lemmas": sorted(frozen),
                        "verified_trajectory_context": list(trajectory_context)
                        if strategy == "retrieved_verified_repair"
                        else [],
                        "remaining_wall_seconds": remaining_wall,
                    }
                    prepared: Mapping[str, Any] | None = None
                    if self.legacy_typed_patch_proposer:
                        request.update(
                            {
                                "task": "propose_one_typed_ast_patch",
                                "parent_source": parent["source"],
                                "output_contract": {
                                    "schema_version": "2.0",
                                    "one_patch_only": True,
                                    "source_text_forbidden": True,
                                    "changes": "1..4 typed unit_ast changes",
                                },
                            }
                        )
                    else:
                        prepared = self.repair_engine.prepare(
                            parent_node={**parent, "target_obligation": target},
                            protocol_ir=protocol_ir,
                            tamarin_plan=tamarin_plan,
                            property_ast=parent.get("property_ast") or property_ast,
                            machine_diagnostics=diagnostics,
                            target_obligation=target,
                            frozen_lemmas=sorted(frozen),
                            strategy=strategy,
                        )
                        request.update(
                            {
                                "task": "select_one_constrained_repair_decision",
                                "available_templates": [
                                    {
                                        **dict(row),
                                        "options": [
                                            {key: value for key, value in option.items() if key != "unit_ast"}
                                            for option in row.get("options", [])
                                        ],
                                    }
                                    for row in prepared.get("available_templates", [])
                                ],
                                "decision_schema": prepared["decision_schema"],
                                "output_contract": {
                                    "model_output": "repair decision JSON only",
                                    "typed_patch_forbidden": True,
                                    "source_text_forbidden": True,
                                },
                            }
                        )
                        automatic = prepared.get("automatic_decision")
                        if isinstance(automatic, Mapping):
                            proposals.append((parent, strategy, dict(automatic), prepared))
                            continue
                        if counters["model_calls"] >= self.budget.max_model_calls:
                            terminal_reason = "max_model_calls"
                            continue
                    proposal_jobs.append((parent, strategy, request, prepared))
                    counters["model_calls"] += 1
            if stop:
                break
            with ThreadPoolExecutor(max_workers=max(1, min(len(proposal_jobs), 8))) as pool:
                future_map = {
                    pool.submit(self.proposer, request): (parent, strategy, request, prepared)
                    for parent, strategy, request, prepared in proposal_jobs
                }
                for future in as_completed(future_map):
                    parent, strategy, request, prepared = future_map[future]
                    try:
                        response = future.result()
                    except Exception as exc:
                        rejected.append(
                            {
                                "parent_id": parent["node_id"],
                                "strategy": strategy,
                                "reason_codes": ["search.proposer_error"],
                                "message": f"{type(exc).__name__}: {exc}",
                            }
                        )
                        continue
                    usage = response.get("_usage") if isinstance(response, Mapping) else None
                    if isinstance(usage, Mapping) and isinstance(usage.get("total_tokens"), int):
                        counters["total_tokens"] += int(usage["total_tokens"])
                    if self.legacy_typed_patch_proposer:
                        raw_payload = response.get("typed_patch") if isinstance(response, Mapping) else None
                    else:
                        raw_payload = response.get("repair_decision") if isinstance(response, Mapping) else None
                    payload = raw_payload if isinstance(raw_payload, Mapping) else response
                    proposals.append((parent, strategy, payload, prepared))
            proposals.sort(key=lambda item: (item[0]["node_id"], REPAIR_STRATEGIES.index(item[1])))

            children: list[dict[str, Any]] = []
            for parent, strategy, proposal, prepared in proposals:
                if time.monotonic() - started >= self.budget.max_wall_seconds:
                    terminal_reason = "max_wall_seconds"
                    stop = True
                    break
                if not isinstance(proposal, Mapping):
                    rejected.append({"parent_id": parent["node_id"], "strategy": strategy, "reason_codes": ["vost.patch.object"]})
                    continue
                repair_audit: dict[str, Any]
                if self.legacy_typed_patch_proposer:
                    patch = proposal
                    repair_audit = {
                        "schema_version": "1.0",
                        "repair_mode": "legacy_typed_patch",
                        "decision": None,
                        "template_id": None,
                    }
                else:
                    assert prepared is not None
                    validation = self.repair_engine.validate_decision(proposal, prepared)
                    repair_audit = {
                        "schema_version": "1.0",
                        "repair_mode": "constrained_template",
                        "failure_normalization": prepared.get("failure_normalization", {}),
                        "origin_analysis": prepared.get("origin_analysis", {}),
                        "eligible_template_ids": [
                            row.get("template", {}).get("template_id")
                            for row in prepared.get("available_templates", [])
                        ],
                        "template_preconditions": [
                            {
                                "template_id": row.get("template", {}).get("template_id"),
                                "failure_code_matches": row.get("failure_code_matches", []),
                                "machine_option_ids": [
                                    option.get("option_id") for option in row.get("options", [])
                                ],
                            }
                            for row in prepared.get("available_templates", [])
                        ],
                        "decision": dict(proposal),
                        "decision_signature": validation.get("decision_signature"),
                        "slot_validation": validation,
                    }
                    if not validation["passed"]:
                        event = {
                            "parent_id": parent["node_id"], "strategy": strategy,
                            "repair_audit": repair_audit,
                            "reason_codes": [str(row["code"]) for row in validation["violations"]],
                            "outcome": "rejected",
                        }
                        rejected.append(event)
                        attempts.append(event)
                        continue
                    decision_signature = str(validation["decision_signature"])
                    parent_decisions = decisions_by_parent.setdefault(parent["node_id"], set())
                    if decision_signature in parent_decisions:
                        event = {
                            "parent_id": parent["node_id"], "strategy": strategy,
                            "repair_audit": repair_audit,
                            "reason_codes": ["search.duplicate_decision_signature"],
                            "outcome": "rejected",
                        }
                        rejected.append(event)
                        attempts.append(event)
                        continue
                    parent_decisions.add(decision_signature)
                    if proposal.get("decision") != "apply_template":
                        reason_codes = [str(code) for code in proposal.get("reason_codes", [])]
                        event = {
                            "parent_id": parent["node_id"], "strategy": strategy,
                            "repair_audit": repair_audit,
                            "reason_codes": reason_codes or ["repair.source.ambiguous"],
                            "outcome": str(proposal.get("decision")),
                        }
                        rejected.append(event)
                        attempts.append(event)
                        continue
                    try:
                        patch = self.repair_engine.compile_repair_decision(
                            proposal, prepared, {**parent, "target_obligation": parent["open_obligations"][0]},
                            protocol_ir, tamarin_plan, parent.get("property_ast") or property_ast,
                            parent["verification_report"],
                        )
                    except Exception as exc:
                        event = {
                            "parent_id": parent["node_id"], "strategy": strategy,
                            "repair_audit": repair_audit,
                            "reason_codes": ["repair.compile.failed"], "message": str(exc),
                            "outcome": "rejected",
                        }
                        rejected.append(event)
                        attempts.append(event)
                        continue
                    diff_report = self.repair_engine.diff_invariant_report(
                        decision=proposal, patch=patch, parent_node=parent,
                        protocol_ir=protocol_ir, tamarin_plan=tamarin_plan,
                        frozen_lemmas=sorted(frozen),
                    )
                    repair_audit.update(
                        {
                            "template_id": proposal.get("template_id"),
                            "compiled_patch": dict(patch),
                            "compiled_patch_signature": patch_signature(patch),
                            "diff_invariant_report": diff_report,
                        }
                    )
                    if not diff_report["passed"]:
                        event = {
                            "parent_id": parent["node_id"], "strategy": strategy,
                            "repair_audit": repair_audit,
                            "reason_codes": [str(row["code"]) for row in diff_report["violations"]],
                            "outcome": "rejected",
                        }
                        rejected.append(event)
                        attempts.append(event)
                        continue
                signature = patch_signature(patch)
                parent_signatures = signatures_by_parent.setdefault(parent["node_id"], set())
                if signature in parent_signatures:
                    rejected.append({"parent_id": parent["node_id"], "strategy": strategy, "patch_signature": signature, "reason_codes": ["search.duplicate_patch_signature"]})
                    continue
                parent_signatures.add(signature)
                if patch.get("schema_version") != "2.0":
                    event = {
                        "parent_id": parent["node_id"],
                        "strategy": strategy,
                        "patch_signature": signature,
                        "typed_patch": dict(patch),
                        "reason_codes": ["search.patch.schema_2_required"],
                        "repair_audit": repair_audit,
                    }
                    rejected.append(event)
                    attempts.append({**event, "outcome": "rejected"})
                    continue
                typed_report = validate_typed_patch(
                    patch,
                    base_source=parent["source"],
                    allowed_obligations=parent["open_obligations"],
                )
                invariant_report = patch_invariant_report(
                    patch,
                    protocol_ir=protocol_ir,
                    tamarin_plan=tamarin_plan,
                    protocol_ir_sha256=ir_hash,
                    tamarin_plan_sha256=plan_hash,
                    frozen_lemmas=frozen,
                )
                reject_codes = [
                    str(item.get("code"))
                    for report in (typed_report, invariant_report)
                    for item in report.get("violations", [])
                    if isinstance(item, Mapping)
                ]
                if reject_codes:
                    repair_audit["typed_patch_validation"] = typed_report
                    repair_audit["legacy_invariant_report"] = invariant_report
                    event = {"parent_id": parent["node_id"], "strategy": strategy, "patch_signature": signature, "typed_patch": dict(patch), "reason_codes": reject_codes, "repair_audit": repair_audit}
                    rejected.append(event)
                    attempts.append({**event, "outcome": "rejected"})
                    continue
                try:
                    child_source = apply_typed_patch(parent["source"], patch)
                except Exception as exc:
                    event = {"parent_id": parent["node_id"], "strategy": strategy, "patch_signature": signature, "typed_patch": dict(patch), "reason_codes": ["search.patch_apply"], "message": str(exc), "repair_audit": repair_audit}
                    rejected.append(event)
                    attempts.append({**event, "outcome": "rejected"})
                    continue
                static_report = dict(self.static_checker(child_source))
                semantic_report = dict(self.semantic_checker(child_source))
                repair_audit["static_gate_report"] = static_report
                repair_audit["semantic_gate_report"] = semantic_report
                if not static_report.get("passed") or not semantic_report.get("passed"):
                    reason_codes = [
                        str(item.get("code", "search.static_gate"))
                        for report in (static_report, semantic_report)
                        for item in report.get("violations", [])
                        if isinstance(item, Mapping)
                    ] or ["search.static_gate"]
                    event = {"parent_id": parent["node_id"], "strategy": strategy, "patch_signature": signature, "typed_patch": dict(patch), "reason_codes": reason_codes, "repair_audit": repair_audit}
                    rejected.append(event)
                    attempts.append({**event, "outcome": "rejected"})
                    continue
                # Reconstruct the machine-readable units and prove the variable-origin
                # invariants before spending a Tamarin call.  This gate deliberately
                # precedes _verify: a repair is not allowed to hide a fresh/state/input
                # regression behind a successful external prover result.
                child_codegen_units = self._patched_codegen_units(parent.get("codegen_units", []), patch)
                child_origin_analysis = analyze_theory_variable_origins(
                    child_codegen_units, protocol_ir=protocol_ir, tamarin_plan=tamarin_plan,
                )
                repair_audit["post_repair_origin_analysis"] = child_origin_analysis
                before_origin_codes = set(
                    parent.get("variable_origin_analysis", {}).get("failure_codes", [])
                )
                after_origin_codes = set(child_origin_analysis.get("failure_codes", []))
                new_origin_failures = sorted(after_origin_codes - before_origin_codes)
                audit_decision = repair_audit.get("decision")
                targeted_origin_codes = {
                    str(code) for code in (
                        audit_decision.get("reason_codes", [])
                        if isinstance(audit_decision, Mapping) else []
                    )
                    if str(code).startswith("source.")
                }
                unresolved_targeted = sorted(targeted_origin_codes & after_origin_codes)
                if new_origin_failures or unresolved_targeted:
                    reason_codes = new_origin_failures or unresolved_targeted
                    event = {
                        "parent_id": parent["node_id"], "strategy": strategy,
                        "patch_signature": signature, "typed_patch": dict(patch),
                        "repair_audit": repair_audit,
                        "reason_codes": reason_codes or ["source.variable.unbound"],
                        "outcome": "rejected",
                    }
                    rejected.append(event)
                    attempts.append(event)
                    continue
                verification, cache_hit, exhausted = self._verify(
                    child_source, counters=counters, calls=verifier_calls
                )
                if verification is None:
                    terminal_reason = exhausted or "max_tamarin_calls"
                    stop = True
                    break
                repair_audit["verifier_result"] = dict(verification)
                child_status = obligation_status_from_report(
                    verification, static_report=static_report
                )
                score = machine_candidate_score(
                    parent_status=parent["obligation_status"],
                    child_status=child_status,
                    target_obligation=str(patch["target_obligation"]),
                    invariant_report=invariant_report,
                    static_report=static_report,
                    verification_report=verification,
                    semantic_report=semantic_report,
                    patch=patch,
                    parent_source=parent["source"],
                    child_source=child_source,
                )
                parent_closed = _closed(parent["obligation_status"])
                child_closed = _closed(child_status)
                regressions = sorted(parent_closed - child_closed)
                newly_closed = sorted(child_closed - parent_closed)
                parse_parent = _stage_outcome(parent["verification_report"], "parse", "syntax", "syntax_wellformed")
                parse_child = _stage_outcome(verification, "parse", "syntax", "syntax_wellformed")
                well_parent = _stage_outcome(parent["verification_report"], "wellformed", "wellformedness", "syntax_wellformed")
                well_child = _stage_outcome(verification, "wellformed", "wellformedness", "syntax_wellformed")
                strictly_worse = (
                    (parse_parent == "passed" and parse_child != "passed")
                    or (well_parent == "passed" and well_child != "passed")
                )
                prune_codes: list[str] = []
                if regressions:
                    prune_codes.append("search.obligation_regression")
                if strictly_worse and not newly_closed:
                    prune_codes.append("search.verifier_stage_regression")
                streak = 0 if newly_closed else int(parent.get("no_progress_streak", 0)) + 1
                if streak >= 2:
                    prune_codes.append("search.two_levels_no_progress")
                provisional_id = _canonical_hash({"workflow_id": workflow_id, "parent": parent["node_id"], "patch": signature, "source": source_sha256(child_source)})[:24]
                child = self._node(
                    node_id=provisional_id,
                    parent_id=parent["node_id"],
                    depth=int(parent["depth"]) + 1,
                    protocol_ir_sha256=ir_hash,
                    source=child_source,
                    required_obligations=required,
                    static_report=static_report,
                    verification_report=verification,
                    semantic_report=semantic_report,
                    score=score,
                    no_progress_streak=streak,
                    codegen_units=child_codegen_units,
                    property_ast=parent.get("property_ast") or property_ast,
                    variable_origin_analysis=child_origin_analysis,
                )
                key = search_state_key(protocol_ir_sha256=ir_hash, source_sha256=child["source_sha256"], open_obligations=child["open_obligations"])
                merged_id = seen_states.get(key)
                if merged_id:
                    prune_codes.append("search.transposition_merged")
                outcome = "regressed" if regressions else ("improved" if newly_closed else "no_progress")
                repair_audit["outcome"] = outcome
                attempt = {
                    "parent_id": parent["node_id"],
                    "child_id": merged_id or provisional_id,
                    "strategy": strategy,
                    "target_obligation": patch["target_obligation"],
                    "patch_signature": signature,
                    "typed_patch": dict(patch),
                    "score": list(score),
                    "cache_hit": cache_hit,
                    "closed_delta": len(newly_closed),
                    "regression_count": len(regressions),
                    "reason_codes": prune_codes,
                    "outcome": outcome,
                    "parent_state": {key: value for key, value in parent.items() if key != "source"},
                    "protocol_ir": dict(protocol_ir),
                    "tamarin_plan": dict(tamarin_plan),
                    "parent_ast_or_source": {"source": parent["source"]},
                    "machine_diagnostics": dict(parent["verification_report"]),
                    "repair_audit": repair_audit,
                }
                if merged_id:
                    edge = {
                        "parent_id": parent["node_id"],
                        "child_id": merged_id,
                        "typed_patch": dict(patch),
                        "patch_signature": signature,
                        "strategy": strategy,
                        "outcome": "transposition_merged",
                        "score": list(score),
                        "repair_audit": repair_audit,
                    }
                    edges.append(edge)
                    if self.store:
                        self.store.add_edge(
                            workflow_id=workflow_id,
                            parent_id=parent["node_id"],
                            child_id=merged_id,
                            patch=patch,
                            patch_signature=signature,
                            target_obligation=str(patch["target_obligation"]),
                            outcome="transposition_merged",
                            repair_audit=repair_audit,
                        )
                    attempt["outcome"] = "transposition_merged"
                    attempt["merged_into"] = merged_id
                    attempts.append(attempt)
                    continue
                attempts.append(attempt)
                if prune_codes:
                    rejected.append(attempt)
                    continue
                seen_states[key] = provisional_id
                if self.store:
                    persisted, merged = self.store.upsert_node(
                        workflow_id=workflow_id,
                        proof_state=child,
                        source=child_source,
                        obligation_status=child_status,
                    )
                    child["node_id"] = persisted
                    seen_states[key] = persisted
                    self.store.add_edge(
                        workflow_id=workflow_id,
                        parent_id=parent["node_id"],
                        child_id=persisted,
                        patch=patch,
                        patch_signature=signature,
                        target_obligation=str(patch["target_obligation"]),
                        outcome=outcome,
                        repair_audit=repair_audit,
                    )
                    self.store.record_trajectory(
                        workflow_id=workflow_id,
                        parent_node_id=parent["node_id"],
                        child_node_id=persisted,
                        patch=patch,
                        patch_signature=signature,
                        failure_codes=parent["failure_codes"],
                        before_status=parent["obligation_status"],
                        after_status=child_status,
                        after_source=child_source,
                        repair_audit=repair_audit,
                    )
                edge = {"parent_id": parent["node_id"], "child_id": child["node_id"], "typed_patch": dict(patch), "patch_signature": signature, "strategy": strategy, "outcome": outcome, "score": list(score), "repair_audit": repair_audit}
                edges.append(edge)
                nodes[child["node_id"]] = child
                children.append(child)
                attempt["child_id"] = child["node_id"]
                attempt["verified_success"] = bool(child["terminal"])
                if tuple(child["score"]) > tuple(best["score"]):
                    best = child
                if child["terminal"]:
                    best = child
                    terminal_reason = "verified"
                    stop = True
                    break
            if stop:
                break
            if not children:
                if counters["model_calls"] >= self.budget.max_model_calls:
                    terminal_reason = "max_model_calls"
                elif terminal_reason not in {"max_model_calls", "max_tamarin_calls", "max_wall_seconds"}:
                    terminal_reason = "no_valid_children"
                break
            children.sort(key=lambda item: (tuple(item["score"]), item["source_sha256"]), reverse=True)
            beam = children[: self.budget.beam_width]
            best = max([best, *beam], key=lambda item: (tuple(item["score"]), item["source_sha256"]))
            if counters["model_calls"] >= self.budget.max_model_calls:
                terminal_reason = "max_model_calls"
                break

        if self.store:
            self.store.mark_selected(workflow_id, best["node_id"])
        elapsed = time.monotonic() - started
        verified_success = bool(best["terminal"] and not best["open_obligations"])
        consumed = {
            **counters,
            "wall_seconds": elapsed,
            "max_depth_reached": max(int(node["depth"]) for node in nodes.values()),
        }
        result = {
            "schema_version": "1.0",
            "algorithm": "verifier_guided_beam_search",
            "repair_mode": "legacy_typed_patch" if self.legacy_typed_patch_proposer else "failure_code_guided_constrained_templates",
            "workflow_id": workflow_id,
            "budget": asdict(self.budget),
            "consumed_budget": consumed,
            "terminal_reason": terminal_reason,
            "verified_success": verified_success,
            "best_candidate": best,
            "open_obligations": best["open_obligations"],
            "closed_obligations": best["closed_obligations"],
            "search_dag": {
                "nodes": list(nodes.values()),
                "edges": edges,
                "patch_rejections": rejected,
                "verifier_calls": verifier_calls,
                "verifier_fingerprint": self.verifier_fingerprint,
            },
            "attempts": attempts,
            "selection_reason": {
                "policy": "machine_lexicographic_score",
                "score": best["score"],
                "node_id": best["node_id"],
            },
            "pass_at_1": bool(root["terminal"]),
            "candidate_outcomes": [
                {
                    "parent_id": item.get("parent_id"),
                    "child_id": item.get("child_id"),
                    "patch_signature": item.get("patch_signature"),
                    "verified_success": bool(item.get("verified_success")),
                    "score": item.get("score", []),
                }
                for item in attempts
                if item.get("child_id") and item.get("outcome") != "rejected"
            ],
        }
        if self.store:
            self.store.record_search_result(workflow_id, result)
            result["search_dag"]["persistent_snapshot"] = self.store.snapshot(workflow_id)
            result["training_data"] = self.store.export_training_data(workflow_id)
        else:
            result["training_data"] = export_training_data(attempts)
        return result


def export_training_data(attempts: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Export SFT rows and same-parent machine-labelled ranking pairs."""

    eligible = [
        dict(item)
        for item in attempts
        if isinstance(item.get("typed_patch"), Mapping)
        and item.get("outcome") in {"improved", "no_progress", "regressed"}
    ]
    sft = [
        {
            "input": {
                "protocol_ir": item.get("protocol_ir", {}),
                "tamarin_plan": item.get("tamarin_plan", {}),
                "parent_ast_or_source": item.get("parent_ast_or_source", {}),
                "parent_state": item.get("parent_state", {}),
                "failure_codes": item.get("parent_state", {}).get("failure_codes", []),
                "target_obligation": item.get("target_obligation"),
                "machine_diagnostics": item.get("machine_diagnostics", {}),
            },
            "output": (
                {"repair_decision": item.get("repair_audit", {}).get("decision")}
                if item.get("repair_audit", {}).get("repair_mode") == "constrained_template"
                else {"typed_patch": item["typed_patch"]}
            ),
            "label": {
                "outcome": item["outcome"],
                "closed_delta": int(item.get("closed_delta", 0)),
                "regression_count": int(item.get("regression_count", 0)),
            },
        }
        for item in eligible
    ]
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in eligible:
        grouped.setdefault(str(item.get("parent_id")), []).append(item)
    pairs: list[dict[str, Any]] = []
    for siblings in grouped.values():
        siblings.sort(key=lambda item: str(item.get("patch_signature")))
        for left_index, left in enumerate(siblings):
            for right in siblings[left_index + 1 :]:
                score_left = tuple(left.get("score", []))
                score_right = tuple(right.get("score", []))
                if score_left == score_right:
                    continue
                preferred = "a" if score_left > score_right else "b"
                winner = left if preferred == "a" else right
                loser = right if preferred == "a" else left
                reasons: list[str] = []
                if int(winner.get("closed_delta", 0)) > int(loser.get("closed_delta", 0)):
                    reasons.append("more_obligations_closed")
                if int(winner.get("regression_count", 0)) < int(loser.get("regression_count", 0)):
                    reasons.append("no_regression")
                if winner.get("target_obligation") in winner.get("parent_state", {}).get("open_obligations", []):
                    if len(score_left) > 4 and (score_left if preferred == "a" else score_right)[4]:
                        reasons.append("target_closed")
                def candidate(row: Mapping[str, Any]) -> dict[str, Any]:
                    audit = row.get("repair_audit", {})
                    if isinstance(audit, Mapping) and audit.get("repair_mode") == "constrained_template":
                        return {"repair_decision": audit.get("decision")}
                    return {"typed_patch": row["typed_patch"]}

                pairs.append(
                    {
                        "state": left.get("parent_state", {}),
                        "candidate_a": candidate(left),
                        "candidate_b": candidate(right),
                        "preferred": preferred,
                        "reason_codes": reasons or ["machine_score"],
                        "score_a": list(score_left),
                        "score_b": list(score_right),
                    }
                )
    return {
        "patch_proposer_sft": sft,
        "repair_decision_sft": [
            row for row in sft if "repair_decision" in row.get("output", {})
        ],
        "value_ranking_pairs": pairs,
    }


__all__ = [
    "REPAIR_STRATEGIES",
    "SearchBudget",
    "VerifierGuidedTestTimeSearch",
    "export_training_data",
    "machine_candidate_score",
    "patch_invariant_report",
]
