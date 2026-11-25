"""Dynamic next-action constraints for direct Tamarin construction."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .direct_tamarin_actions import (
    DecisionStatus,
    DirectDecision,
    apply_direct_action,
    contract_covered,
    draft_diagnostics,
    ready_to_finish,
)
from .direct_tamarin_state import DirectTamarinState, validate_state_integrity
from .direct_tamarin_types import FactKind, RulePosition, canonical_sha256
from .stable_certificates import (
    StableCertificateCache, StableCertificateError, bind_stable_certificate,
    find_stable_certificates, legal_position, parse_bound_stable_certificate,
    stable_certificate_binding, static_good, verify_stable_certificate,
)
from sylph_tr.verification.lean_kernel_client import LeanKernelClient
from sylph_tr.verification.lean_kernel_client import LeanKernelError
from sylph_tr.compiler.producer_consumer_graph import analyze_producer_consumer
from sylph_tr.compiler.producer_consumer_graph import linear_premises_produced


def _require_real_certificate_authority(kernel, evidence, state, certificate) -> bool:
    """Production pruning cannot be authorized by a synthetic Boolean checker.

    Unit control-flow tests may explicitly replace this host seam. Neither a
    candidate certificate nor a public request can replace it in production.
    """
    import hashlib
    from sylph_tr.verification.lean_kernel_client import _lean_state, _lean_certificate, render_probe_source
    if not isinstance(kernel, LeanKernelClient) or not isinstance(evidence, dict):
        return False
    try:
        execution = evidence["execution"]
        identity = evidence["checker_identity"]
        declarations = (f"def probeState : PartialTheory := {_lean_state(state)}\n"
                        f"def probeCertificate : StableErrorCert := {_lean_certificate(state, certificate)}")
        expected = hashlib.sha256(render_probe_source(declarations, "verifyStableErrorCert probeState probeCertificate").encode("utf-8")).hexdigest()
        toolchain_version = identity["toolchain"].rsplit(":v", 1)[-1]
        return (evidence.get("status") == "checked" and evidence.get("value") is True
                and type(execution.get("kernel_process_calls")) is int and execution["kernel_process_calls"] >= 1
                and execution.get("status") == "checked" and execution.get("return_code") == 0
                and evidence.get("probe_sha256") == expected == execution.get("probe_sha256")
                and execution.get("lean_version") == toolchain_version
                and identity == kernel.checker_identity())
    except (KeyError, TypeError, ValueError, OSError, LeanKernelError):
        return False


@dataclass(frozen=True, slots=True)
class DynamicConstraints:
    state_sha256: str
    allowed_operations: tuple[str, ...]
    forbidden_operations: tuple[str, ...]
    allowed_fact_ids: dict[str, tuple[int, ...]]
    available_binders: tuple[dict[str, Any], ...]
    blocking_obligations: tuple[str, ...]
    provisional_diagnostics: tuple[dict[str, Any], ...]
    finish_ready: bool

    def to_data(self) -> dict[str, Any]:
        body = {
            "schema_version": "sylph-tr.dynamic-direct-constraints/1.0",
            "state_sha256": self.state_sha256,
            "allowed_operations": list(self.allowed_operations),
            "forbidden_operations": list(self.forbidden_operations),
            "allowed_fact_ids": {key: list(value) for key, value in sorted(self.allowed_fact_ids.items())},
            "available_binders": list(self.available_binders),
            "blocking_obligations": list(self.blocking_obligations),
            "provisional_diagnostics": list(self.provisional_diagnostics),
            "finish_ready": self.finish_ready,
        }
        return {**body, "constraints_sha256": canonical_sha256(body)}


def generate_dynamic_constraints(state: DirectTamarinState) -> DynamicConstraints:
    all_operations = (
        "DeclareFunction",
        "DeclareFact",
        "RequireAction",
        "OpenRule",
        "DeclareBinder",
        "AddPremise",
        "AddAction",
        "AddConclusion",
        "CloseObligation",
        "SealRule",
        "Finish",
    )
    certificates = find_stable_certificates(state)
    # Python witnesses are proposals. Only an independent checker may turn
    # them into a semantic pruning decision; schema generation has no authority.
    if state.completed:
        allowed: tuple[str, ...] = ()
    elif state.draft_rule is None:
        items = ["DeclareFunction", "DeclareFact", "RequireAction", "OpenRule"]
        if state.open_obligations:
            items.append("CloseObligation")
        if ready_to_finish(state):
            items.append("Finish")
        allowed = tuple(items)
    else:
        allowed = (
            "DeclareBinder",
            "AddPremise",
            "AddAction",
            "AddConclusion",
            "SealRule",
        )
    allowed_set = set(allowed)
    fact_ids: dict[str, tuple[int, ...]] = {}
    for operation, position in (
        ("AddPremise", RulePosition.PREMISE),
        ("AddAction", RulePosition.ACTION),
        ("AddConclusion", RulePosition.CONCLUSION),
    ):
        fact_ids[operation] = tuple(
            row.fact_id
            for row in state.fact_signatures
            if legal_position(row.kind, position)
            and not (
                position is RulePosition.ACTION
                and (row.kind is not FactKind.ORDINARY or row.persistent)
            )
        )
    binders = () if state.draft_rule is None else tuple(
        {"binder_id": row.binder_id, "name": row.name, "sort": row.sort.value}
        for row in state.draft_rule.binders
    )
    diagnostics = draft_diagnostics(state)
    missing_contract = () if contract_covered(state) else ("contract.required_actions",)
    resource_graph = analyze_producer_consumer(state)
    missing_producers = tuple(
        f"producer:fact:{fact_id}"
        for fact_id in resource_graph.missing_producer_fact_ids
    )
    blocking = tuple(sorted({
        *state.open_obligations,
        *missing_contract,
        *missing_producers,
        *(row.code for row in diagnostics),
        *(("stable-error-witness-unchecked",) if certificates else ()),
    }))
    return DynamicConstraints(
        state.state_sha256,
        allowed,
        tuple(operation for operation in all_operations if operation not in allowed_set),
        fact_ids,
        binders,
        blocking,
        tuple(row.to_data() for row in diagnostics),
        ready_to_finish(state),
    )


def check_with_constraints(
    state: DirectTamarinState, action: Any
) -> dict[str, Any]:
    decision: DirectDecision = apply_direct_action(state, action)
    constraints = generate_dynamic_constraints(decision.state)
    body = decision.to_data()
    body["constraints"] = constraints.to_data()
    body["branch_prunable"] = False
    body["decision_class"] = "stable_error_witness_unchecked" if decision.status is DecisionStatus.BRANCH_REJECTED else "local_action_check"
    return body


def direct_action_schema(state: DirectTamarinState) -> dict[str, Any]:
    """Compile current dynamic constraints into a closed JSON Schema.

    Dependent semantic checks such as occurrence arity remain authoritative in
    ``apply_direct_action``; this schema narrows the model output surface.
    """

    constraints = generate_dynamic_constraints(state)
    term_ref = {"$ref": "#/$defs/term"}
    parameter_schemas: dict[str, dict[str, Any]] = {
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
        "RequireAction": {
            "fact_id": {"enum": [row.fact_id for row in state.fact_signatures]},
            "arity": {"type": "integer", "minimum": 0, "maximum": 64},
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
        "CloseObligation": {
            "obligation_id": {"enum": list(state.open_obligations)},
        },
        "SealRule": {},
        "Finish": {},
    }
    for operation in ("AddPremise", "AddAction", "AddConclusion"):
        parameter_schemas[operation] = {
            "fact_id": {"enum": list(constraints.allowed_fact_ids[operation])},
            "arguments": {"type": "array", "items": term_ref, "maxItems": 64},
        }
    variants: list[dict[str, Any]] = []
    for operation in constraints.allowed_operations:
        properties = parameter_schemas[operation]
        variants.append({
            "type": "object",
            "additionalProperties": False,
            "required": ["schema_version", "kind", "parameters"],
            "properties": {
                "schema_version": {"const": "sylph-tr.direct-tamarin-action/1.0"},
                "kind": {"const": operation},
                "parameters": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": list(properties),
                    "properties": properties,
                },
            },
        })
    schema: dict[str, Any] = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:sylph-tr:direct-tamarin-action:dynamic",
        "oneOf": variants,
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
        "x-sylph-tr-state-sha256": state.state_sha256,
        "x-sylph-tr-constraints-sha256": constraints.to_data()["constraints_sha256"],
    }
    return {**schema, "x-sylph-tr-schema-sha256": canonical_sha256(schema)}


@dataclass(frozen=True, slots=True)
class ProofBackedConstraintEngine:
    """Fail-closed hard-boundary adapter backed by the Lean artifact."""

    kernel: LeanKernelClient
    certificate_cache: StableCertificateCache | None = None

    def check_candidate_states(self, states: Sequence[DirectTamarinState], *, contract_sha256: str,
                               branch_id: str, parent_branch_sha256: str | None = None,
                               cancelled=None, cached_certificates: Sequence[Mapping] = (), remaining_seconds=None) -> dict:
        """Check real committed prefixes before any semantic search pruning.

        Draft diagnostics remain open obligations. The theorem covers legal
        extensions preserving sealed fragments, not beam/ranking completeness,
        protocol security or source fidelity. Cached witness bytes never cache
        the checker's verdict and are revalidated on every use.
        """
        from sylph_tr.execution.budget import check_execution_deadline, ExecutionBudgetExceeded
        from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
        from .direct_tamarin_types import DirectTamarinError
        checks = []
        kernel_attempts = kernel_process_calls = 0
        report = {"schema_version": "sylph-tr.certificate-search-check/2.0", "disposition": "continue",
                  "branch_prunable": False, "checks": checks, "kernel_invocations": 0,
                  "kernel_check_attempts": 0, "kernel_process_calls": 0, "kernel_executions": [],
                  "proof_authority": "none" if isinstance(self.kernel, LeanKernelClient) else "none_test_double",
                  "claim": "Only checked stable errors exclude static completions preserving committed fragments; no beam completeness or protocol security claim"}
        try:
            if not isinstance(states, (list, tuple)) or not 1 <= len(states) <= 1024:
                raise StableCertificateError("prefix inventory must contain 1..1024 actual states")
            if not isinstance(cached_certificates, (list, tuple)) or len(cached_certificates) > 64:
                raise StableCertificateError("invalid cached certificate inventory")
            previous = None
            for item in states:
                if not isinstance(item, DirectTamarinState):
                    raise StableCertificateError("search checker requires actual DirectTamarinState objects")
                validate_state_integrity(item)
                if previous is not None and (item.parent_sha256 != previous.state_sha256 or item.revision != previous.revision + 1
                        or item.sealed_rules[:len(previous.sealed_rules)] != previous.sealed_rules
                        or item.functions[:len(previous.functions)] != previous.functions
                        or item.fact_signatures[:len(previous.fact_signatures)] != previous.fact_signatures
                        or item.required_actions[:len(previous.required_actions)] != previous.required_actions):
                    raise StableCertificateError("prefix lineage does not preserve its committed parent")
                previous = item
            stable_certificate_binding(states[0], contract_sha256=contract_sha256, branch_id=branch_id,
                parent_branch_sha256=parent_branch_sha256, checker_identity_sha256="0" * 64)
            state_hashes = {state.state_sha256 for state in states if isinstance(state, DirectTamarinState)}
            if any(not isinstance(row, dict) or not isinstance(row.get("binding"), dict)
                   or row["binding"].get("state_sha256") not in state_hashes for row in cached_certificates):
                raise StableCertificateError("cached certificate belongs to another state/branch")
            used_cached = set()
            for state in states:
                check_execution_deadline()
                if cancelled is not None and cancelled():
                    raise TaskCancelledError("certificate search cancelled")
                if not isinstance(state, DirectTamarinState):
                    raise StableCertificateError("search checker requires actual DirectTamarinState objects")
                validate_state_integrity(state)
                witnesses = find_stable_certificates(state)
                current_cached = [row for row in cached_certificates if isinstance(row, dict)
                                  and isinstance(row.get("binding"), dict) and row["binding"].get("state_sha256") == state.state_sha256]
                row = {"state_sha256": state.state_sha256, "parent_state_sha256": state.parent_sha256,
                       "contract_sha256": contract_sha256, "branch_id": branch_id,
                       "parent_branch_sha256": parent_branch_sha256,
                       "sealed_rule_ids": sorted(state.sealed_rule_ids),
                       "open_obligations": list(generate_dynamic_constraints(state).blocking_obligations),
                       "disposition": "continue", "checked_certificates": [], "kernel_invocations": 0,
                       "kernel_check_attempts": 0, "kernel_process_calls": 0}
                checks.append(row)
                # No certificate is inferred from an absent producer, missing
                # future declaration, a draft failure or a resource condition.
                if not witnesses and not current_cached and self.certificate_cache is None:
                    continue
                identity_method = getattr(self.kernel, "checker_identity", None)
                if not callable(identity_method):
                    raise StableCertificateError("independent checker identity is unavailable")
                identity = identity_method()
                binding = stable_certificate_binding(state, contract_sha256=contract_sha256, branch_id=branch_id,
                    parent_branch_sha256=parent_branch_sha256, checker_identity_sha256=identity["identity_sha256"])
                proposals = [bind_stable_certificate(item, binding) for item in witnesses[:64]]
                proposals += current_cached
                used_cached.update(id(item) for item in current_cached)
                if self.certificate_cache is not None:
                    proposals += self.certificate_cache.load(binding)
                for proposal in proposals:
                    parse_bound_stable_certificate(proposal, binding=binding)
                unique = {item["certificate_sha256"]: item for item in proposals}
                if len(unique) > 64:
                    raise StableCertificateError("too many stable certificate witnesses")
                validated = []
                for proposal in unique.values():
                    certificate = parse_bound_stable_certificate(proposal, binding=binding)
                    if not verify_stable_certificate(state, certificate):
                        raise StableCertificateError("stable certificate does not describe this committed state")
                    validated.append((proposal, certificate))
                for proposal, certificate in validated:
                    check_execution_deadline()
                    if cancelled is not None and cancelled():
                        raise TaskCancelledError("certificate search cancelled")
                    checked = getattr(self.kernel, "verify_certificate_checked", None)
                    if callable(checked):
                        options = {"cancelled": cancelled}
                        if remaining_seconds is not None:
                            options["timeout_seconds"] = remaining_seconds()
                        kernel_attempts += 1
                        row["kernel_check_attempts"] += 1
                        evidence = checked(state, certificate, **options)
                        valid = evidence.get("status") == "checked" and evidence.get("value") is True
                    else:
                        kernel_attempts += 1
                        row["kernel_check_attempts"] += 1
                        evidence = {"status": "test_double", "value": self.kernel.verify_certificate(state, certificate)}
                        valid = evidence["value"] is True
                    execution = evidence.get("execution")
                    if isinstance(execution, dict):
                        actual = execution.get("kernel_process_calls", 0)
                        if type(actual) is not int or actual < 0:
                            raise StableCertificateError("invalid actual kernel execution count")
                        kernel_process_calls += actual
                        row["kernel_invocations"] += actual
                        row["kernel_process_calls"] += actual
                        report["kernel_executions"].append(execution)
                    check_execution_deadline()
                    if cancelled is not None and cancelled():
                        raise TaskCancelledError("certificate search cancelled")
                    if identity_method() != identity:
                        raise StableCertificateError("checker identity changed while checking a certificate")
                    if not valid:
                        raise StableCertificateError("independent checker rejected the stable error witness")
                    if not _require_real_certificate_authority(self.kernel, evidence, state, certificate):
                        raise StableCertificateError("stable certificate checker lacks real Lean transport authority")
                    row["checked_certificates"].append({"proposal": proposal, "verification": evidence})
                if row["checked_certificates"]:
                    # All supplied witnesses must be valid; no empty universal
                    # quantification can authorize pruning.
                    row["disposition"] = "semantic_prune"
                    report.update(disposition="semantic_prune", branch_prunable=True)
                    if self.certificate_cache is not None:
                        self.certificate_cache.save(binding, list(unique.values()))
                    break
            if len(used_cached) != len(cached_certificates):
                raise StableCertificateError("cached certificate belongs to another state/branch")
        except (StableCertificateError, LeanKernelError, ExecutionBudgetExceeded, TaskCancelledError,
                DirectTamarinError, ValueError, KeyError, TypeError, AttributeError, RuntimeError) as exc:
            category = ("budget_exhausted" if isinstance(exc, ExecutionBudgetExceeded) else "cancelled" if isinstance(exc, TaskCancelledError)
                        else getattr(exc, "status", "invalid_certificate" if isinstance(exc, StableCertificateError) else "tool_error"))
            report.update(disposition="stop", branch_prunable=False, stop_reason=category, diagnostic=str(exc))
            execution = getattr(exc, "execution", None)
            if isinstance(execution, dict) and type(execution.get("kernel_process_calls")) is int:
                kernel_process_calls += execution["kernel_process_calls"]
                report["kernel_executions"].append(execution)
        report["kernel_invocations"] = kernel_process_calls
        report["kernel_process_calls"] = kernel_process_calls
        report["kernel_check_attempts"] = kernel_attempts
        if report["branch_prunable"] and isinstance(self.kernel, LeanKernelClient) and kernel_process_calls:
            report["proof_authority"] = "lean_static_stable_error_only"
        return report

    def check(self, state: DirectTamarinState, action: Any, *, contract_sha256=None, branch_id=None, cancelled=None) -> dict[str, Any]:
        decision = apply_direct_action(state, action)
        boundary_executions = []
        def kernel_boolean(name, *arguments):
            if not isinstance(self.kernel, LeanKernelClient):
                return getattr(self.kernel, name)(*arguments)
            from sylph_tr.verification.lean_kernel_client import _lean_state, _lean_fragment, _lean_contract
            declarations = "def probeState : PartialTheory := " + _lean_state(arguments[0])
            if name == "commit_allowed":
                declarations += "\ndef probeFragment : RuleFragment := " + _lean_fragment(arguments[1])
                expression = "commitAllowedB probeState probeFragment"
            elif name == "ready_to_finish":
                expression = "readyToFinishB probeState"
            else:
                declarations += "\ndef probeContract : ProtocolContract := " + _lean_contract(arguments[0])
                expression = "contractCoveredB probeState.materialize probeContract"
            try:
                evidence = self.kernel.evaluate_bool_checked(declarations, expression, cancelled=cancelled)
            except Exception as exc:
                current = getattr(exc, "execution", None)
                executions = [*boundary_executions, *([current] if isinstance(current, dict) else [])]
                exc.execution = {**(current or {}), "kernel_process_calls": sum(row.get("kernel_process_calls", 0) for row in executions),
                                 "kernel_executions": executions}
                raise
            boundary_executions.append(evidence["execution"])
            return evidence["value"]
        def divergence(message):
            return LeanKernelError(message, status="kernel_python_disagreement", execution={
                "kernel_process_calls": sum(row.get("kernel_process_calls", 0) for row in boundary_executions),
                "kernel_executions": boundary_executions})
        kind = action.get("kind") if isinstance(action, dict) else None
        if kind == "SealRule" and state.draft_rule is not None:
            lean_allowed = kernel_boolean("commit_allowed", state, state.draft_rule)
            python_allowed = decision.status is DecisionStatus.ACCEPT
            if lean_allowed != python_allowed:
                raise divergence(
                    "Python SealRule result diverged from Lean commitAllowedB"
                )
        if kind == "Finish":
            lean_ready = kernel_boolean("ready_to_finish", state)
            python_static_ready = (
                state.draft_rule is None
                and state.holes == 0
                and not state.open_obligations
                and static_good(state)
                and linear_premises_produced(state)
            )
            if lean_ready != python_static_ready:
                raise divergence(
                    "Python Finish result diverged from Lean readyToFinishB"
                )
            lean_contract = kernel_boolean("contract_covered", state)
            if lean_contract != contract_covered(state):
                raise divergence(
                    "Python contract coverage diverged from Lean contractCoveredB"
                )
            if decision.status is DecisionStatus.FINISH_READY and not (
                lean_ready and lean_contract
            ):
                raise divergence(
                    "Python accepted Finish without both Lean boundaries"
                )
        if decision.status is DecisionStatus.BRANCH_REJECTED:
            inspection = self.check_candidate_states([state], contract_sha256=contract_sha256 or canonical_sha256([row.to_data() for row in state.required_actions]),
                branch_id=branch_id or state.theory_name, cancelled=cancelled)
            if not inspection["branch_prunable"]:
                raise LeanKernelError("branch rejection has no independently checked stable certificate: " + inspection.get("diagnostic", "empty witness inventory"),
                    status=inspection.get("stop_reason", "invalid_certificate"), execution=inspection)
        constraints = generate_dynamic_constraints(decision.state)
        body = decision.to_data()
        body["constraints"] = constraints.to_data()
        body["branch_prunable"] = decision.status is DecisionStatus.BRANCH_REJECTED
        body["decision_class"] = "checked_stable_error" if body["branch_prunable"] else "local_action_check"
        if body["branch_prunable"]:
            body["certificate_search_check"] = inspection
        body["proof_boundary"] = {
            "kernel_process_calls": sum(row.get("kernel_process_calls", 0) for row in boundary_executions),
            "kernel_executions": boundary_executions,
            "scope": "static_admission_only_not_compilation_refinement_or_protocol_security",
            "kernel_authority": "real_lean" if isinstance(self.kernel, LeanKernelClient) else "test_double_no_formal_authority",
            "lean_checked_semantics": "legacy control-boundary flag; actual Lean evidence additionally requires real_lean authority and execution receipts",
            "lean_checked": kind in {"SealRule", "Finish"}
            or decision.status is DecisionStatus.BRANCH_REJECTED,
            "formal_theorems": {
                "SealRule": "commitAllowedB_iff / commitRuleChecked_preserves_invariant",
                "Finish": "readyToFinishB_iff / finishChecked_sound",
                "branch_rejected": "stable_error_certificate_sound / rejection_sound",
            },
        }
        return body


__all__ = [
    "DynamicConstraints",
    "ProofBackedConstraintEngine",
    "check_with_constraints",
    "direct_action_schema",
    "generate_dynamic_constraints",
]
