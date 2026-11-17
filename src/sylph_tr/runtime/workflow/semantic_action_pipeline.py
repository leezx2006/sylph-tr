"""Fail-closed pipeline for host-elaborated Semantic Action Plans."""

from __future__ import annotations

import base64
from copy import deepcopy
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.repair.attack_causality import resolve_declared_rule_name
from sylph_tr.requirements.protocol_document_contract import check_document_obligations
from sylph_tr.compiler.protocol_dsl import ScopedDerivabilityError
from sylph_tr.verification.protocol_rule_sealer import RuleSealConfig
from sylph_tr.verification.protocol_rule_sealer import seal_compiled_protocol_rules
from sylph_tr.generation.planning.semantic_action_plan import RequirementEnvironment
from sylph_tr.generation.planning.semantic_action_plan import SemanticActionError
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment
from sylph_tr.verification.checker import (
    CheckConfig,
    CheckStatus,
    check_file,
    resolve_tamarin_binary,
)
from sylph_tr.verification.proofs import ProofConfig, ProofStatus, run_proof
from sylph_tr.verification.resumable_proofs import ResumableProofConfig, ResumableProofQueue, proof_endpoint_from_queue
from sylph_tr.verification.tamarin_surface_parser import (
    TamarinSurfaceError,
    crosscheck_codegen_surface,
)


SEMANTIC_ACTION_PIPELINE_RESULT_VERSION = "sylph-tr.semantic-action-pipeline-result/1.0"
SEMANTIC_FIDELITY_REPORT_VERSION = "sylph-tr.semantic-action-fidelity-evidence/1.0"
SEMANTIC_FIDELITY_SIGNATURE_ALGORITHM = "ed25519"
REQUIRED_SEMANTIC_FIDELITY_CHECKS = (
    "roles_and_trust_preserved",
    "message_flow_preserved",
    "cryptographic_bindings_preserved",
    "state_lifecycle_preserved",
    "security_intent_preserved",
    "threat_model_and_abstractions_recorded",
)

FidelityEvaluator = Callable[
    [RequirementEnvironment, Mapping[str, Any]], Mapping[str, Any] | None
]


def _bind_executable_operator_provenance(
    projection: Mapping[str, Any],
    semantic_action_plan: Mapping[str, Any],
    operator_composition: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Bind one host-authored origin to every action or reject the candidate.

    Origins are attached after semantic elaboration and checked against host
    catalogues. This checks consistency, not historical execution authenticity
    or compiler refinement. Direct plans may omit the composition entirely;
    an explicitly supplied executable composition must be supported and bound.
    """

    bound = dict(projection)
    if operator_composition is None:
        return bound
    if operator_composition.get("supported") is not True:
        raise SemanticActionError("operator.unsupported_composition", "operator_composition.supported",
                                  "an unsupported composition cannot fall back to direct-plan evaluation")
    origins = operator_composition.get("action_origins")
    if not isinstance(origins, list):
        raise SemanticActionError(
            "operator.provenance_missing",
            "operator_composition.action_origins",
            "a supported executable composition must bind every action origin",
        )
    expected: dict[tuple[str, int], str] = {}
    steps = semantic_action_plan.get("steps")
    if not isinstance(steps, list):
        raise SemanticActionError(
            "operator.plan_shape",
            "semantic_action_plan.steps",
            "steps must be an array",
        )
    for step in steps:
        if not isinstance(step, Mapping) or not isinstance(step.get("operations"), list):
            raise SemanticActionError(
                "operator.plan_shape",
                "semantic_action_plan.steps",
                "every step must contain operations",
            )
        step_id = str(step.get("step_id", ""))
        for operation_index, operation in enumerate(step["operations"]):
            if not isinstance(operation, Mapping):
                raise SemanticActionError(
                    "operator.plan_shape",
                    f"semantic_action_plan.{step_id}.operations[{operation_index}]",
                    "operation must be an object",
                )
            expected[(step_id, operation_index)] = str(operation.get("kind", ""))
    actual: dict[tuple[str, int], dict[str, Any]] = {}
    for row in origins:
        if not isinstance(row, Mapping):
            raise SemanticActionError(
                "operator.provenance_shape",
                "operator_composition.action_origins",
                "each action origin must be an object",
            )
        key = (str(row.get("step_id", "")), int(row.get("operation_index", -1)))
        if key in actual:
            raise SemanticActionError(
                "operator.provenance_duplicate",
                "operator_composition.action_origins",
                f"duplicate origin for {key[0]} operation {key[1]}",
            )
        actual[key] = dict(row)
    if set(actual) != set(expected):
        raise SemanticActionError(
            "operator.provenance_incomplete",
            "operator_composition.action_origins",
            json.dumps(
                {
                    "missing": sorted(set(expected) - set(actual)),
                    "extra": sorted(set(actual) - set(expected)),
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
    for key, kind in expected.items():
        row = actual[key]
        origin = row.get("origin")
        if row.get("operation_kind") != kind or not isinstance(origin, Mapping):
            raise SemanticActionError(
                "operator.provenance_mismatch",
                f"operator_composition.action_origins.{key[0]}[{key[1]}]",
                "operation kind and host origin must match the elaborated action",
            )
        for field in ("operator_id", "operator_version", "operator_instance_id", "source_hash"):
            if not isinstance(origin.get(field), str) or not origin.get(field):
                raise SemanticActionError(
                    "operator.provenance_field_missing",
                    f"operator_composition.action_origins.{key[0]}[{key[1]}].origin.{field}",
                    "operator provenance is incomplete",
                )
    from sylph_tr.generation.search.signature_operator_search import SIGNATURE_ATOMIC_OPERATOR_VERSION
    from sylph_tr.generation.search.signature_operator_search import SIGNATURE_OPERATOR_SEARCH_VERSION
    from sylph_tr.generation.search.signature_operator_search import SIGNATURE_EXECUTABLE_BINDING_VERSION
    from sylph_tr.generation.search.signature_operator_search import SIGNATURE_EXECUTABLE_KEY_VERSION
    from sylph_tr.generation.search.signature_operator_search import SIGNATURE_TYPED_CONTRACT_VERSION
    from sylph_tr.generation.search.signature_operator_search import validate_signature_atomic_application
    from sylph_tr.generation.search.signature_operator_search import signature_atomic_operator_catalog
    from sylph_tr.generation.planning.executable_protocol_operator import EXECUTABLE_COMPOSITION_VERSION
    from sylph_tr.generation.planning.executable_protocol_operator import EXECUTABLE_OPERATOR_VERSION
    from sylph_tr.generation.planning.executable_protocol_operator import EXECUTABLE_PROVENANCE_VERSION
    from sylph_tr.generation.planning.executable_protocol_operator import executable_operator_catalog

    schema = operator_composition.get("schema_version")
    if schema == SIGNATURE_OPERATOR_SEARCH_VERSION:
        catalog = signature_atomic_operator_catalog()
        catalog["operators"] += signature_atomic_operator_catalog(version=SIGNATURE_EXECUTABLE_BINDING_VERSION)["operators"]
        catalog["operators"] += signature_atomic_operator_catalog(version=SIGNATURE_EXECUTABLE_KEY_VERSION)["operators"]
        catalog["operators"] += signature_atomic_operator_catalog(version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]
        origin_version = operator_version = SIGNATURE_ATOMIC_OPERATOR_VERSION
    elif schema == EXECUTABLE_COMPOSITION_VERSION:
        catalog = executable_operator_catalog()
        origin_version, operator_version = EXECUTABLE_PROVENANCE_VERSION, EXECUTABLE_OPERATOR_VERSION
    else:
        raise SemanticActionError("operator.composition_version", "operator_composition.schema_version",
                                  "unsupported executable composition schema")
    body = {key: value for key, value in operator_composition.items() if key != "composition_sha256"}
    if operator_composition.get("composition_sha256") != canonical_sha256(body):
        raise SemanticActionError("operator.composition_hash_mismatch", "operator_composition.composition_sha256",
                                  "composition digest does not match its contents")
    if operator_composition.get("semantic_action_plan") != semantic_action_plan:
        raise SemanticActionError("operator.composition_plan_mismatch", "operator_composition.semantic_action_plan",
                                  "origin envelope and actual input plan differ")
    if canonical_sha256(operator_composition.get("augmented_requirement_environment")) != bound["typed_action_ir"]["requirement_sha256"]:
        raise SemanticActionError("operator.composition_requirement_mismatch", "operator_composition.augmented_requirement_environment",
                                  "origin envelope and elaborated requirements differ")
    contracts = {(row["schema_version"], row["operator_id"]): row for row in catalog["operators"]}
    for key, kind in expected.items():
        origin = actual[key]["origin"]
        if schema == SIGNATURE_OPERATOR_SEARCH_VERSION:
            origin_version = operator_version = origin.get("operator_version")
        contract = contracts.get((operator_version, origin["operator_id"]))
        valid = (
            contract is not None and origin.get("schema_version") == origin_version
            and origin["operator_version"] == operator_version
            and origin["source_hash"] == contract["source_hash"]
            and origin.get("proof_authority") == "none"
        )
        if valid and schema == SIGNATURE_OPERATOR_SEARCH_VERSION:
            valid = contract["contract"]["ir_operation"] == kind
        if not valid:
            raise SemanticActionError("operator.contract_mismatch",
                                      f"operator_composition.action_origins.{key[0]}[{key[1]}]",
                                      "origin must match the host operator contract, version and operation; it has no proof authority")
        if schema == SIGNATURE_OPERATOR_SEARCH_VERSION and operator_version == SIGNATURE_TYPED_CONTRACT_VERSION:
            step = next(step for step in semantic_action_plan["steps"] if step["step_id"] == key[0])
            validate_signature_atomic_application(origin["operator_id"], step["operations"][key[1]], step["role"],
                                                  operator_composition["augmented_requirement_environment"])
    typed_ir = deepcopy(dict(bound["typed_action_ir"]))
    typed_ir.pop("typed_action_ir_sha256", None)
    typed_ir["operator_action_provenance"] = [actual[key] for key in sorted(actual)]
    typed_ir["operator_composition_sha256"] = str(
        operator_composition.get("composition_sha256", "")
    )
    typed_ir["typed_action_ir_sha256"] = canonical_sha256(typed_ir)
    bound["typed_action_ir"] = typed_ir
    bound["projection_sha256"] = canonical_sha256(
        {"typed_action_ir": typed_ir, "protocol_dsl": bound["protocol_dsl"]}
    )
    return bound


@dataclass(frozen=True, slots=True)
class SemanticActionPipelineConfig:
    tamarin: str
    artifact_dir: Path
    rule_seal_timeout_seconds: float = 120.0
    static_timeout_seconds: float = 120.0
    proof_timeout_seconds: float = 180.0
    derivation_check_timeout_seconds: int = 120
    trusted_fidelity_evaluators: Mapping[str, str | bytes] | None = None
    proof_store_dir: Path | None = None
    max_output_chars: int = 1_000_000
    max_attempts_per_lemma: int = 2
    proof_attempt_budget: int | None = None
    proof_budget_group: str | None = None


def _verifier_configuration(
    config: SemanticActionPipelineConfig,
) -> tuple[tuple[str, ...], dict[str, Any]]:
    """Derive one bounded Tamarin configuration for every verifier layer.

    Tamarin has an internal derivation-check timer in addition to the outer
    process timer enforced by Sylph-TR.  Leaving the former implicit made an
    otherwise identical model fail before proof search on some installations.
    Keep it explicit, positive, and strictly below every outer layer budget.
    """

    requested = config.derivation_check_timeout_seconds
    if isinstance(requested, bool) or not isinstance(requested, int) or requested <= 0:
        raise ValueError("derivation_check_timeout_seconds must be a positive integer")
    outer_timeouts = (
        config.rule_seal_timeout_seconds,
        config.static_timeout_seconds,
        config.proof_timeout_seconds,
    )
    if any(isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 1 for value in outer_timeouts):
        raise ValueError("all outer Tamarin timeouts must be numeric and greater than one second")
    effective = min(requested, max(1, int(min(outer_timeouts)) - 1))
    extra_args = (f"--derivcheck-timeout={effective}",)
    evidence = {
        "rule_seal_timeout_seconds": config.rule_seal_timeout_seconds,
        "static_timeout_seconds": config.static_timeout_seconds,
        "proof_timeout_seconds": config.proof_timeout_seconds,
        "requested_derivation_check_timeout_seconds": requested,
        "effective_derivation_check_timeout_seconds": effective,
        "extra_args": list(extra_args),
    }
    return extra_args, evidence


def _terminal(body: Mapping[str, Any]) -> dict[str, Any]:
    material = dict(body)
    obligations = material.get("proof_obligations", [])
    proofs = material.get("proofs", [])
    counts = {status.value: 0 for status in ProofStatus}
    for row in proofs:
        status = row.get("status")
        if status in counts:
            counts[status] += 1
    resolved: list[Mapping[str, Any]] = []
    missing: list[str] = []
    for obligation in obligations:
        matches = [row for row in proofs if row.get("lemma") == obligation["lemma"]]
        if (len(matches) != 1 or matches[0].get("trace_quantifier") != obligation["trace_quantifier"]
            or matches[0].get("property_kind") != obligation["property_kind"]
            or matches[0].get("return_code") != 0
            or matches[0].get("status") not in {"verified", "falsified"}):
            missing.append(obligation["lemma"])
        else:
            resolved.append(matches[0])
    analysis_complete = bool(obligations) and not missing and len(proofs) == len(obligations)
    analysis_complete = analysis_complete and material.get("rule_seal_report", {}).get("passed") is True and material.get("static_check", {}).get("status") == "passed"
    material.update(
        analysis_complete=analysis_complete,
        attack_found=any(row["status"] == "falsified" and row["trace_quantifier"] == "all-traces" for row in resolved),
        proof_outcome_counts=counts,
        unresolved_lemmas=missing,
        analysis_boundary="declared_model_and_properties_only_not_source_fidelity_or_certification",
    )
    from sylph_tr.acceptance.strict_verdict import finalize_result_acceptance
    return finalize_result_acceptance({**material, "result_sha256": canonical_sha256(material)})


def _repair_scope(
    *,
    status: str,
    projection: Mapping[str, Any],
    rule_seal_report: Mapping[str, Any] | None = None,
    static_check: Mapping[str, Any] | None = None,
    proofs: list[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Map verifier evidence to a conservative editable step range.

    This deliberately does not claim root-cause identification. The selected
    step is an edit target mapped from a rejected rule, diagnostic, property
    event or attack rule case, not an executable rollback snapshot.
    """

    typed_ir = projection.get("typed_action_ir", {})
    transitions = typed_ir.get("transitions", []) if isinstance(typed_ir, Mapping) else []
    step_order = [
        str(row.get("step_id"))
        for row in transitions
        if isinstance(row, Mapping) and isinstance(row.get("step_id"), str)
    ]
    known = set(step_order)
    candidates: set[str] = set()
    preferred_candidates: list[str] = []
    evidence: list[dict[str, Any]] = []
    compiled = projection.get("compiled_protocol", {})
    rule_plan = compiled.get("tamarin_plan", {}) if isinstance(compiled, Mapping) else {}
    rule_rows = rule_plan.get("rules", []) if isinstance(rule_plan, Mapping) else []
    rule_rows = [row for row in rule_rows if isinstance(row, Mapping)
                 and isinstance(row.get("name"), str)] if isinstance(rule_rows, list) else []
    declared_rule_names = {row["name"] for row in rule_rows}

    def map_rule_name(raw_name: Any, source: str) -> None:
        rule_name = resolve_declared_rule_name(raw_name, declared_rule_names)
        if rule_name is None:
            return
        matches = [row for row in rule_rows if row["name"] == rule_name]
        # An absent or ambiguous compiler mapping must never fall back to
        # guessing a source step from a backend naming convention.
        if len(matches) != 1:
            return
        step_id = matches[0].get("transition_id")
        if isinstance(step_id, str) and step_id in known:
            candidates.add(step_id)
            evidence.append({"source": source, "rule_name": raw_name, "step_id": step_id})

    if isinstance(rule_seal_report, Mapping):
        rejection = rule_seal_report.get("first_rejection")
        if isinstance(rejection, Mapping):
            map_rule_name(rejection.get("rule_name"), "rule_seal.first_rejection")
    if isinstance(static_check, Mapping):
        diagnostic = str(static_check.get("diagnostic", ""))
        for match in re.finditer(r"\b[A-Za-z][A-Za-z0-9_]*\b", diagnostic):
            map_rule_name(match.group(0), "static.diagnostic")
    failed_lemmas: list[str] = []
    for proof in proofs or []:
        proof_status = str(proof.get("status", ""))
        if proof_status != ProofStatus.FALSIFIED.value:
            continue
        lemma = str(proof.get("lemma", ""))
        failed_lemmas.append(lemma)
        attack = proof.get("attack_trace")
        if isinstance(attack, Mapping):
            for rule_name in attack.get("rule_case_sequence", attack.get("rule_sequence", [])):
                map_rule_name(rule_name, f"tamarin.attack_trace:{lemma}")
        # Property-event emission is a conservative dependency even when the
        # textual Tamarin trace cannot be reconstructed into a full execution.
        environment_goals = typed_ir.get("security_goals", []) if isinstance(typed_ir, Mapping) else []
        goal = next(
            (row for row in environment_goals if isinstance(row, Mapping) and str(row.get("id")) == lemma),
            None,
        )
        if isinstance(goal, Mapping):
            goal_kind = str(goal.get("kind", ""))
            if goal_kind in {"injective_agreement", "session_key_consistency"}:
                event_ids = (
                    {str(goal.get("commit_event"))}
                    if goal.get("commit_event") is not None
                    else set()
                )
            elif goal_kind == "secrecy":
                secret_ref = str(goal.get("secret_ref", ""))
                event_ids = {
                    str(event_id)
                    for event_id, event in typed_ir.get(
                        "requirement_events", {}
                    ).items()
                    if isinstance(event, Mapping)
                    and event.get("kind") == "secret"
                    and secret_ref in event.get("arguments", [])
                }
            else:
                event_ids = set()
            for transition in transitions:
                if not isinstance(transition, Mapping):
                    continue
                for operation in transition.get("operations", []):
                    if isinstance(operation, Mapping) and str(operation.get("event_id", "")) in event_ids:
                        step_id = str(transition.get("step_id", ""))
                        if step_id in known:
                            candidates.add(step_id)
                            if step_id not in preferred_candidates:
                                preferred_candidates.append(step_id)
                            evidence.append({
                                "source": f"property.obligation_sink:{lemma}",
                                "event_id": operation.get("event_id"),
                                "step_id": step_id,
                            })

    ordered = [step_id for step_id in step_order if step_id in candidates]
    attack_mapped_steps = {
        str(row.get("step_id"))
        for row in evidence
        if str(row.get("source", "")).startswith("tamarin.attack_trace:")
    }
    preferred_in_attack = [
        step_id
        for step_id in preferred_candidates
        if step_id in attack_mapped_steps
    ]
    if preferred_in_attack:
        selected = preferred_in_attack[0]
        selection_basis = "property_obligation_sink_in_attack_trace"
    elif preferred_candidates:
        selected = preferred_candidates[0]
        selection_basis = "property_obligation_sink"
    else:
        selected = ordered[0] if ordered else None
        selection_basis = (
            "direct_verifier_mapping"
            if selected is not None
            else "no_auditable_mapping"
        )
    body = {
        "schema_version": "sylph-tr.semantic-action-conservative-repair-scope/1.0",
        "failure_status": status,
        "claim": "conservative_related_range_not_root_cause",
        "candidate_step_ids": ordered,
        "selected_step_id": selected,
        "selection_basis": selection_basis,
        "failed_lemmas": failed_lemmas,
        "evidence": evidence,
        "repair_allowed": selected is not None,
        "minimality_claim": "none",
    }
    return {**body, "scope_sha256": canonical_sha256(body)}


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _load_private_key(value: str | bytes) -> Ed25519PrivateKey:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    key = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("semantic-action fidelity signing key must be Ed25519")
    return key


def _load_public_key(value: str | bytes) -> Ed25519PublicKey:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    key = serialization.load_pem_public_key(raw)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("semantic-action fidelity trust key must be Ed25519")
    return key


def _key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return "ed25519:" + hashlib.sha256(raw).hexdigest()


def semantic_action_fidelity_binding(projection: Mapping[str, Any]) -> dict[str, str]:
    typed_ir = projection["typed_action_ir"]
    compiled = projection["compiled_protocol"]
    return {
        "requirement_sha256": str(typed_ir["requirement_sha256"]),
        "semantic_action_plan_sha256": str(typed_ir["semantic_action_plan_sha256"]),
        "typed_action_ir_sha256": str(typed_ir["typed_action_ir_sha256"]),
        "model_sha256": str(compiled["model_sha256"]),
    }


def semantic_action_fidelity_binding_for_candidate(
    *,
    requirement_environment: Mapping[str, Any],
    semantic_action_plan: Mapping[str, Any],
    operator_composition: Mapping[str, Any] | None = None,
    document_contract: Mapping[str, Any] | None = None,
    source_text: str | None = None,
    layer1_output: Mapping[str, Any] | None = None,
) -> dict[str, str]:
    """Derive the exact binding used by the canonical verification pipeline.

    Operator-authored candidates gain host provenance after ordinary semantic
    elaboration.  Fidelity evaluators must bind that final projection rather
    than a pre-provenance Typed IR hash.
    """

    projection = compile_semantic_action_plan(
        semantic_action_plan, requirement_environment
    )
    projection = _bind_executable_operator_provenance(
        projection,
        semantic_action_plan,
        operator_composition,
    )
    binding = semantic_action_fidelity_binding(projection)
    if layer1_output is not None:
        from sylph_tr.requirements.layer1_alignment import check_layer2_alignment
        alignment = check_layer2_alignment(layer1_output, requirement_environment=requirement_environment, semantic_action_plan=semantic_action_plan)
        if alignment["has_definite_conflicts"]:
            raise ValueError("layer1 output constraints do not match the candidate")
        binding.update(layer1_output_sha256=layer1_output["content_sha256"], layer1_source_sha256=layer1_output["binding"]["source_sha256"])
    if document_contract is not None:
        report = check_document_obligations(document_contract, source_text=source_text,
            artifacts={"requirement_environment": validate_requirement_environment(requirement_environment).normalized,
                       "semantic_action_plan": semantic_action_plan, "protocol_dsl": projection["protocol_dsl"],
                       "typed_action_ir": projection["typed_action_ir"]})
        if document_contract["protocol_id"] != requirement_environment["protocol_id"] or not report["constraints_satisfied"]:
            raise ValueError("document_contract does not match the candidate")
        binding.update({name: report[name] for name in ("document_contract_sha256", "source_sha256")})
    return binding


def build_operator_attack_slice(
    *,
    operator_composition: Mapping[str, Any],
    verification_result: Mapping[str, Any],
    lemma: str,
) -> dict[str, Any]:
    """Bind a host verifier counterexample to recompiled operator actions.

    This validates consistency with host-produced proof output, not the
    authenticity of arbitrary externally supplied transcripts. No execution
    snapshot, unique cause, or generalized repair constraint is inferred.
    """
    from sylph_tr.generation.repair.attack_causality import AttackCausalityError
    from sylph_tr.generation.repair.attack_causality import build_attack_dependency_graph
    from sylph_tr.generation.repair.attack_causality import backward_slice_attack_graph
    from sylph_tr.verification.proofs import classify_proof_output, extract_attack_trace

    try:
        origins = operator_composition.get("action_origins")
        if not isinstance(origins, list) or any(
            not isinstance(row, Mapping)
            or type(row.get("operation_index")) is not int
            or row["operation_index"] < 0 for row in origins
        ):
            raise AttackCausalityError("operator origins require integer operation indices")
        plan = operator_composition["semantic_action_plan"]
        environment = operator_composition["augmented_requirement_environment"]
        projection = _bind_executable_operator_provenance(
            compile_semantic_action_plan(plan, environment), plan, operator_composition,
        )
    except (SemanticActionError, KeyError, TypeError, ValueError) as exc:
        raise AttackCausalityError(f"invalid candidate provenance: {exc}") from exc
    compiled = projection["compiled_protocol"]
    if (verification_result.get("model_sha256") != compiled["model_sha256"]
            or verification_result.get("projection_sha256") != projection["projection_sha256"]
            or verification_result.get("typed_action_ir") != projection["typed_action_ir"]):
        raise AttackCausalityError("verifier model/projection differs from the recompiled candidate")
    targets = [p for p in compiled["property_ast"]["properties"] if p.get("id") == lemma]
    if len(targets) != 1 or targets[0].get("trace_quantifier") != "all-traces":
        raise AttackCausalityError("attack target must be one frozen all-traces property")
    proofs = verification_result.get("proofs")
    if not isinstance(proofs, list):
        raise AttackCausalityError("verifier result lacks proof records")
    matches = [p for p in proofs if isinstance(p, Mapping) and p.get("lemma") == lemma]
    if len(matches) != 1:
        raise AttackCausalityError("target proof must occur exactly once")
    proof = matches[0]
    if (proof.get("status") != "falsified" or type(proof.get("return_code")) is not int
            or proof["return_code"] != 0 or proof.get("output_truncated") is not False
            or not isinstance(proof.get("stdout"), str) or not isinstance(proof.get("stderr"), str)):
        raise AttackCausalityError("attack slicing requires complete successful prover output with falsification")
    status, _, _ = classify_proof_output(lemma, "all-traces", 0, proof["stdout"], proof["stderr"])
    attack = extract_attack_trace(lemma, proof["stdout"], proof["stderr"])
    if (status != ProofStatus.FALSIFIED or not isinstance(attack, Mapping)
            or attack.get("evidence_kind") != "counterexample"
            or attack != proof.get("attack_trace")):
        raise AttackCausalityError("attack evidence does not match the raw target proof")
    graph = build_attack_dependency_graph(
        {"rules": compiled["rule_ast"]["units"]}, compiled["property_ast"], attack,
    )
    sliced = backward_slice_attack_graph(graph)
    rule_map = {row["name"]: row for row in compiled["tamarin_plan"]["rules"]}
    step_map = {row["step_id"]: row for row in plan["steps"]}
    origin_map = {(row["step_id"], row["operation_index"]): row for row in origins}
    actions = []
    host_rules = []
    for name in sliced["implicated_rule_names"]:
        row = rule_map.get(name)
        if row is None:
            raise AttackCausalityError("slice rule lacks a compiler source mapping")
        step_id = row.get("transition_id")
        if step_id is None:
            host_rules.append(name)
            continue
        if step_id not in step_map:
            raise AttackCausalityError("slice transition lacks a source action step")
        for index, operation in enumerate(step_map[step_id]["operations"]):
            origin = origin_map[(step_id, index)]
            actions.append({
                "rule_name": name, "step_id": step_id, "operation_index": index,
                "operation_kind": operation["kind"], "operation_sha256": canonical_sha256(operation),
                "origin": deepcopy(origin["origin"]),
            })
    body = {
        "schema_version": "sylph-tr.operator-attack-slice/1.0",
        "bindings": {
            **semantic_action_fidelity_binding(projection),
            "composition_sha256": operator_composition["composition_sha256"],
            "property_ast_sha256": canonical_sha256(compiled["property_ast"]),
            "target_formula_sha256": canonical_sha256(targets[0]["formula_ast"]),
            "proof_sha256": canonical_sha256(proof), "attack_sha256": canonical_sha256(attack),
            "compiler_rule_map_sha256": canonical_sha256(compiled["tamarin_plan"]["rules"]),
            "operator_origins_sha256": canonical_sha256(origins),
        },
        "lemma": lemma, "graph": graph, "slice": sliced, "actions": actions,
        "host_generated_rules": host_rules, "rollback": None,
        "rollback_reason": "no_accepted_generation_prestate_snapshot_supplied",
        "claim": "conservative_related_scope_not_unique_root_cause",
        "authority": "host_output_consistency_not_external_proof_authentication",
    }
    return {**body, "analysis_sha256": canonical_sha256(body)}


def make_semantic_action_fidelity_evidence(
    binding: Mapping[str, str],
    *,
    checks: Mapping[str, bool],
    evaluator: str,
    signing_private_key: str | bytes,
    evaluation_report_sha256: str,
) -> dict[str, Any]:
    if not evaluator.strip():
        raise ValueError("evaluator must be non-empty")
    if len(evaluation_report_sha256) != 64 or any(ch not in "0123456789abcdef" for ch in evaluation_report_sha256):
        raise ValueError("evaluation_report_sha256 must be a lowercase SHA-256 digest")
    private_key = _load_private_key(signing_private_key)
    body = {
        "schema_version": SEMANTIC_FIDELITY_REPORT_VERSION,
        "signature_algorithm": SEMANTIC_FIDELITY_SIGNATURE_ALGORITHM,
        **{name: str(binding.get(name, "")) for name in (
            "requirement_sha256",
            "semantic_action_plan_sha256",
            "typed_action_ir_sha256",
            "model_sha256",
        )},
        **{name: str(binding[name]) for name in ("document_contract_sha256", "source_sha256", "layer1_output_sha256", "layer1_source_sha256") if name in binding},
        "evaluator": evaluator,
        "evaluator_key_id": _key_id(private_key.public_key()),
        "evaluation_report_sha256": evaluation_report_sha256,
        "checks": {str(name): value is True for name, value in checks.items()},
    }
    return {
        **body,
        "signature": base64.b64encode(private_key.sign(_canonical_bytes(body))).decode("ascii"),
        "evidence_sha256": canonical_sha256(body),
    }


def validate_semantic_action_fidelity_evidence(
    evidence: Mapping[str, Any] | None,
    *,
    binding: Mapping[str, str],
    trusted_evaluators: Mapping[str, str | bytes] | None,
) -> dict[str, Any]:
    violations: list[dict[str, Any]] = []
    if not isinstance(evidence, Mapping):
        return {
            "passed": False,
            "status": "missing",
            "violations": [{"code": "fidelity.missing", "message": "signed semantic-fidelity evidence is required"}],
        }
    body = {key: value for key, value in evidence.items() if key not in {"signature", "evidence_sha256"}}
    if evidence.get("schema_version") != SEMANTIC_FIDELITY_REPORT_VERSION:
        violations.append({"code": "fidelity.schema"})
    if evidence.get("signature_algorithm") != SEMANTIC_FIDELITY_SIGNATURE_ALGORITHM:
        violations.append({"code": "fidelity.signature_algorithm"})
    for field, expected in binding.items():
        if evidence.get(field) != expected:
            violations.append({"code": "fidelity.binding", "field": field, "expected": expected, "actual": evidence.get(field)})
    if evidence.get("evidence_sha256") != canonical_sha256(body):
        violations.append({"code": "fidelity.digest"})
    evaluator = evidence.get("evaluator")
    public_key_value = trusted_evaluators.get(evaluator) if isinstance(evaluator, str) and trusted_evaluators else None
    if public_key_value is None:
        violations.append({"code": "fidelity.untrusted_evaluator", "evaluator": evaluator})
    else:
        try:
            public_key = _load_public_key(public_key_value)
            if evidence.get("evaluator_key_id") != _key_id(public_key):
                violations.append({"code": "fidelity.evaluator_key_binding"})
            signature = base64.b64decode(str(evidence.get("signature", "")), validate=True)
            public_key.verify(signature, _canonical_bytes(body))
        except (InvalidSignature, ValueError, TypeError):
            violations.append({"code": "fidelity.signature"})
    report_hash = evidence.get("evaluation_report_sha256")
    if not isinstance(report_hash, str) or len(report_hash) != 64:
        violations.append({"code": "fidelity.report_hash", "message": "evaluation report hash is required"})
    checks = evidence.get("checks")
    if not isinstance(checks, Mapping):
        checks = {}
        violations.append({"code": "fidelity.checks"})
    missing = sorted(set(REQUIRED_SEMANTIC_FIDELITY_CHECKS) - set(checks))
    failed = sorted(name for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS if checks.get(name) is not True)
    extras = sorted(set(checks) - set(REQUIRED_SEMANTIC_FIDELITY_CHECKS))
    if missing:
        violations.append({"code": "fidelity.missing_checks", "checks": missing})
    if failed:
        violations.append({"code": "fidelity.failed_checks", "checks": failed})
    if extras:
        violations.append({"code": "fidelity.extra_checks", "checks": extras})
    return {
        "passed": not violations,
        "status": "passed" if not violations else "failed",
        "violations": violations,
        "evidence": dict(evidence),
        "trust_boundary": "the allowlisted evaluator and its report remain in the semantic-fidelity TCB",
    }


def run_semantic_action_pipeline(
    *,
    run_id: str,
    requirement_environment: Mapping[str, Any],
    semantic_action_plan: Mapping[str, Any],
    config: SemanticActionPipelineConfig,
    fidelity_evaluator: FidelityEvaluator | None = None,
    operator_composition: Mapping[str, Any] | None = None,
    document_contract: Mapping[str, Any] | None = None,
    source_text: str | None = None,
    layer1_output: Mapping[str, Any] | None = None,
    frozen_properties: Sequence[Mapping[str, Any]] | None = None,
    cancelled: Callable[[], bool] | None = None,
    on_proof_progress: Callable[[Mapping[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Elaborate, seal, prove, and classify one candidate without exceptions-as-success."""

    if not re.fullmatch(r"[A-Za-z0-9_-]+", run_id):
        raise ValueError("run_id must be a safe task identifier")
    config.artifact_dir.mkdir(parents=True, exist_ok=True)
    run_dir = (config.artifact_dir / run_id).resolve()
    if run_dir.parent != config.artifact_dir.resolve():
        raise ValueError("run path must stay inside artifact directory")
    run_dir.mkdir(parents=True, exist_ok=True)
    proof_queue: ResumableProofQueue | None = None

    def finish(body: Mapping[str, Any]) -> dict[str, Any]:
        material = dict(body)
        # Check the exact public artifact once more after callbacks and proof
        # execution. The queue's private snapshot is not a license to publish
        # a different file under the same success label.
        if material.get("model_path") and material.get("model_sha256"):
            path = Path(material["model_path"])
            try:
                valid_model = not path.is_symlink() and hashlib.sha256(path.read_bytes()).hexdigest() == material["model_sha256"]
            except OSError:
                valid_model = False
            if not valid_model or (material.get("proof_queue") and
                    (proof_queue is None or not proof_queue.validate_evidence(material["proof_queue"]))):
                material.update(status="evidence_binding_rejected", accepted=False,
                    semantic_fidelity_passed=False, executability_proved=False, security_goal_proved=False,
                    diagnostic={"code": "evidence.model_drift", "message": "Current model or queue no longer matches the proved identity."})
        terminal = _terminal(material)
        temporary = run_dir / "result.json.tmp"
        temporary.write_text(
            json.dumps(terminal, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        temporary.replace(run_dir / "result.json")
        return terminal

    base = {
        "schema_version": SEMANTIC_ACTION_PIPELINE_RESULT_VERSION,
        "run_id": run_id,
        "task_mode": document_contract.get("task_mode") if isinstance(document_contract, Mapping) else None,
        "accepted": False,
        "semantic_fidelity_passed": False,
        "executability_proved": False,
        "security_goal_proved": False,
        "frozen_contract_status": "matched" if frozen_properties is not None else "needs_review",
    }
    if cancelled is not None and cancelled():
        return finish({**base, "status": "cancelled"})
    try:
        environment = validate_requirement_environment(requirement_environment)
        if layer1_output is not None:
            from sylph_tr.requirements.layer1_alignment import check_layer2_alignment
            base["layer1_output_alignment"] = check_layer2_alignment(layer1_output,
                requirement_environment=environment.normalized, semantic_action_plan=semantic_action_plan)
        alignment = base.get("layer1_output_alignment")
        if alignment is not None and alignment["has_definite_conflicts"]:
            conflicts = alignment["diagnostics"]
            environment_conflict = any(not any(loc["artifact"] == "semantic_action_plan" for loc in d["output_locations"]) for d in conflicts)
            selected = next((loc for d in conflicts for loc in d["output_locations"] if loc["artifact"] == "semantic_action_plan"), None)
            match = re.match(r"/steps/(\d+)(?:/operations/(\d+))?", selected["pointer"]) if selected else None
            path = (f"steps[{match[1]}]" + (f".operations[{match[2]}]" if match[2] is not None else "")) if match else "layer1_output"
            return finish({**base, "status": "layer1_output_rejected" if environment_conflict or match is None else "semantic_action_rejected",
                           "diagnostic": {"code": "layer1.output_mismatch", "path": path,
                                          "message": "Actual output differs from explicit reviewed requirements; inspect the source-bound alignment report."}})

        projection = compile_semantic_action_plan(semantic_action_plan, environment)
        projection = _bind_executable_operator_provenance(
            projection,
            semantic_action_plan,
            operator_composition,
        )
        # Retain the exact host artifacts used in compilation. Independent
        # source-obligation review must recheck these, not trust a passed flag.
        base.update(requirement_environment=deepcopy(environment.normalized),
                    semantic_action_plan=deepcopy(dict(semantic_action_plan)),
                    protocol_dsl=deepcopy(projection["protocol_dsl"]))
        if "translation_profile" in environment.normalized:
            base["translation_profile"] = deepcopy(environment.normalized["translation_profile"])
            base["translation_profile_status"] = "admitted_not_certified"
    except SemanticActionError as exc:
        return finish({**base, "status": "semantic_action_rejected", "diagnostic": exc.to_data()})
    except ScopedDerivabilityError as exc:
        return finish(
            {
                **base,
                "status": "deterministic_compilation_rejected",
                "diagnostic": {
                    "code": "compiler.scoped_derivability_rejected",
                    "message": str(exc),
                    "derivability": exc.report,
                },
            }
        )
    except ValueError as exc:
        return finish({**base, "status": "deterministic_compilation_rejected", "diagnostic": {"code": "compiler.rejected", "message": str(exc)}})


    try:
        surface_check = crosscheck_codegen_surface(projection["compiled_protocol"])
    except TamarinSurfaceError as exc:
        return finish({
            **base,
            "status": "compilation_evidence_rejected",
            "diagnostic": {
                "code": "compiler.tamarin_surface",
                "message": str(exc),
            },
        })
    surface_path = run_dir / "tamarin-surface-check.json"
    surface_path.write_text(
        json.dumps(surface_check, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    base["tamarin_surface_check"] = surface_check
    base["tamarin_surface_check_path"] = str(surface_path)
    if alignment is not None:
        from sylph_tr.requirements.layer1_compiler_lineage import trace_layer1_compilation
        try:
            base["layer1_compiler_lineage"] = trace_layer1_compilation(
                layer1_output, alignment=alignment,
                requirement_environment=environment.normalized,
                semantic_action_plan=semantic_action_plan, projection=projection,
                surface_check=surface_check)
        except (ValueError, KeyError, TypeError) as exc:
            return finish({**base, "status": "compilation_evidence_rejected",
                           "diagnostic": {"code": "layer1.compiler_lineage", "message": str(exc)}})

    compiled_properties = projection["compiled_protocol"]["property_ast"]["properties"]
    if frozen_properties is not None:
        from sylph_tr.acceptance.candidate_property_binding import bind_candidate_properties
        try:
            base["candidate_property_binding"] = bind_candidate_properties(list(frozen_properties), compiled_properties)
        except (ValueError, KeyError, TypeError) as exc:
            return finish({**base, "status": "frozen_contract_rejected", "frozen_contract_status": "mismatch",
                           "diagnostic": {"code": "contract.property_mismatch", "message": str(exc)}})
    # Prove the current candidate, never feed old label/formula bytes into its
    # proof queue. Frozen task identity remains separate and immutable.
    properties = deepcopy(compiled_properties)
    base["property_ast"] = deepcopy(projection["compiled_protocol"]["property_ast"])
    base["frozen_property_ast_sha256"] = canonical_sha256(list(frozen_properties)) if frozen_properties is not None else None
    # A candidate-only list can be analyzed, but is never a frozen task contract.
    base["proof_obligations"] = [
        {"lemma": str(row["id"]), "property_kind": str(row["kind"]),
         "trace_quantifier": "exists-trace" if row["kind"] == "exists_trace" else "all-traces"}
        for row in properties
    ]
    # New crypto constructs may be exercised by the real verifier while their
    # concrete source/target refinement remains an open certification duty.
    experimental_crypto = any(
        op["kind"] in {"encrypt_registered", "decrypt_owned"}
        for row in projection["typed_action_ir"]["transitions"]
        for op in row["operations"]
    )
    base["experimental_features"] = ["typed_asymmetric_encryption"] if experimental_crypto else []
    def explicit_signature_identity(semantic_type: Any) -> bool:
        return ((semantic_type.kind in {"Signature", "VerificationKey"} and semantic_type.key_ref is not None)
                or any(explicit_signature_identity(item) for item in semantic_type.items)
                or (semantic_type.message_type is not None and explicit_signature_identity(semantic_type.message_type)))

    if (any(key["kind"] == "verification_public" and "paired_with" in key for key in environment.keys.values())
        or any(explicit_signature_identity(value) for value in environment.values.values())):
        base["experimental_features"].append("typed_signature_key_identity")
    def contains_pair(semantic_type: Any) -> bool:
        return (semantic_type.kind == "Pair"
                or any(contains_pair(item) for item in semantic_type.items)
                or (semantic_type.message_type is not None and contains_pair(semantic_type.message_type)))
    if any(contains_pair(value) for value in environment.values.values()):
        base["experimental_features"].append("typed_pair_fields")
    if any(key.get("initialization") == "at_most_once" for key in environment.keys.values()):
        base["experimental_features"].append("key_initialization")
    if any("argument_correspondence" in goal for goal in environment.security_goals):
        base["experimental_features"].append("event_argument_correspondence")
    if any(environment.values[ref].kind == "Verified"
           for state in environment.states.values() for ref in state["fields"]):
        base["experimental_features"].append("verified_state_transfer")
    if any(step.get('evidence_audit', {}).get('transferred_equalities')
           for step in projection['typed_action_ir']['transitions']):
        base['experimental_features'].append('state_equality_transfer')
    base["certification_blockers"] = [f"{feature}.concrete_refinement_unproved" for feature in base["experimental_features"]]
    from sylph_tr.verification.event_compilation import CHECKED_OPERATION_KINDS, check_event_compilation
    if (environment.states or "event_argument_correspondence" in base["experimental_features"] or any(
        op["kind"] in CHECKED_OPERATION_KINDS for step in semantic_action_plan["steps"] for op in step["operations"]
    )):
        evidence_path = run_dir / "event-compilation-input.json"
        evidence_path.write_text(json.dumps({"requirement_environment": environment.normalized,
            "semantic_action_plan": semantic_action_plan, "compiled_protocol": projection["compiled_protocol"]},
            ensure_ascii=False, indent=2), encoding="utf-8")
        base["event_compilation_evidence_path"] = str(evidence_path)
        event_check = check_event_compilation(environment, semantic_action_plan, projection["compiled_protocol"])
        base["event_compilation_check"] = event_check
        if not event_check["passed"]:
            return finish({**base, "status": "compilation_evidence_rejected",
                "diagnostic": {"code": "compiler.event_correspondence", "message": "Independent event/crypto compilation checks rejected this candidate."}})
    document_binding: dict[str, str] = {}
    if layer1_output is not None:
        document_binding.update(layer1_output_sha256=layer1_output["content_sha256"], layer1_source_sha256=layer1_output["binding"]["source_sha256"])
    if document_contract is not None:
        try:
            document_check = check_document_obligations(document_contract, source_text=source_text,
                artifacts={"requirement_environment": environment.normalized,
                           "semantic_action_plan": semantic_action_plan,
                           "protocol_dsl": projection["protocol_dsl"], "typed_action_ir": projection["typed_action_ir"]})
            if document_contract["protocol_id"] != environment.protocol_id:
                raise ValueError("document_contract.protocol_id does not match the generated protocol")
        except ValueError as exc:
            return finish({**base, "status": "document_contract_rejected",
                           "diagnostic": {"code": "document_contract.invalid", "message": str(exc)}})
        base = {**base, "document_contract_check": document_check}
        if not document_check["constraints_satisfied"]:
            return finish({**base, "status": "document_contract_rejected",
                           "diagnostic": {"code": "document_contract.obligation_mismatch",
                                          "message": "Frozen source obligations are missing, mismatched or unresolved."}})
        document_binding.update({name: document_check[name] for name in ("document_contract_sha256", "source_sha256")})

    try:
        tamarin_extra_args, verifier_configuration = _verifier_configuration(config)
    except ValueError as exc:
        return finish({
            **base,
            "status": "configuration_rejected",
            "typed_action_ir": projection["typed_action_ir"],
            "projection_sha256": projection["projection_sha256"],
            "diagnostic": {"code": "tamarin.configuration", "message": str(exc)},
        })
    base = {**base, "verifier_configuration": verifier_configuration}

    # Resolve the verifier only after deterministic elaboration has succeeded:
    # semantic errors must be rejected without touching the external tool.
    # ``check_file`` and ``run_proof`` execute with the model directory as the
    # child-process working directory, so resolving here also prevents a
    # caller-supplied relative wrapper from disappearing after that cwd change.
    try:
        tamarin = resolve_tamarin_binary(config.tamarin)
    except (FileNotFoundError, OSError, ValueError) as exc:
        return finish({
            **base,
            "status": "tool_unavailable",
            "typed_action_ir": projection["typed_action_ir"],
            "projection_sha256": projection["projection_sha256"],
            "diagnostic": {"code": "tamarin.unavailable", "message": str(exc)},
        })

    compiled = projection["compiled_protocol"]
    model_path = run_dir / "model.spthy"
    model_bytes = str(compiled["model_spthy"]).encode("utf-8")
    actual_model_hash = hashlib.sha256(model_bytes).hexdigest()
    if actual_model_hash != compiled["model_sha256"]:
        return finish({**base, "status": "evidence_binding_rejected", "diagnostic": {"code": "compiler.model_hash", "message": "Compiler hash differs from emitted bytes."}})
    try:
        with model_path.open("xb") as stream:
            stream.write(model_bytes)
    except FileExistsError:
        if model_path.is_symlink() or model_path.read_bytes() != model_bytes:
            return finish({**base, "status": "evidence_binding_rejected", "model_path": str(model_path),
                "model_sha256": actual_model_hash, "diagnostic": {"code": "evidence.existing_model_changed", "message": "Existing public model will not be overwritten during resume."}})
    try:
        proof_queue = ResumableProofQueue(ResumableProofConfig(tamarin=tamarin,
            store_dir=config.proof_store_dir or config.artifact_dir / ".proof-store",
            timeout_seconds=config.proof_timeout_seconds, extra_args=tamarin_extra_args,
            max_output_chars=config.max_output_chars, max_attempts_per_lemma=config.max_attempts_per_lemma))
        manifest_before = proof_queue.create_or_load(
            run_id=run_id, model_source=model_bytes.decode("utf-8"), properties=properties,
            attempt_budget_group=config.proof_budget_group,
            max_group_attempts=config.proof_attempt_budget)
    except (OSError, ValueError) as exc:
        return finish({**base, "status": "evidence_binding_rejected", "model_path": str(model_path),
            "model_sha256": actual_model_hash, "diagnostic": {"code": "proof.queue_identity", "message": str(exc)}})
    base["proof_queue_store_dir"] = str(proof_queue.store_dir)

    seal = seal_compiled_protocol_rules(
        compiled,
        RuleSealConfig(
            tamarin=tamarin,
            artifact_dir=run_dir / "rule-seals",
            timeout_seconds=config.rule_seal_timeout_seconds,
            extra_args=tamarin_extra_args,
            max_output_chars=config.max_output_chars,
            cancelled=cancelled,
        ),
    )
    if seal.get("passed") is not True:
        repair_scope = _repair_scope(
            status="rule_seal_rejected",
            projection=projection,
            rule_seal_report=seal,
        )
        return finish({
            **base,
            "status": "rule_seal_rejected",
            "typed_action_ir": projection["typed_action_ir"],
            "projection_sha256": projection["projection_sha256"],
            "model_path": str(model_path),
            "model_sha256": compiled["model_sha256"],
            "rule_seal_report": seal,
            "repair_scope": repair_scope,
        })

    static = check_file(
        model_path,
        CheckConfig(
            tamarin=tamarin,
            timeout_seconds=config.static_timeout_seconds,
            extra_args=tamarin_extra_args,
            max_output_chars=config.max_output_chars,
            cancelled=cancelled,
        ),
    )
    static_data = asdict(static)
    if static.status != CheckStatus.PASSED.value:
        repair_scope = _repair_scope(
            status="static_rejected",
            projection=projection,
            rule_seal_report=seal,
            static_check=static_data,
        )
        return finish({
            **base,
            "status": "static_rejected",
            "typed_action_ir": projection["typed_action_ir"],
            "projection_sha256": projection["projection_sha256"],
            "model_path": str(model_path),
            "model_sha256": compiled["model_sha256"],
            "rule_seal_report": seal,
            "static_check": static_data,
            "repair_scope": repair_scope,
        })

    try:
        manifest = proof_queue.resume(
            run_id, retry_timeouts=False, cancelled=cancelled,
            on_progress=on_proof_progress,
            attempt_budget_group=config.proof_budget_group,
            max_group_attempts=config.proof_attempt_budget)
        endpoint = proof_endpoint_from_queue(manifest, queue=proof_queue)
    except (OSError, ValueError) as exc:
        return finish({**base, "status": "evidence_binding_rejected", "model_path": str(model_path),
            "model_sha256": actual_model_hash, "rule_seal_report": seal, "static_check": static_data,
            "diagnostic": {"code": "proof.queue_identity", "message": str(exc)}})
    proof_rows = [{**row["result"], "property_kind": row["property_kind"]}
                  for row in manifest["lemmas"] if isinstance(row.get("result"), Mapping)]
    counts = {"new_proof_calls": sum(row["attempt_count"] for row in manifest["lemmas"]) - sum(row["attempt_count"] for row in manifest_before["lemmas"]),
              "cache_reuses": sum(row["cache_hit"] is True and old["state"] != "verified" for row, old in zip(manifest["lemmas"], manifest_before["lemmas"])),
              "retained_proofs": sum(row["state"] in {"verified", "falsified"} for row in manifest_before["lemmas"]),
              "old_output_reparses": 0}
    base.update(proof_queue=manifest, proof_endpoint=endpoint, proof_execution_counts=counts)
    executability, security = endpoint["executability_proved"], endpoint["security_goal_proved"]
    typed_ir = projection["typed_action_ir"]
    evidence = fidelity_evaluator(environment, projection) if fidelity_evaluator is not None else None
    fidelity = validate_semantic_action_fidelity_evidence(
        evidence,
        binding={**semantic_action_fidelity_binding(projection), **document_binding},
        trusted_evaluators=config.trusted_fidelity_evaluators,
    )
    accepted = executability and security and fidelity["passed"] and not base["certification_blockers"] and frozen_properties is not None
    if accepted:
        status = "verified"
    elif executability and security and fidelity["passed"] and base["certification_blockers"]:
        status = "experimental_refinement_required"
    elif executability and security:
        status = "semantic_fidelity_required"
    elif manifest["state"] in {"cancelled", "paused"}:
        status = manifest["state"]
    else:
        status = "proof_rejected"
    repair_scope = (
        _repair_scope(
            status=status,
            projection=projection,
            rule_seal_report=seal,
            static_check=static_data,
            proofs=proof_rows,
        )
        if status == "proof_rejected"
        else None
    )
    return finish({
        **base,
        "status": status,
        "accepted": accepted,
        "semantic_fidelity_passed": fidelity["passed"],
        "executability_proved": executability,
        "security_goal_proved": security,
        "typed_action_ir": typed_ir,
        "projection_sha256": projection["projection_sha256"],
        "model_path": str(model_path),
        "model_sha256": compiled["model_sha256"],
        "rule_seal_report": seal,
        "static_check": static_data,
        "proofs": proof_rows,
        "semantic_fidelity": fidelity,
        **({"repair_scope": repair_scope} if repair_scope is not None else {}),
        "success_definition": (
            "host semantic-action elaboration AND every rule sealed AND static Tamarin passed "
            "AND executability proved AND every security goal proved AND trusted candidate-bound semantic fidelity passed "
            "AND no unproved experimental compiler extension"
        ),
    })


__all__ = [
    "FidelityEvaluator",
    "SEMANTIC_ACTION_PIPELINE_RESULT_VERSION",
    "SEMANTIC_FIDELITY_REPORT_VERSION",
    "SEMANTIC_FIDELITY_SIGNATURE_ALGORITHM",
    "REQUIRED_SEMANTIC_FIDELITY_CHECKS",
    "SemanticActionPipelineConfig",
    "build_operator_attack_slice",
    "make_semantic_action_fidelity_evidence",
    "semantic_action_fidelity_binding_for_candidate",
    "run_semantic_action_pipeline",
    "semantic_action_fidelity_binding",
    "validate_semantic_action_fidelity_evidence",
]
