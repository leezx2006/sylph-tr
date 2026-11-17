"""Extracted execution stage. No executors, stores or trust roots are owned here."""
from __future__ import annotations
from copy import deepcopy
from dataclasses import dataclass
import json
import threading
from typing import Any, Callable, Protocol
from sylph_tr.generation.planning.semantic_action_plan import RequirementEnvironment
from sylph_tr.requirements.layer1_alignment import check_layer1_environment_facts
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import GenerationHost

class Dependencies(Protocol):
    SemanticActionError: type[Exception]
    _make_requirement_checkpoint: Callable[..., Any]
    _validated_requirement_checkpoint: Callable[..., Any]
    canonical_sha256: Callable[..., Any]
    elaborate_requirement_semantic_plan: Callable[..., Any]
    requirement_semantic_plan_contract: Callable[..., Any]
    validate_requirement_environment: Callable[..., Any]


@dataclass(frozen=True)
class RequirementStage:
    environment: RequirementEnvironment
    requirement_stage: dict[str, Any]
    requirement_semantic_plan: dict[str, Any] | None
    requirement_elaboration: dict[str, Any] | None
    requirement_semantic_plan_attempts: list[dict[str, Any]]
    atomic_only_retrieval: bool
    design_retrieval: dict[str, Any]
    direct_signature_goal: bool
    requirement_prompt: dict[str, Any] | None


def _reviewed_environment_facts(job: CanonicalWorkflowJob, environment: RequirementEnvironment,
                                *, error_type: type[Exception]) -> dict[str, Any] | None:
    bundle = getattr(job, "layer1_output", None)
    if bundle is None:
        return None
    report = check_layer1_environment_facts(bundle, requirement_environment=environment.normalized)
    if report["has_definite_conflicts"]:
        first = report["diagnostics"][0]
        locations = first.get("output_locations", [])
        path = ("requirement_environment" + locations[0]["pointer"] if locations
                else "requirement_environment." + first["output_collection"]
                if "output_collection" in first else "requirement_environment")
        detail = {"source_fact_ids": first["fact_ids"], "source": first["source"],
                  "reason": first["reason"], "expected": first.get("expected"),
                  "actual": first.get("actual"), "field": first.get("field")}
        if first["code"] == "layer1.output_object_unmapped":
            detail.update(expected_object_id=first["expected"], object_kind=first["object_kind"])
        raise error_type(first["code"], path, json.dumps(detail, ensure_ascii=False))
    return report


def prepare_requirements(host: GenerationHost, job: CanonicalWorkflowJob, workflow_id: str, cancel_event: threading.Event, *, _ports: Dependencies) -> RequirementStage:
    requirement_prompt = None
    requirement_stage = dict((job.result or {}).get("requirement_stage", {}))
    requirement_semantic_plan: dict[str, Any] | None = None
    requirement_elaboration: dict[str, Any] | None = None
    requirement_semantic_plan_attempts: list[dict[str, Any]] = []
    atomic_only_retrieval = job.executable_operator_mode or job.signature_goal is not None
    design_retrieval = host._build_workflow_retrieval(job, phase="initial",
        natural_language=job.natural_language,
        atomic_only=atomic_only_retrieval,
        excluded_family_ids=job.excluded_family_ids,
        requirement_environment=(
            job.requirement_environment if job.requirement_environment else None
        ),
    )
    direct_signature_goal = job.signature_goal is not None and not job.executable_operator_mode
    # Closed Goal extraction gets no protocol design guidance.
    # Other paths record the exact packet, including the disabled
    # RAG interface metadata, without claiming those rows were sent.
    host._model_call_context.retrieval_payload = {} if job.signature_goal_mode else design_retrieval
    if job.signature_goal_mode:
        from sylph_tr.generation.search.signature_goal_search import SIGNATURE_GOAL_VERSION
        from sylph_tr.generation.search.signature_goal_search import signature_goal_contract
        from sylph_tr.generation.search.signature_goal_search import validate_signature_goal

        protocol_id = str(requirement_stage.get("protocol_id", ""))
        host._model_call_context.node = "signature_goal"
        host._model_call_context.purpose = "closed_signature_goal_only"
        host._update_workflow_job(
            workflow_id, state="running",
            result={**dict(job.result or {}), "current_node": "signature_goal",
                    "accepted": False, "terminal_reason": "extracting closed signature authentication goal"},
        )
        goal_response = host._call_generation_chat(
            messages=[
                {"role": "system", "content": (
                    "Extract only the closed two-role signature authentication goal. "
                    "Do not design messages, transcripts, states, events, actions, lemmas, or Tamarin code. "
                    "Do not invent requirements absent from the user text. "
                    "Set signing_key_available to false if the signer has no usable signing key; "
                    "do not silently provision a key or delegate signing. "
                    "Preserve explicit demands for Commit before verification in commit_order, "
                    "anonymity in anonymity_required, and agreed fields the verifier cannot obtain "
                    "in unavailable_verifier_fields. Do not repair contradictory requirements during extraction. "
                    "Absent such demands, use after_verification, false, and an empty list respectively."
                )},
                {"role": "user", "content": json.dumps({
                    "natural_language_requirement": job.natural_language,
                    "protocol_id": protocol_id,
                    "supported_scope": (
                        "two-role symbolic signature authentication; active network; "
                        "uncompromised signing keys; optional injective agreement and notification"
                    ),
                    "instruction": (
                        "Return role names, exogenous values and owners, agreed fields, trust source, "
                        "signing-key availability, freshness permission, explicit business ordering, "
                        "notification need, message budget, and the explicit negative constraints only."
                    ),
                }, ensure_ascii=False)},
            ],
            model=job.model, temperature=0.0, max_tokens=3_000,
            timeout_seconds=job.model_timeout_seconds,
            response_schema=signature_goal_contract(protocol_id), schema_name="signature_goal",
        )
        raw_goal = (
            host._extract_deepseek_result(goal_response)
            if isinstance(goal_response.get("choices"), list)
            else dict(goal_response)
        )
        if raw_goal.get("schema_version") != SIGNATURE_GOAL_VERSION:
            raise _ports.SemanticActionError(
                "signature_goal.version_required", "signature_goal.schema_version",
                "model-generated goals must use the current explicit-capability schema; legacy downgrade is forbidden",
            )
        generated_goal = validate_signature_goal(raw_goal)
        initial_design = host._search_workflow_candidate(
            job, generated_goal, retrieval=design_retrieval,
            synthesis_constraints=job.synthesis_constraints
        )
        if initial_design.get("supported") is not True:
            requirement_stage = {
                "mode": "model_generated_signature_goal", "protocol_id": protocol_id,
                "complete": False, "signature_goal_sha256": _ports.canonical_sha256(generated_goal),
                "goal_admission": deepcopy(initial_design),
                "authority": "model_candidate_rejected_by_host_grammar_not_a_security_proof",
            }
            host._update_workflow_job(
                workflow_id, signature_goal=deepcopy(generated_goal),
                result={**dict(job.result or {}), "requirement_stage": requirement_stage,
                        "accepted": False},
            )
            raise _ports.SemanticActionError(
                "signature_goal.unsupported", "signature_goal",
                json.dumps(initial_design.get("diagnostics", []), ensure_ascii=False),
            )
        environment = _ports.validate_requirement_environment(initial_design["goal_requirement_environment"])
        requirement_stage = {
            "mode": "model_generated_signature_goal", "protocol_id": protocol_id,
            "complete": True, "signature_goal_sha256": _ports.canonical_sha256(generated_goal),
            "environment_sha256": _ports.canonical_sha256(environment.normalized),
            "authority": "model_candidate_until_structured_goal_and_natural_language_review",
        }
        host._update_workflow_job(
            workflow_id, signature_goal=deepcopy(generated_goal),
            requirement_environment=deepcopy(dict(environment.normalized)),
            result={**dict(job.result or {}), "requirement_stage": requirement_stage,
                    "current_node": "operator_graph_search", "accepted": False,
                    "terminal_reason": "closed goal extracted; searching typed operator graph"},
        )
        # _update_workflow_job updates the canonical payload. Direct
        # writes on its wrapper shadow subsequent candidate updates
        # and make live fidelity rechecks use a stale environment.
    elif job.requirement_environment:
        environment = _ports.validate_requirement_environment(job.requirement_environment)
    elif job.requirement_checkpoint is not None:
        (
            checkpoint,
            requirement_elaboration,
        ) = _ports._validated_requirement_checkpoint(
            job.requirement_checkpoint,
            source_text=job.natural_language,
        )
        requirement_semantic_plan = deepcopy(
            checkpoint["requirement_semantic_plan"]
        )
        environment = _ports.validate_requirement_environment(
            requirement_elaboration["requirement_environment"]
        )
        requirement_semantic_plan_attempts.append(
            {
                "round_index": 0,
                "accepted": True,
                "trigger": "validated_retry_checkpoint",
                "candidate_sha256": checkpoint[
                    "requirement_semantic_plan_sha256"
                ],
                "diagnostic": None,
            }
        )
        requirement_stage = {
            "mode": "constrained_model_candidate_checkpoint",
            "protocol_id": environment.protocol_id,
            "complete": True,
            "semantic_plan_sha256": checkpoint[
                "requirement_semantic_plan_sha256"
            ],
            "environment_sha256": checkpoint[
                "requirement_environment_sha256"
            ],
            "authority": (
                "revalidated_candidate_checkpoint_until_independent_fidelity_signature"
            ),
        }
        requirement_prompt = {
            "natural_language_requirement": job.natural_language,
            "protocol_id": environment.protocol_id,
            **host._workflow_prompt_guidance(job, design_retrieval),
            "benchmark_isolation": {
                "benchmark_mode": job.benchmark_mode,
                "excluded_family_ids": list(job.excluded_family_ids),
            },
            "instruction": (
                "Return only public requirement-level semantic choices. Do not emit semantic type objects, "
                "keys, event guards, Property AST, variables, terms, state arguments, Tamarin code, lemmas, "
                "or proof claims. Record ambiguity as a modeling abstraction; do not invent hidden requirements."
            ),
        }
        host._update_workflow_job(
            workflow_id,
            requirement_environment=deepcopy(
                dict(environment.normalized)
            ),
            state="running",
            result={
                **dict(job.result or {}),
                "requirement_stage": requirement_stage,
                "requirement_semantic_plan": requirement_semantic_plan,
                "requirement_semantic_plan_attempts": deepcopy(
                    requirement_semantic_plan_attempts
                ),
                "requirement_elaboration": requirement_elaboration,
                "current_node": "semantic_action_plan",
                "accepted": False,
                "terminal_reason": (
                    "revalidated Requirement checkpoint; generating high-level actions"
                ),
            },
        )
    else:
        protocol_id = str(requirement_stage.get("protocol_id", ""))
        response_schema = _ports.requirement_semantic_plan_contract(protocol_id)
        host._model_call_context.node = "requirement_semantic_plan"
        host._model_call_context.purpose = "public_requirement_semantics_only"
        host._model_call_context.round_index = 0
        host._update_workflow_job(
            workflow_id,
            state="running",
            result={
                **dict(job.result or {}),
                "current_node": "requirement_semantic_plan",
                "accepted": False,
                "terminal_reason": "extracting closed public requirement semantics",
            },
        )
        requirement_prompt = {
            "natural_language_requirement": job.natural_language,
            "protocol_id": protocol_id,
            **host._workflow_prompt_guidance(job, design_retrieval),
            "benchmark_isolation": {
                "benchmark_mode": job.benchmark_mode,
                "excluded_family_ids": list(job.excluded_family_ids),
            },
            "instruction": (
                "Return only public requirement-level semantic choices. Do not emit semantic type objects, "
                "keys, event guards, Property AST, variables, terms, state arguments, Tamarin code, lemmas, "
                "or proof claims. Record ambiguity as a modeling abstraction; do not invent hidden requirements."
            ),
        }
        if direct_signature_goal:
            requirement_prompt["frozen_signature_goal"] = deepcopy(job.signature_goal)
            requirement_prompt["goal_interface"] = {
                "scope": "Identifier ABI only; no supplied message topology, transcript tree, state layout or action plan.",
                "identities": ["HostSignerIdentity", "HostVerifierIdentity"],
                "challenge_id_if_used": "HostSignatureChallenge",
                "transcript_root_id": "HostSignatureTranscript",
                "authentication_id": "HostSignatureAuthentication",
                "evidence_ref": "HostSignatureEvidence",
                "verified_ref": "HostSignatureVerified",
                "executability_goal_id": "HostExecutable",
                "agreement_goal_id": "HostInjectiveAgreement" if job.signature_goal["injective"] else "HostNoninjectiveAgreement",
                "agreement_arguments": ["HostSignerIdentity", "HostVerifierIdentity", *job.signature_goal["agreement_fields"],
                    *(["HostSignatureChallenge"] if job.signature_goal["injective"] else [])],
                "threat_assumption": "The adversary controls the public network.",
                "abstraction": "Two fixed role identities; trusted verification key; uncompromised signing key.",
            }
            requirement_prompt["instruction"] = (
                "Design public protocol semantics to satisfy the frozen signature Goal exactly. "
                "Choose messages, transcript components and state layout yourself. Preserve all Goal inputs, "
                "owners, trust, security intent, negative constraints and budgets. The naming ABI is shared "
                "with the other methods, not a protocol template. Do not change a requirement to obtain a proof. "
                "Emit only the requested closed semantic plan; no raw types, rules, lemmas or Tamarin code."
            )
        requirement_diagnostic: dict[str, Any] | None = None
        previous_requirement_candidate: dict[str, Any] | None = None
        for requirement_round in range(2):
            host._model_call_context.round_index = requirement_round
            if requirement_round:
                host._model_call_context.node = "requirement_semantic_plan_repair"
                host._model_call_context.purpose = "repair_public_requirement_semantics_only"
                request_payload = {
                    **requirement_prompt,
                    "previous_candidate": previous_requirement_candidate,
                    "host_diagnostic": requirement_diagnostic,
                    "repair_instruction": (
                        "Return a complete replacement plan that fixes the exact host diagnostic. "
                        "Keep all unrelated public requirement choices unchanged. Derived transcript, "
                        "authentication, DH, and hash outputs must be declared only by their relation."
                    ),
                }
            else:
                request_payload = requirement_prompt
            requirement_response = host._call_generation_chat(
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "Extract public protocol requirement semantics inside a closed host contract. "
                            "The host deterministically owns types, key capabilities, events, goals, and compilation."
                        ),
                    },
                    {"role": "user", "content": json.dumps(request_payload, ensure_ascii=False)},
                ],
                model=job.model,
                temperature=0.0,
                max_tokens=8_000,
                timeout_seconds=job.model_timeout_seconds,
                response_schema=response_schema,
                schema_name="requirement_semantic_plan",
            )
            requirement_semantic_plan = (
                host._extract_deepseek_result(requirement_response)
                if isinstance(requirement_response.get("choices"), list)
                else dict(requirement_response)
            )
            try:
                requirement_elaboration = _ports.elaborate_requirement_semantic_plan(
                    requirement_semantic_plan,
                    source_text=job.natural_language,
                )
                _reviewed_environment_facts(job, _ports.validate_requirement_environment(
                    requirement_elaboration["requirement_environment"]), error_type=_ports.SemanticActionError)
            except _ports.SemanticActionError as exc:
                requirement_diagnostic = exc.to_data()
                previous_requirement_candidate = deepcopy(requirement_semantic_plan)
                requirement_semantic_plan_attempts.append({
                    "round_index": requirement_round,
                    "accepted": False,
                    "candidate_sha256": _ports.canonical_sha256(requirement_semantic_plan),
                    "candidate": deepcopy(requirement_semantic_plan),
                    "diagnostic": requirement_diagnostic,
                })
                host._update_workflow_job(
                    workflow_id,
                    state="running",
                    result={
                        **dict(job.result or {}),
                        "requirement_semantic_plan_attempts": deepcopy(
                            requirement_semantic_plan_attempts
                        ),
                        "current_node": "requirement_semantic_plan_repair",
                        "accepted": False,
                        "terminal_reason": (
                            "repairing rejected public requirement semantics"
                        ),
                    },
                )
                if requirement_round == 1:
                    raise
                continue
            requirement_semantic_plan_attempts.append({
                "round_index": requirement_round,
                "accepted": True,
                "candidate_sha256": _ports.canonical_sha256(requirement_semantic_plan),
                "diagnostic": None,
            })
            break
        if requirement_elaboration is None:
            raise RuntimeError("requirement semantic elaboration did not produce an environment")
        derived_environment = requirement_elaboration["requirement_environment"]
        environment = _ports.validate_requirement_environment(derived_environment)
        requirement_stage = {
            "mode": "constrained_model_candidate",
            "protocol_id": environment.protocol_id,
            "complete": True,
            "semantic_plan_sha256": requirement_elaboration["requirement_semantic_plan_sha256"],
            "environment_sha256": requirement_elaboration["requirement_environment_sha256"],
            "authority": "candidate_until_independent_fidelity_signature",
        }
        host._update_workflow_job(
            workflow_id,
            requirement_environment=deepcopy(dict(environment.normalized)),
            requirement_checkpoint=_ports._make_requirement_checkpoint(
                requirement_semantic_plan,
                requirement_elaboration,
                source_text=job.natural_language,
            ),
            semantic_action_checkpoint=None,
            result={
                **dict(job.result or {}),
                "requirement_stage": requirement_stage,
                "requirement_semantic_plan": requirement_semantic_plan,
                "requirement_semantic_plan_attempts": deepcopy(
                    requirement_semantic_plan_attempts
                ),
                "requirement_elaboration": requirement_elaboration,
                "current_node": "semantic_action_plan",
                "accepted": False,
                "terminal_reason": "requirement semantics elaborated; generating high-level actions",
            },
        )

    # Imported environments, retries and signature-goal-derived environments
    # must obey the same reviewed identity boundary as fresh model candidates.
    _reviewed_environment_facts(job, environment, error_type=_ports.SemanticActionError)
    return RequirementStage(environment, requirement_stage, requirement_semantic_plan, requirement_elaboration, requirement_semantic_plan_attempts, atomic_only_retrieval, design_retrieval, direct_signature_goal, requirement_prompt)
