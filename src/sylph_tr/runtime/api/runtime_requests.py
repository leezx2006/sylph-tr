"""Agent request admission, prompts, authorization and recorded results.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import hmac
import uuid
from pathlib import Path
from typing import Any, Mapping
from sylph_tr.generation import source_sha256
from sylph_tr.runtime.storage.workflow_models import GenerationRequest


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    AgentAuthorizationError: Any
    GenerationRequest: Any
    GenerationRequestNotFoundError: Any
    MAX_CANDIDATE_BYTES: Any
    MAX_NATURAL_LANGUAGE_CHARS: Any
    _atomic_write_json: Any
    _canonical_hash: Any
    _sha256_text: Any
    _utc_now: Any
    protocol_ir_contract: Any


def generation_agent_payload(self, *, _ports: Dependencies) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "status": "callback_ready" if self.agent_token else "contract_available",
        "mode": "external_callback" if self.agent_token else "contract_only",
        "trusted_agent_endpoint": bool(self.agent_token),
        "contract_available": True,
        "callback_enabled": bool(self.agent_token),
        "generation_provider": {
            "active": "deepseek" if self.deepseek_api_key else "disabled",
            "adapter_loaded": False,
            "local_adapter": "unsupported",
            "base_local_model": "disabled",
            "adapter_claim_status": "not_a_production_capability",
        },
        "create_request": {
            "method": "POST",
            "path": "/api/generation-requests",
            "required_header": "X-Sylph-TR-Client: benchmark-console",
            "max_natural_language_chars": _ports.MAX_NATURAL_LANGUAGE_CHARS,
        },
        "agent_result_callback": {
            "method": "POST",
            "path_template": "/api/generation-requests/{request_id}/agent-result",
            "token_header": "X-Sylph-TR-Agent-Token",
            "enabled": bool(self.agent_token),
        },
        "deepseek_run": {
            "method": "POST",
            "path_template": "/api/generation-requests/{request_id}/deepseek-run",
            "enabled": bool(self.deepseek_api_key),
            "deprecated": True,
            "forwarded_to": "/api/generation-workflows",
            "model": self.deepseek_model,
            "api_key_source": "DEEPSEEK_API_KEY",
            "generation_mode": "vost_cot",
            "supported_modes": [
                "verifier_guided_search",
                "vost_cot",
                "structured_cot",
                "two_stage",
            ],
            "stages": [
                "requirement_analysis",
                "design_retrieve",
                "protocol_intent",
                "protocol_dsl",
                "dsl_constraint_gate",
                "deterministic_compile",
                "source_constraint_gate",
                "tamarin_check",
                "cegis_repair",
                "obligation_closure",
            ],
            "vost_tamarin_in_loop_options": {
                "candidate_count": "integer 1..4; default 3",
                "repair_rounds": "integer 0..3; default 1",
                "verification_timeout_seconds": "integer 10..180; default min(model timeout, 60)",
                "selection": "lexicographic real-Tamarin score",
                "fail_closed": True,
            },
            "verifier_guided_search_options": {
                "beam_width": "bounded by backend to 3",
                "max_depth": "max_rounds integer 1..5",
                "candidate_source": "typed Protocol DSL only",
                "persistence": "AND/OR DAG and successful-verification cache",
                "selection": "machine-only lexicographic verifier score",
                "fail_closed": True,
                "model_call_budget": "integer 1..24; enforced across analysis, generation, and repair",
                "tamarin_call_budget": "integer 1..24; enforced across targeted and full checks",
                "search_ablations": [
                    "single_generation", "naive_retry", "rag_retry",
                    "no_candidate_dedup", "no_transposition_table",
                    "no_verification_cache", "no_trajectory_retrieval",
                    "full_verifier_guided_search", "full_search_no_graphrag",
                ],
            },
            "codegen_contract": {
                "model_output": "ProtocolIntent plus non-Lambda typed protocol state-machine DSL only",
                "backend_owned": [
                    "theory envelope",
                    "builtins and functions",
                    "TamarinPlan, RuleAST and PropertyAST",
                    "rule and lemma names and FormulaAST",
                    "state payload and fact arity",
                    "quantifiers, attacker knowledge, and property logic",
                    "unit ordering",
                    "Tamarin punctuation and source rendering",
                ],
                "renderer": "typed-protocol-dsl-v1",
            },
        },
        "output_contract": {
            "required": ["model_spthy"],
            "optional": [
                "protocol_intent",
                "protocol_intent_validation",
                "protocol_dsl",
                "dsl_validation",
                "knowledge_flow",
                "state_lifecycle",
                "compiler_report",
                "rule_ast",
                "rag_evidence",
                "cegis",
                "confirmed_ir",
                "ir_validation",
                "requirement_analysis",
                "requirement_validation",
                "retrieval_plan",
                "tamarin_plan",
                "tamarin_plan_validation",
                "codegen_units",
                "codegen_validation",
                "property_ast",
                "property_ast_validation",
                "tamarin_verification",
                "tamarin_feedback",
                "verification_rounds",
                "proof_state",
                "test_time_search",
                "repair_diagnosis",
                "generation_pipeline",
                "explanation",
                "diagnostics",
                "assumptions",
            ],
            "hashes_computed_by_backend": [
                "source_sha256",
                "ir_sha256",
                "model_sha256",
            ],
        },
        "downstream": {
            "generic_check": "/api/checks",
            "benchmark_oracle": "/api/candidate-runs",
            "obligation_certificate": "/api/obligation-attempts",
        },
    }


def _generation_request_dir(self, request_id: str, *, _ports: Dependencies) -> Path:
    if (
        not isinstance(request_id, str)
        or len(request_id) != 24
        or any(ch not in "0123456789abcdef" for ch in request_id)
    ):
        raise _ports.GenerationRequestNotFoundError(request_id)
    path = (self.artifacts_root / "generation-requests" / request_id).resolve()
    expected = (self.artifacts_root / "generation-requests").resolve()
    if path.parent != expected:
        raise _ports.GenerationRequestNotFoundError(request_id)
    return path


def _write_generation_request(self, request: GenerationRequest, *, _ports: Dependencies) -> None:
    directory = self._generation_request_dir(request.request_id)
    directory.mkdir(parents=True, exist_ok=True)
    _ports._atomic_write_json(directory / "request.json", request.public_dict())


def _parse_generation_input(
    self,
    payload: Mapping[str, Any],
    *,
    _ports: Dependencies,
) -> dict[str, Any]:
    natural_language = payload.get("natural_language")
    if not isinstance(natural_language, str) or not natural_language.strip():
        raise ValueError("natural_language must be a non-empty string")
    natural_language = natural_language.strip()
    if len(natural_language) > _ports.MAX_NATURAL_LANGUAGE_CHARS:
        raise ValueError("natural_language is too long")
    threat_model = payload.get("threat_model", "")
    if not isinstance(threat_model, str) or len(threat_model) > 10_000:
        raise ValueError("threat_model must be a bounded string")
    modeling_notes = payload.get("modeling_notes", "")
    if not isinstance(modeling_notes, str) or len(modeling_notes) > 10_000:
        raise ValueError("modeling_notes must be a bounded string")
    goals_raw = payload.get("security_goals", [])
    if isinstance(goals_raw, str):
        security_goals = [
            item.strip() for item in goals_raw.splitlines() if item.strip()
        ]
    elif isinstance(goals_raw, list) and all(
        isinstance(item, str) for item in goals_raw
    ):
        security_goals = [item.strip() for item in goals_raw if item.strip()]
    else:
        raise ValueError("security_goals must be a string list")
    if len(security_goals) > 32 or any(len(item) > 1_000 for item in security_goals):
        raise ValueError("security_goals contains too many or too long items")
    if not security_goals:
        security_goals = [
            "Tamarin model should include at least one executable trace lemma."
        ]
    return {
        "natural_language": natural_language,
        "threat_model": threat_model.strip(),
        "security_goals": security_goals,
        "modeling_notes": modeling_notes.strip(),
    }


def _build_prompt_bundle(
    self,
    *,
    request_id: str,
    parsed: Mapping[str, Any],
    input_sha256: str,
    source_sha256: str,
    retrieval_mode: str = 'hybrid',
    _ports: Dependencies,
) -> dict[str, Any]:
    retrieval_query = "\n".join(
        [
            str(parsed["natural_language"]),
            str(parsed["threat_model"]),
            *[str(item) for item in parsed["security_goals"]],
            str(parsed["modeling_notes"]),
        ]
    )
    retrieval_modes = {
        "hybrid": (True, "hybrid", True),
        "hybrid_no_graph": (False, "hybrid", True),
        "bm25_only": (False, "bm25_only", False),
        "vector_only": (False, "vector_only", False),
        "chunk_only": (False, "chunk_only", False),
    }
    if retrieval_mode in retrieval_modes:
        graph_enabled, channel_mode, model_first_enabled = retrieval_modes[retrieval_mode]
        retrieval_context = self.rag.retrieve(
            query=retrieval_query,
            obligation_ids=["O_sim", "O_live_theta", "O_pres_snd", "O_proof"],
            top_k_per_obligation=2,
            max_total_hits=8,
            graph_enabled=graph_enabled,
            channel_mode=channel_mode,
            model_first_enabled=model_first_enabled,
        )
    elif retrieval_mode == "closed_book":
        retrieval_context = {
            "schema_version": "3.0",
            "retriever": "closed-book-ablation-v1",
            "corpus_hash": self.rag.corpus_hash,
            "query_sha256": _ports._sha256_text(retrieval_query),
            "obligation_ids": ["O_sim", "O_live_theta", "O_pres_snd", "O_proof"],
            "category_filter": [],
            "property_family_filter": [],
            "query_expansion": "",
            "fusion": {"method": "disabled_for_ablation"},
            "channels": {},
            "routed": [],
            "hits": [],
        }
    else:  # pragma: no cover - caller validates this closed enum
        raise ValueError("unsupported retrieval_mode")
    return {
        "schema_version": "1.0",
        "request_id": request_id,
        "task": "natural-language-to-protocol-ir-to-tamarin",
        "generation_mode": "vost_cot",
        "supported_modes": ["vost_cot", "structured_cot", "two_stage"],
        "input_sha256": input_sha256,
        "source_sha256": source_sha256,
        "instructions": [
            "Analyze requirements and ambiguities as a validated structured artifact; do not expose private free-form chain-of-thought.",
            "Plan focused obligation-aware retrieval queries and retain provenance.",
            "Interpret the protocol as Protocol IR without emitting Tamarin code.",
            "Validate the IR deterministically; invalid IR must not reach code generation.",
            "Create and validate a rule-level TamarinPlan covering every transition, lemma, and leaf obligation.",
            "Generate typed rule AST units and PropertyAST only from the validated IR and TamarinPlan; the backend compiles every lemma and renders the complete .spthy model deterministically.",
            "Emit explicit action facts for executability, security lemmas, and semantic auditing.",
            "Action facts emitted by the same rule occur at one timepoint; never require a strict order between them.",
            "When a witness requires strict event order, use separate rules connected by a linear state fact.",
            "Before returning, check that every exists-trace witness is reachable under the generated rules.",
            "Do not claim a proof; the backend checker will verify any generated model.",
            "Return JSON following output_contract exactly.",
        ],
        "input_packet": {
            "protocol_description": parsed["natural_language"],
            "threat_model": parsed["threat_model"],
            "security_goals": parsed["security_goals"],
            "modeling_notes": parsed["modeling_notes"],
        },
        "retrieval_context": retrieval_context,
        "retrieval_binding": {
            "retriever": retrieval_context["retriever"],
            "corpus_hash": retrieval_context["corpus_hash"],
            "query_sha256": retrieval_context["query_sha256"],
            "hit_count": len(retrieval_context["hits"]),
        },
        "stage_contracts": {
            "interpretation": {
                "output": {"protocol_ir": _ports.protocol_ir_contract(parsed)},
                "fail_closed": True,
                "max_validation_attempts": 3,
            },
            "code_generation": {
                "input": "validated protocol_ir and TamarinPlan plus source-attributed retrieval context",
                "output": {
                    "codegen_units": "typed rule AST list; exact planned-rule bijection",
                    "property_ast": "typed security-property document; exact planned-lemma bijection",
                    "explanation": "string; short modeling rationale",
                    "diagnostics": "string[]",
                    "assumptions": "string[]",
                },
                "backend_renderer": "typed-ast-deterministic-v1",
                "raw_source_from_model_forbidden": True,
            },
        },
        "output_contract": {
            "model_spthy": "string; complete Tamarin theory rendered by the backend",
            "confirmed_ir": "object; backend-validated Protocol IR from stage 1",
            "ir_validation": "object; deterministic stage-1 validation report",
            "codegen_units": "list; validated rules plus backend-compiled lemma AST units",
            "codegen_validation": "object; deterministic typed-unit validation report",
            "property_ast": "object; validated model-supplied property semantics",
            "property_ast_validation": "object; deterministic property validation report",
            "generation_pipeline": "object; stage hashes and call counts",
            "explanation": "string; short modeling rationale",
            "diagnostics": "string[]; known limitations or unresolved ambiguities",
            "assumptions": "string[]; explicit assumptions used by the model",
        },
        "callback": {
            "method": "POST",
            "path": f"/api/generation-requests/{request_id}/agent-result",
            "token_header": "X-Sylph-TR-Agent-Token",
            "enabled": bool(self.agent_token),
        },
    }


def create_generation_request(
    self,
    payload: Mapping[str, Any],
    *,
    _ports: Dependencies,
) -> dict[str, Any]:
    parsed = self._parse_generation_input(payload)
    retrieval_mode = payload.get("retrieval_mode", "hybrid")
    if retrieval_mode not in {
        "hybrid", "hybrid_no_graph", "closed_book", "bm25_only",
        "vector_only", "chunk_only",
    }:
        raise ValueError("retrieval_mode is invalid")
    request_id = uuid.uuid4().hex[:24]
    source_sha256 = _ports._sha256_text(parsed["natural_language"])
    input_sha256 = _ports._canonical_hash(parsed)
    prompt_bundle = self._build_prompt_bundle(
        request_id=request_id,
        parsed=parsed,
        input_sha256=input_sha256,
        source_sha256=source_sha256,
        retrieval_mode=str(retrieval_mode),
    )
    now = _ports._utc_now()
    request = _ports.GenerationRequest(
        request_id=request_id,
        state="awaiting_agent",
        created_at=now,
        updated_at=now,
        natural_language=parsed["natural_language"],
        threat_model=parsed["threat_model"],
        security_goals=list(parsed["security_goals"]),
        modeling_notes=parsed["modeling_notes"],
        source_sha256=source_sha256,
        input_sha256=input_sha256,
        prompt_bundle=prompt_bundle,
    )
    with self._lock:
        self._generation_requests[request.request_id] = request
        self._write_generation_request(request)
        return request.public_dict()


def get_generation_request(self, request_id: str, *, _ports: Dependencies) -> dict[str, Any] | None:
    with self._lock:
        request = self._generation_requests.get(request_id)
        return None if request is None else request.public_dict()


def _authorize_agent(self, supplied_token: str | None, *, _ports: Dependencies) -> None:
    if not self.agent_token:
        raise _ports.AgentAuthorizationError(
            "trusted generation agent endpoint is disabled; configure "
            "SYLPH_TR_AGENT_TOKEN"
        )
    if not isinstance(supplied_token, str) or not hmac.compare_digest(
        supplied_token,
        self.agent_token,
    ):
        raise _ports.AgentAuthorizationError("invalid generation agent token")


def _parse_generation_agent_result(
    self,
    payload: Mapping[str, Any],
    *,
    _ports: Dependencies,
) -> dict[str, Any]:
    model_spthy = payload.get("model_spthy")
    if not isinstance(model_spthy, str) or not model_spthy.strip():
        raise ValueError("model_spthy must be a non-empty string")
    if len(model_spthy.encode("utf-8")) > _ports.MAX_CANDIDATE_BYTES:
        raise ValueError("model_spthy exceeds 5 MiB")
    confirmed_ir = payload.get("confirmed_ir", {})
    if not isinstance(confirmed_ir, (dict, list, str)):
        raise ValueError("confirmed_ir must be an object, list, or string")
    explanation = payload.get("explanation", "")
    if not isinstance(explanation, str) or len(explanation) > 10_000:
        raise ValueError("explanation must be a bounded string")
    diagnostics = payload.get("diagnostics", [])
    if not isinstance(diagnostics, list) or any(
        not isinstance(item, str) or len(item) > 1_000 for item in diagnostics
    ):
        raise ValueError("diagnostics must be a bounded string list")
    assumptions = payload.get("assumptions", [])
    if not isinstance(assumptions, list) or any(
        not isinstance(item, str) or len(item) > 1_000 for item in assumptions
    ):
        raise ValueError("assumptions must be a bounded string list")
    ir_validation = payload.get("ir_validation")
    if ir_validation is not None and not isinstance(ir_validation, Mapping):
        raise ValueError("ir_validation must be an object")
    generation_pipeline = payload.get("generation_pipeline")
    if generation_pipeline is not None and not isinstance(
        generation_pipeline, Mapping
    ):
        raise ValueError("generation_pipeline must be an object")
    structured_fields: dict[str, Any] = {}
    for field_name in (
        "requirement_analysis",
        "requirement_validation",
        "tamarin_plan",
        "tamarin_plan_validation",
        "property_ast",
        "property_ast_validation",
        "tamarin_verification",
        "proof_state",
        "repair_diagnosis",
        "test_time_search",
    ):
        value = payload.get(field_name)
        if value is not None and not isinstance(value, Mapping):
            raise ValueError(f"{field_name} must be an object")
        if isinstance(value, Mapping):
            structured_fields[field_name] = dict(value)
    retrieval_plan = payload.get("retrieval_plan")
    if retrieval_plan is not None and not isinstance(retrieval_plan, list):
        raise ValueError("retrieval_plan must be a list")
    if isinstance(retrieval_plan, list):
        structured_fields["retrieval_plan"] = list(retrieval_plan)
    for field_name in ("tamarin_feedback", "verification_rounds"):
        value = payload.get(field_name)
        if value is not None and (
            not isinstance(value, list)
            or any(not isinstance(item, Mapping) for item in value)
        ):
            raise ValueError(f"{field_name} must be an object list")
        if isinstance(value, list):
            structured_fields[field_name] = [dict(item) for item in value]
    codegen_units = payload.get("codegen_units")
    if codegen_units is not None and not isinstance(codegen_units, list):
        raise ValueError("codegen_units must be a list")
    codegen_validation = payload.get("codegen_validation")
    if codegen_validation is not None and not isinstance(
        codegen_validation, Mapping
    ):
        raise ValueError("codegen_validation must be an object")
    return {
        "model_spthy": model_spthy,
        "confirmed_ir": confirmed_ir,
        "explanation": explanation,
        "diagnostics": diagnostics,
        "assumptions": assumptions,
        **(
            {"ir_validation": dict(ir_validation)}
            if isinstance(ir_validation, Mapping)
            else {}
        ),
        **(
            {"generation_pipeline": dict(generation_pipeline)}
            if isinstance(generation_pipeline, Mapping)
            else {}
        ),
        **structured_fields,
        **(
            {"codegen_units": list(codegen_units)}
            if isinstance(codegen_units, list)
            else {}
        ),
        **(
            {"codegen_validation": dict(codegen_validation)}
            if isinstance(codegen_validation, Mapping)
            else {}
        ),
    }


def _apply_generation_agent_result(
    self,
    request_id: str,
    payload: Mapping[str, Any],
    *,
    received_via: str = 'agent_callback',
    _ports: Dependencies,
) -> dict[str, Any]:
    parsed = self._parse_generation_agent_result(payload)
    with self._lock:
        request = self._generation_requests.get(request_id)
        if request is None:
            raise _ports.GenerationRequestNotFoundError(request_id)
        request.agent_result = {
            "schema_version": "1.0",
            "received_at": _ports._utc_now(),
            "received_via": received_via,
            **parsed,
            "source_sha256": request.source_sha256,
            "ir_sha256": _ports._canonical_hash(parsed["confirmed_ir"]),
            "model_sha256": _ports._sha256_text(parsed["model_spthy"]),
        }
        request.state = "agent_result_received"
        request.updated_at = _ports._utc_now()
        request.error = None
        self._write_generation_request(request)
        return request.public_dict()


def record_generation_agent_result(
    self,
    request_id: str,
    payload: Mapping[str, Any],
    *,
    agent_token: str | None,
    _ports: Dependencies,
) -> dict[str, Any]:
    self._authorize_agent(agent_token)
    return self._apply_generation_agent_result(request_id, payload)
