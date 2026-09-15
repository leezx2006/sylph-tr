"""Narrow borrowed capabilities; no new locks, pools, stores or trust authority.

The composition root alone binds runtime methods. Stages receive explicit
callbacks, not the runtime object or a forwarding __getattr__ proxy.
"""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence
from sylph_tr.generation.planning.semantic_action_plan import RequirementEnvironment
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob


class GenerateChat(Protocol):
    def __call__(self, *, messages: list[dict[str, str]], model: str,
                 temperature: float, max_tokens: int, timeout_seconds: int,
                 response_schema: Mapping[str, Any] | None = None,
                 schema_name: str = 'sylph_tr_response') -> Mapping[str, Any]: ...


class SearchCandidate(Protocol):
    def __call__(self, job: CanonicalWorkflowJob, search_input: Mapping[str, Any], *,
                 retrieval: Mapping[str, Any], synthesis_constraints: Mapping[str, Any]) -> dict[str, Any]: ...


class BuildRetrieval(Protocol):
    """The service owns policy resolution; callers supply public query context only."""
    def __call__(self, job: CanonicalWorkflowJob, *, phase: str, natural_language: str,
                 requirement_environment: RequirementEnvironment | Mapping[str, Any] | None = None,
                 plan: Mapping[str, Any] | None = None, failed_step_id: str | None = None,
                 atomic_only: bool = False, related_step_ids: Sequence[str] = (),
                 search_root: Mapping[str, Any] | None = None, excluded_family_ids: Sequence[str] = (),
                 ranking_mode: str = "bm25_rrf", suppress_retrieval: bool = False) -> dict[str, Any]: ...


class EvaluateCandidate(Protocol):
    """Revalidate against the CURRENT environment, including after CEGIS."""
    def __call__(self, candidate: Mapping[str, Any],
                 current_environment: RequirementEnvironment | None = None,
                 current_composition: Mapping[str, Any] | None = None) -> dict[str, Any]: ...


class RepairCandidate(Protocol):
    def __call__(self, candidate_plan: Mapping[str, Any], candidate_result: Mapping[str, Any],
                 current_environment: RequirementEnvironment | None = None
                 ) -> tuple[dict[str, Any], dict[str, Any]]: ...


class ModelCallContext(Protocol):
    retrieval_payload: Mapping[str, Any]
    node: str
    purpose: str
    round_index: int


class UpdateJob(Protocol):
    def __call__(self, workflow_id: str, **changes: Any) -> None: ...


@dataclass(frozen=True)
class GenerationHost:
    _build_workflow_retrieval: BuildRetrieval
    _call_generation_chat: GenerateChat
    _extract_deepseek_result: Callable[[Mapping[str, Any]], dict[str, Any]]
    _model_call_context: ModelCallContext
    _model_ledger_snapshot: Callable[[str], dict[str, Any]]
    _search_workflow_candidate: SearchCandidate
    _update_workflow_job: UpdateJob
    _workflow_prompt_guidance: Callable[[CanonicalWorkflowJob, Mapping[str, Any]], dict[str, Any]]


@dataclass(frozen=True)
class VerificationHost:
    _run_bound_semantic_pipeline: Callable[..., dict[str, Any]]
    _update_workflow_job: UpdateJob
    artifacts_root: Path
    tamarin: str | None


@dataclass(frozen=True)
class CompletionHost:
    _model_ledger_snapshot: Callable[[str], dict[str, Any]]
    _update_workflow_job: UpdateJob
