"""Retired v3 workflow compatibility and historical result finalization.

Current generation uses semantic_action with a reviewed public host task.
The configuration and result finalizer remain importable for historical audit;
the execution entrypoint refuses without loading catalogs or creating artifacts.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from sylph_tr.compat.legacy_v3 import LegacyV3RetiredError
from sylph_tr.hashing import canonical_sha256


SelectionProvider = Callable[[Mapping[str, Any]], Mapping[str, Any]]
ProgressCallback = Callable[[Mapping[str, Any]], None]


@dataclass(frozen=True, slots=True)
class SemanticV3WorkflowConfig:
    tamarin: str
    artifact_dir: Path
    proof_store_dir: Path
    rule_seal_timeout_seconds: float = 180.0
    static_timeout_seconds: float = 180.0
    proof_timeout_seconds: float = 180.0
    tamarin_extra_args: tuple[str, ...] = ("--derivcheck-timeout=120",)
    blind_benchmark: bool = False
    cross_family_rag: bool = True
    online_feedback_enabled: bool = True
    counterexample_repair_enabled: bool = True
    max_selection_rounds: int = 3
    rag_mode: str = "family_external"


def _terminal(
    *,
    run_id: str,
    status: str,
    body: Mapping[str, Any],
) -> dict[str, Any]:
    result = {
        "schema_version": "sylph-tr.semantic-v3-canonical-workflow/1.0",
        "workflow_kind": "semantic_v3",
        "run_id": run_id,
        "status": status,
        "accepted": False,
        "semantic_fidelity_passed": False,
        "executability_proved": False,
        "security_goal_proved": False,
        **dict(body),
    }
    material = {key: value for key, value in result.items() if key != "result_sha256"}
    result["result_sha256"] = canonical_sha256(material)
    from sylph_tr.acceptance.strict_verdict import finalize_result_acceptance
    return finalize_result_acceptance(result)


def run_semantic_v3_workflow(
    *,
    run_id: str,
    pilot_id: str,
    natural_language_requirement: str,
    selection_provider: SelectionProvider,
    config: SemanticV3WorkflowConfig,
    excluded_family_ids: tuple[str, ...] = (),
    cancelled: Callable[[], bool] | None = None,
    on_progress: ProgressCallback | None = None,
) -> dict[str, Any]:
    """Refuse legacy execution before processing inputs or external resources."""
    raise LegacyV3RetiredError()


__all__ = [
    "SelectionProvider",
    "SemanticV3WorkflowConfig",
    "run_semantic_v3_workflow",
]
