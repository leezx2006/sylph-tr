"""Verifier-conditioned retrieval for online generation and causal repair.

Retrieval is deliberately advisory.  It can change the proposal shown to a
model, but it cannot authorize an action, mutate the online state, change a
PropertyAST, or turn a failed Tamarin result into a successful one.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any, Mapping, Protocol, Sequence


VERIFIED_KNOWLEDGE_UNIT_VERSION = "sylph-tr.verified-knowledge-unit/1.0"
VERIFIER_CONDITIONED_RAG_VERSION = "sylph-tr.verifier-conditioned-rag/1.0"


def _canonical_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()


def _identifier_tokens(value: str) -> tuple[str, ...]:
    tokens = re.findall(r"[a-z0-9]+", value.lower())
    return tuple(token for token in tokens if len(token) >= 4)


def _bounded_text(value: Any, limit: int = 3_500) -> str:
    text = str(value or "").strip()
    return text if len(text) <= limit else f"{text[:limit]}\n[truncated]"


class RetrievalBackend(Protocol):
    def retrieve(self, **kwargs: Any) -> Mapping[str, Any]: ...


@dataclass(frozen=True, slots=True)
class RetrievalScope:
    """Evaluation isolation and context limits for a retrieval call."""

    evaluation_case_id: str = ""
    excluded_source_sha256: tuple[str, ...] = ()
    excluded_path_tokens: tuple[str, ...] = ()
    benchmark_isolation_required: bool = False
    max_total_hits: int = 6
    context_token_budget: int = 1_800

    def __post_init__(self) -> None:
        if not 1 <= self.max_total_hits <= 20:
            raise ValueError("max_total_hits must be 1..20")
        if not 128 <= self.context_token_budget <= 12_000:
            raise ValueError("context_token_budget must be 128..12000")
        for digest in self.excluded_source_sha256:
            if not re.fullmatch(r"[0-9a-f]{64}", digest.lower()):
                raise ValueError("excluded_source_sha256 values must be SHA-256 hex strings")
        if self.benchmark_isolation_required:
            if not self.evaluation_case_id.strip():
                raise ValueError("benchmark retrieval requires a non-empty evaluation_case_id")
            if not self.excluded_source_sha256:
                raise ValueError("benchmark retrieval requires exact excluded source hashes")

    @classmethod
    def from_value(cls, value: "RetrievalScope | Mapping[str, Any] | None") -> "RetrievalScope":
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        return cls(
            evaluation_case_id=str(value.get("evaluation_case_id", "")).strip(),
            excluded_source_sha256=tuple(
                str(row).lower() for row in value.get("excluded_source_sha256", ())
            ),
            excluded_path_tokens=tuple(
                str(row).lower() for row in value.get("excluded_path_tokens", ())
            ),
            benchmark_isolation_required=bool(
                value.get("benchmark_isolation_required", False)
            ),
            max_total_hits=int(value.get("max_total_hits", 6)),
            context_token_budget=int(value.get("context_token_budget", 1_800)),
        )

    def to_data(self) -> dict[str, Any]:
        return {
            "evaluation_case_id": self.evaluation_case_id,
            "excluded_source_sha256": list(self.excluded_source_sha256),
            "excluded_path_tokens": list(self.excluded_path_tokens),
            "benchmark_isolation_required": self.benchmark_isolation_required,
            "isolation_ready": bool(
                self.evaluation_case_id and self.excluded_source_sha256
            ),
            "max_total_hits": self.max_total_hits,
            "context_token_budget": self.context_token_budget,
        }


class VerifierConditionedRag:
    """Adapt the production hybrid retriever to verifier-driven decisions."""

    def __init__(self, backend: RetrievalBackend) -> None:
        self.backend = backend

    def retrieve_online_action(
        self,
        *,
        requirement: str,
        state: Any,
        constraints: Mapping[str, Any],
        last_feedback: Mapping[str, Any] | None,
        recommended_operation: str | None,
        scope: RetrievalScope | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        state_data = state.to_data() if hasattr(state, "to_data") else dict(state)
        diagnostics = [
            str(row.get("code") or row.get("keyword") or row.get("message") or "")
            for row in constraints.get("provisional_diagnostics", [])
            if isinstance(row, Mapping)
        ]
        if last_feedback:
            diagnostics.extend(
                str(row.get("code") or row.get("keyword") or row.get("message") or "")
                for row in last_feedback.get("diagnostics", [])
                if isinstance(row, Mapping)
            )
        blockers = [str(row) for row in constraints.get("blocking_obligations", [])]
        draft = state_data.get("draft_rule") or {}
        query_parts = [
            "stage online Tamarin IR action",
            f"requirement {requirement}",
            f"recommended operation {recommended_operation or 'none'}",
            f"allowed operations {' '.join(map(str, constraints.get('allowed_operations', [])))}",
            f"blocking obligations {' '.join(blockers) or 'none'}",
            f"constraint diagnostics {' '.join(row for row in diagnostics if row) or 'none'}",
            f"declared facts {' '.join(str(row.get('name', '')) for row in state_data.get('fact_signatures', []) if isinstance(row, Mapping))}",
            f"draft rule {draft.get('name', 'none') if isinstance(draft, Mapping) else 'none'}",
            f"last rejection {(last_feedback or {}).get('reason', 'none')}",
            "need a type-correct scope-correct producer-consumer and event-order pattern",
        ]
        trigger = {
            "recommended_operation": recommended_operation,
            "blocking_obligations": blockers,
            "diagnostic_codes": sorted(set(row for row in diagnostics if row)),
        }
        binding = {
            "state_sha256": state_data.get("state_sha256") or _canonical_hash(state_data),
            "constraints_sha256": _canonical_hash(constraints),
            "last_feedback_sha256": _canonical_hash(last_feedback) if last_feedback else None,
        }
        return self._retrieve(
            stage="online_action",
            query="\n".join(query_parts),
            trigger=trigger,
            binding=binding,
            obligation_ids=("O_sim", "O_cov", "O_proof", "Tamarin_check"),
            categories=("rule_templates", "trace_witness_templates", "syntax_grammar"),
            property_families=(),
            scope=RetrievalScope.from_value(scope),
        )

    def retrieve_security_repair(
        self,
        *,
        protocol_ast: Mapping[str, Any],
        property_ast: Mapping[str, Any],
        result: Mapping[str, Any],
        scope: RetrievalScope | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        failed = [
            row
            for row in result.get("proofs", [])
            if isinstance(row, Mapping) and str(row.get("status", "")) != "verified"
        ]
        lemmas = [str(row.get("lemma", "")) for row in failed]
        constraint_codes: list[str] = []
        attack_rules: list[str] = []
        for row in failed:
            constraint_codes.extend(
                str(item.get("code") or item.get("keyword") or item)
                for item in row.get("constraints", [])
                if isinstance(item, (str, Mapping))
            )
            trace = row.get("attack_trace")
            if isinstance(trace, Mapping):
                attack_rules.extend(str(item) for item in trace.get("rule_sequence", []))
        causal_rules: list[str] = []
        rollback_points: list[str] = []
        for analysis in result.get("causal_analyses", []):
            if not isinstance(analysis, Mapping):
                continue
            slice_data = analysis.get("backward_slice") or analysis.get("slice") or {}
            if isinstance(slice_data, Mapping):
                causal_rules.extend(
                    str(row) for row in slice_data.get("rule_names", slice_data.get("rules", []))
                )
            rollback = analysis.get("rollback") or analysis.get("rollback_point") or {}
            if isinstance(rollback, Mapping):
                rollback_points.extend(
                    str(rollback.get(key, "")) for key in ("rule_name", "action_id", "reason")
                )
        goals = property_ast.get("properties", property_ast.get("lemmas", []))
        query = "\n".join(
            [
                "stage Tamarin counterexample causal repair",
                f"pipeline status {result.get('status', 'unknown')}",
                f"failed lemmas {' '.join(lemmas) or 'none'}",
                f"constraint diagnostics {' '.join(constraint_codes) or 'none'}",
                f"attack rule sequence {' '.join(attack_rules) or 'none'}",
                f"conservative backward slice {' '.join(causal_rules) or 'none'}",
                f"auditable rollback evidence {' '.join(row for row in rollback_points if row) or 'none'}",
                f"security goals {json.dumps(goals, ensure_ascii=False, sort_keys=True)}",
                "need a minimal protocol-rule repair preserving untouched requirements, executability, and frozen properties",
            ]
        )
        families = self._property_families(property_ast, lemmas)
        trigger = {
            "failed_lemmas": lemmas,
            "constraint_codes": sorted(set(constraint_codes)),
            "attack_rule_sequence": attack_rules,
            "conservative_slice_rules": sorted(set(causal_rules)),
            "rollback_points": [row for row in rollback_points if row],
        }
        binding = {
            "protocol_ast_sha256": _canonical_hash(protocol_ast),
            "property_ast_sha256": _canonical_hash(property_ast),
            "verification_result_sha256": result.get("result_sha256") or _canonical_hash(result),
        }
        return self._retrieve(
            stage="security_repair",
            query=query,
            trigger=trigger,
            binding=binding,
            obligation_ids=("O_pres_snd", "O_live_theta", "O_proof", "Tamarin_check"),
            categories=("property_templates", "protocol_case_studies", "rule_templates"),
            property_families=families,
            scope=RetrievalScope.from_value(scope),
        )

    @staticmethod
    def _property_families(
        property_ast: Mapping[str, Any], lemma_names: Sequence[str]
    ) -> tuple[str, ...]:
        text = json.dumps(property_ast, ensure_ascii=False).lower() + " " + " ".join(lemma_names).lower()
        families: list[str] = []
        if any(token in text for token in ("secret", "confidential")):
            families.append("secrecy")
        if any(token in text for token in ("auth", "agree", "commit", "running")):
            families.append("authentication")
        if any(token in text for token in ("execut", "reachab", "exists-trace")):
            families.append("reachability")
        return tuple(families)

    def _retrieve(
        self,
        *,
        stage: str,
        query: str,
        trigger: Mapping[str, Any],
        binding: Mapping[str, Any],
        obligation_ids: Sequence[str],
        categories: Sequence[str],
        property_families: Sequence[str],
        scope: RetrievalScope,
    ) -> dict[str, Any]:
        raw = dict(
            self.backend.retrieve(
                query=query,
                obligation_ids=obligation_ids,
                categories=categories,
                property_families=property_families,
                top_k_per_obligation=2,
                max_total_hits=scope.max_total_hits,
                graph_enabled=True,
                graph_rerank=True,
                source_diversity=True,
                max_chunks_per_model=1,
                context_token_budget=scope.context_token_budget,
            )
        )
        units: list[dict[str, Any]] = []
        rejections: list[dict[str, str]] = []
        for rank, hit in enumerate(raw.get("hits", []), 1):
            if not isinstance(hit, Mapping):
                rejections.append({"reason": "malformed_hit", "source": ""})
                continue
            reason = self._exclusion_reason(hit, scope)
            if reason:
                rejections.append(
                    {"reason": reason, "source": str(hit.get("source_path", ""))}
                )
                continue
            content = _bounded_text(hit.get("text"))
            source_hash = str(hit.get("source_sha256", "")).lower()
            if not content or not re.fullmatch(r"[0-9a-f]{64}", source_hash):
                rejections.append(
                    {"reason": "missing_content_or_source_hash", "source": str(hit.get("source_path", ""))}
                )
                continue
            verification_status = str(hit.get("tamarin_status", "")).lower()
            if not verification_status:
                verification_status = (
                    "machine_verified_template"
                    if hit.get("context_type") == "property_template" and hit.get("verified") is True
                    else "governed_reference"
                )
            unit_body = {
                "schema_version": VERIFIED_KNOWLEDGE_UNIT_VERSION,
                "unit_id": str(hit.get("chunk_id") or hit.get("template_id") or f"hit-{rank}"),
                "rank": rank,
                "kind": str(hit.get("kind") or hit.get("context_type") or "reference"),
                "title": _bounded_text(hit.get("title"), 300),
                "content": content,
                "applicability": {
                    "stage": stage,
                    "obligation_ids": list(obligation_ids),
                    "property_families": list(property_families),
                },
                "evidence": {
                    "source_path": str(hit.get("source_path", "")),
                    "source_sha256": source_hash,
                    "source_tier": hit.get("source_tier"),
                    "verification_status": verification_status,
                    "governance": hit.get("governance", {}),
                },
                "authority": "retrieval_guidance_only",
            }
            units.append({**unit_body, "unit_sha256": _canonical_hash(unit_body)})
        prompt_context = {
            "stage": stage,
            "trigger": dict(trigger),
            "knowledge_units": units,
            "usage_policy": [
                "use a unit only when its preconditions match the current state",
                "adapt identifiers through the typed IR; never copy undeclared identifiers",
                "retrieval cannot authorize an action or patch",
                "all actions remain subject to the online checker and all repairs to Tamarin re-verification",
            ],
            "claim_boundary": (
                "These units are proposal guidance, not proof evidence. A governed reference may be "
                "useful without being machine-verified; the authoritative result comes from the checkers."
            ),
        }
        backend_evidence = {
            "schema_version": raw.get("schema_version"),
            "retriever": raw.get("retriever"),
            "corpus_hash": raw.get("corpus_hash"),
            "query_sha256": raw.get("query_sha256"),
            "graph_hash": raw.get("graph_hash"),
            "graph_context_hash": raw.get("graph_context_hash"),
            "governance": raw.get("governance", {}),
        }
        body = {
            "schema_version": VERIFIER_CONDITIONED_RAG_VERSION,
            "stage": stage,
            "query": query,
            "query_sha256": _canonical_hash(query),
            "trigger": dict(trigger),
            "binding": dict(binding),
            "scope": scope.to_data(),
            "backend_evidence": backend_evidence,
            "backend_evidence_sha256": _canonical_hash(backend_evidence),
            "knowledge_units": units,
            "selected_unit_count": len(units),
            "leakage_filter": {
                "fail_closed": True,
                "rejected_count": len(rejections),
                "rejections": rejections,
            },
            "prompt_context": prompt_context,
            "prompt_context_sha256": _canonical_hash(prompt_context),
            "authority": "advisory_only",
        }
        return {**body, "retrieval_sha256": _canonical_hash(body)}

    @staticmethod
    def _exclusion_reason(hit: Mapping[str, Any], scope: RetrievalScope) -> str:
        source_hash = str(hit.get("source_sha256", "")).lower()
        if source_hash in set(scope.excluded_source_sha256):
            return "excluded_source_hash"
        searchable = " ".join(
            str(hit.get(key, "")) for key in ("source_path", "title", "chunk_id", "model_id")
        ).lower()
        if any(token and token in searchable for token in scope.excluded_path_tokens):
            return "excluded_path_token"
        case_tokens = _identifier_tokens(scope.evaluation_case_id)
        searchable_tokens = set(_identifier_tokens(searchable))
        if case_tokens and len(case_tokens) >= 2 and set(case_tokens).issubset(searchable_tokens):
            return "same_evaluation_case"
        normalized_case = re.sub(r"[^a-z0-9]+", "", scope.evaluation_case_id.lower())
        normalized_searchable = re.sub(r"[^a-z0-9]+", "", searchable)
        if len(normalized_case) >= 8 and normalized_case in normalized_searchable:
            return "same_evaluation_case"
        return ""


__all__ = [
    "RetrievalBackend",
    "RetrievalScope",
    "VERIFIED_KNOWLEDGE_UNIT_VERSION",
    "VERIFIER_CONDITIONED_RAG_VERSION",
    "VerifierConditionedRag",
]
