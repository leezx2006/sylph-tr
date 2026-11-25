"""Strategy selection around existing canonical repair branches, never a second executor."""
from copy import deepcopy
import hashlib
from pathlib import Path
import time

from sylph_tr.generation.repair.repair_policy import PolicyLedger
from sylph_tr.generation.repair.repair_policy import normalize_config
from sylph_tr.hashing import canonical_sha256
from sylph_tr.source_layout import source_path


def validate_policy_input(raw, *, benchmark=False, task_mode="synthesize_new", fixed_plan=None):
    config = normalize_config(raw)
    if config["mode"] != "off" and (benchmark or task_mode != "synthesize_new" or fixed_plan is not None):
        raise ValueError("repair_policy.scope: first release is development synthesis only; frozen/benchmark inputs cannot learn")
    return config


def _incomplete_verifier_feedback(result):
    """Inspect host verifier reports, not just the outer pipeline stage.

    In particular proof_rejected may wrap a timeout rather than an attack.
    This is a conservative reward/eligibility guard, not proof validation.
    """
    labels = set()
    pending = [result.get(name) for name in ("proofs", "static_check", "rule_seal_report")]
    while pending:
        row = pending.pop()
        if isinstance(row, list):
            pending.extend(row)
        elif isinstance(row, dict):
            status = row.get("status")
            if status in {"tool_error", "evidence_binding_rejected"}:
                labels.add("tool_error")
            elif status in {"paused", "cancelled", "interrupted"}:
                labels.add("interrupted")
            elif status == "timeout":
                labels.add("timeout")
            elif status in {"unknown", "pending", "running", "incomplete"}:
                labels.add("missing_evidence")
            elif "return_code" in row and row["return_code"] != 0:
                labels.add("tool_error")
            pending.extend(value for value in row.values() if isinstance(value, (dict, list)))
    return next((label for label in ("tool_error", "interrupted", "missing_evidence", "timeout") if label in labels), None)


class RepairPolicySession:
    """Optional per-lineage journal. Cross-layer and stop policy remain host-owned.

    A checkpoint arm means regenerating under the validated environment and a
    hash-bound action checkpoint, NOT rollback to a proved legal trace prefix.
    Existing global-repair eligibility must also hold. Learning is limited to
    one host task lineage; there is no corpus/global-model import interface.
    """
    def __init__(self, runtime, job, *, checkpoint_validator=None, source_fingerprints=None):
        self.runtime, self.job, self.active = runtime, job, None
        self.checkpoint_validator = checkpoint_validator
        config = validate_policy_input(job.repair_policy, benchmark=job.benchmark_mode,
            task_mode=job.task_mode, fixed_plan=job.fixed_semantic_action_plan)
        self.store = None
        if config["mode"] == "off":
            return
        prior = (job.result or {}).get("repair_policy") or {}
        if any(d.get("context", {}).get("workflow_id") == job.workflow_id for d in prior.get("decisions", [])):
            raise ValueError("repair_policy.reentry: persisted decisions require an explicit retry")
        owner = runtime._workflow_search_budget_owners.get(job.workflow_id, job.workflow_id)
        files = [source_path("sylph_tr.benchmark." + name.removesuffix(".py")) for name in ("server.py", "runtime_semantic_execution.py",
                 "runtime_retrieval.py", "runtime_repair_policy.py", "runtime_provider.py", "codex_cli_provider.py",
                 "runtime_semantic_admission.py", "runtime_recovery.py", "runtime_workflow_lifecycle.py", "workflow_models.py")]
        files += [source_path("sylph_tr.generation." + name.removesuffix(".py")) for name in ("repair_policy.py", "semantic_action_plan.py",
                  "semantic_action_elaboration.py", "semantic_action_schema.py", "property_ast.py")]
        files.append(source_path('sylph_tr.compiler.semantic_evidence'))
        files.extend(source_path('sylph_tr.requirements.' + name)
                     for name in ('source_semantics', 'source_behavior', 'source_secrecy'))
        tamarin_path = Path(str(runtime.tamarin or ""))
        rag_policy = runtime._rag_policy(job)
        binding = {"lineage": owner, "source_sha256": canonical_sha256(job.natural_language),
            "document_sha256": canonical_sha256(job.document_contract),
            "host_contract": canonical_sha256(runtime._contract_store.load(owner)),
            "provider": job.provider, "model": job.model, "reasoning": job.reasoning_effort,
            "limits": [job.model_timeout_seconds, job.rule_seal_timeout_seconds, job.static_timeout_seconds,
                       job.proof_timeout_seconds, runtime.security.max_model_calls_per_workflow],
            "rag": [job.text_rag_enabled, job.excluded_family_ids, rag_policy.policy_sha256 if rag_policy else None],
            "sources": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
            "canonical_sources": source_fingerprints() if source_fingerprints else None,
            "verifier_launcher": {"configured": str(runtime.tamarin),
                "sha256": hashlib.sha256(tamarin_path.read_bytes()).hexdigest() if tamarin_path.is_file() else None},
            "tool_identity_scope": "configured_launcher_not_attestation_of_remote_prover_or_model_weights"}
        namespace = canonical_sha256({"binding": binding, "config": config})[:24]
        self.store = PolicyLedger(runtime.artifacts_root / "repair-policies" / namespace / "policy.sqlite3",
                                  binding=binding, config=config)
        # An uncertain in-flight external call is not safely replayable. Resume
        # of the proof queue is separate; repair re-entry needs an explicit new
        # retry workflow, preserving the same budget lineage.
        if any(d["context"]["workflow_id"] == job.workflow_id for d in self.store.summary()["decisions"]):
            raise ValueError("repair_policy.reentry: existing decisions require an explicit retry; do not repeat model calls")

    def begin(self, *, phase, attempt, plan, result, environment, cancelled, local_allowed=False,
              checkpoint_allowed=False):
        baseline = "checkpoint" if phase == "global" else "retrieve_local" if self.job.text_rag_enabled else "local"
        if self.store is None:
            return baseline
        if self.active is not None:
            raise ValueError("repair_policy.pending: previous outcome must be recorded first")
        if phase == "global":
            # Hash binding is necessary but not itself a legal-prefix proof.
            cp = self.job.semantic_action_checkpoint
            if not checkpoint_allowed or not isinstance(cp, dict) or self.checkpoint_validator is None:
                raise ValueError("repair_policy.checkpoint: validated candidate checkpoint required")
            validated = self.checkpoint_validator(cp, source_text=self.job.natural_language,
                                                   requirement_environment=environment)
            if validated["semantic_action_plan_sha256"] != canonical_sha256(plan):
                raise ValueError("repair_policy.checkpoint: current candidate differs from checkpoint")
        calls = self.runtime._model_ledger_snapshot(self.job.workflow_id).get("model_call_records", [])
        limit = min(7, self.runtime.security.max_model_calls_per_workflow)
        diagnostic = result.get("diagnostic") or {}
        context = {"workflow_id": self.job.workflow_id, "candidate_sha256": canonical_sha256(plan),
            "environment_sha256": canonical_sha256(environment), "failure_code": str(diagnostic.get("code", "")),
            "failure_stage": result.get("status"), "local_allowed": local_allowed,
            "retrieval_allowed": self.job.text_rag_enabled, "checkpoint_allowed": checkpoint_allowed,
            "cancelled": bool(cancelled), "budget_remaining": max(0, limit - len(calls)),
            "tool_error": (result.get("status") in {"tool_error", "evidence_binding_rejected"}
                           or _incomplete_verifier_feedback(result) is not None),
            "needs_clarification": bool((self.job.document_contract or {}).get("ambiguities")),
            "operator_owned": self.job.executable_operator_mode,
            "step_count": len(plan.get("steps", [])), "affected_steps": 1 if local_allowed else len(plan.get("steps", [])),
            "attempt_count": attempt}
        decision = self.store.begin(f"{phase}:{attempt}", context=context, baseline=baseline)
        self.active = {"decision": decision, "before": deepcopy(result), "started": time.monotonic(),
                       "calls_before": len(calls), "environment_sha256": canonical_sha256(environment)}
        self._publish()
        return decision["executed"]

    def finish(self, *, plan, result, environment, outcome="evaluated", scope_preserved=True):
        if self.store is None or self.active is None:
            return
        active = self.active
        status = result.get("status")
        incomplete = _incomplete_verifier_feedback(result)
        label = "no_progress"
        if outcome in {"tool_error", "interrupted"}:
            label = outcome
        elif status in {"tool_error", "evidence_binding_rejected", "failed", "unknown"}:
            label = "tool_error" if status != "unknown" else "missing_evidence"
        elif status in {"timeout", "paused", "cancelled"}:
            label = "timeout" if status == "timeout" else "interrupted"
        elif incomplete:
            label = incomplete
        elif outcome == "patch_rejected" or not scope_preserved or canonical_sha256(environment) != active["environment_sha256"]:
            label = "regression"
        elif status == "document_contract_rejected":
            label = "regression"
        elif outcome == "evaluated":
            ranks = {"semantic_action_rejected": 0, "rule_seal_rejected": 1, "static_rejected": 2,
                     "proof_rejected": 3, "verified": 4, "semantic_fidelity_required": 4}
            previous = ranks.get(active["before"].get("status"))
            current = ranks.get(status)
            document_ok = (self.job.document_contract is None or
                result.get("document_contract_check", {}).get("constraints_satisfied") is True)
            # No positive proof-stage reward from status alone or empty goals.
            proofs = result.get("proofs", [])
            proof_evidence = (current != 4 or (bool(proofs) and result.get("executability_proved") is True
                and result.get("security_goal_proved") is True and all(
                    isinstance(p, dict) and p.get("status") == "verified" and p.get("return_code") == 0 for p in proofs)))
            if previous is not None and current is not None:
                if current < previous:
                    label = "regression"
                elif current > previous and document_ok and proof_evidence:
                    label = "progress"
            else:
                label = "missing_evidence"
        elapsed = max(0., time.monotonic() - active["started"])
        after_calls = self.runtime._model_ledger_snapshot(self.job.workflow_id).get("model_call_records", [])
        calls_used = max(0, len(after_calls) - active["calls_before"])
        # Actual calls and elapsed time remain separate evidence; this bounded
        # proxy cost never changes an execution budget or a success endpoint.
        cost = min(1., .5 * calls_used / max(1, min(7, self.runtime.security.max_model_calls_per_workflow))
                   + .5 * elapsed / max(1, self.job.model_timeout_seconds + self.job.proof_timeout_seconds))
        evidence = {"before_candidate_sha256": active["decision"]["context"]["candidate_sha256"],
            "after_candidate_sha256": canonical_sha256(plan), "result_sha256": canonical_sha256(result),
            "environment_sha256": canonical_sha256(environment), "scope_preserved": scope_preserved,
            "outcome": outcome, "status": status, "calls_used": calls_used, "elapsed_seconds": elapsed,
            "authority": "structural_progress_proxy_not_fidelity_or_security_certificate"}
        self.store.finish(active["decision"]["id"], label=label, cost=cost, evidence=evidence)
        self.active = None
        self._publish()

    def interrupt(self, cancelled=False):
        if self.active:
            self.finish(plan={}, result={}, environment={}, outcome="interrupted" if cancelled else "tool_error")

    def summary(self):
        return self.store.summary() if self.store else None

    def _publish(self):
        self.runtime._update_workflow_job(self.job.workflow_id,
            result={**dict(self.job.result or {}), "repair_policy": self.summary()})
