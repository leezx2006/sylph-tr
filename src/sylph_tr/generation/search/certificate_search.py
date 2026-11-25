"""Host-owned certificate gate for actual canonical search candidates.

The candidate compiler proposes the target. The independent surface lowering
reads those actual bytes; only Lean-checked stable witnesses may prune its
committed prefixes. This is neither graph-search completeness nor protocol
security, and a checked static prefix never grants final acceptance.
"""
from dataclasses import dataclass, replace

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.online_constraint_engine import ProofBackedConstraintEngine
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.verification.lean_kernel_client import LeanKernelClient, LeanKernelError

# Preserve the historical host compiler override seam. An overridden proposer
# must execute; it cannot be silently bypassed by a request-local proposal.
_DEFAULT_COMPILER = compile_semantic_action_plan


@dataclass(frozen=True)
class CanonicalCertificateSearch:
    engine: ProofBackedConstraintEngine | None
    contract_sha256: str
    branch_id: str
    cancelled: object = None
    search_budget: object = None

    def __call__(self, materialized, candidate_id):
        from sylph_tr.execution.budget import check_execution_deadline, ExecutionBudgetExceeded
        from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
        from sylph_tr.verification.canonical_kernel_bridge import lower_candidate, BridgeRejected
        report = None
        try:
            check_execution_deadline()
            if self.cancelled is not None and self.cancelled():
                raise TaskCancelledError("canonical certificate search cancelled")
            engine = self.engine
            if engine is None:
                from sylph_tr.verification.canonical_kernel_bridge import discover_canonical_kernel
                try:
                    engine = ProofBackedConstraintEngine(discover_canonical_kernel())
                except Exception as exc:
                    raise LeanKernelError("canonical search kernel unavailable: " + str(exc), status="kernel_unavailable") from exc
            environment = materialized["augmented_requirement_environment"]
            plan = materialized["semantic_action_plan"]
            # This invocation generates the actual target; it is not the
            # independent checker's reconstruction of an expected answer.
            from sylph_tr.generation.planning.compiled_candidate import CompiledCandidate
            reused_proposal = (isinstance(materialized, CompiledCandidate)
                               and compile_semantic_action_plan is _DEFAULT_COMPILER)
            projection = (materialized.actual_compiler_proposal() if reused_proposal else
                          compile_semantic_action_plan(plan, environment))
            lowered = lower_candidate(environment, plan, compiled_protocol=projection["compiled_protocol"],
                                      contract_sha256=self.contract_sha256)
            final = lowered["state"]
            current = replace(final, sealed_rules=(), draft_rule=None, holes=0,
                              revision=0, parent_sha256=None, completed=False)
            states = [current]
            for rule in final.sealed_rules:
                current = current.advance(draft_rule=rule, holes=1)
                states.append(current)
                current = current.advance(sealed_rules=current.sealed_rules + (rule,), draft_rule=None, holes=0)
                states.append(current)
            report = engine.check_candidate_states(states, contract_sha256=self.contract_sha256,
                branch_id=self.branch_id + ":" + candidate_id,
                parent_branch_sha256=canonical_sha256({"root_branch_id": self.branch_id, "contract_sha256": self.contract_sha256}),
                cancelled=self.cancelled,
                remaining_seconds=self.search_budget.remaining_seconds if self.search_budget is not None else None)
            if self.search_budget is not None:
                self.search_budget.check()
            check_execution_deadline()
            report["candidate_id"] = candidate_id
            report['compiler_proposal_reused'] = reused_proposal
            report['compiler_proposer_invocations'] = 0 if reused_proposal else 1
            report['independent_lowerings'] = 1
            report['cached_proof_reused'] = False
            report["lowering_binding"] = lowered["binding"]
            report["prefix_scope"] = "actual_materialized_candidate_draft_and_sealed_rule_prefixes; not partial graph enumeration"
            return report
        except Exception as exc:
            reason = ("cancelled" if isinstance(exc, TaskCancelledError) else "budget_exhausted" if isinstance(exc, ExecutionBudgetExceeded)
                      else "unsupported" if isinstance(exc, BridgeRejected) and exc.unsupported else getattr(exc, "status", "candidate_check_failed"))
            stopped = {"schema_version": "sylph-tr.certificate-search-check/2.0", "candidate_id": candidate_id,
                    "disposition": "stop", "branch_prunable": False, "stop_reason": reason,
                    "diagnostic": str(exc), "checks": [], "kernel_invocations": 0, "kernel_check_attempts": 0,
                    "kernel_process_calls": 0, "kernel_executions": [],
                    "proof_authority": "none", "prefix_scope": "lowering_or_resource_stop_not_noncompletability"}
            if report is not None:
                for key in ("checks", "kernel_invocations", "kernel_check_attempts", "kernel_process_calls", "kernel_executions"):
                    stopped[key] = report.get(key, stopped[key])
            else:
                execution = getattr(exc, "execution", None)
                if isinstance(execution, dict):
                    stopped["kernel_process_calls"] = stopped["kernel_invocations"] = execution.get("kernel_process_calls", 0)
                    stopped["kernel_executions"] = [execution]
            return stopped


def make_canonical_certificate_search(*, contract_sha256, branch_id, engine=None, cancelled=None, search_budget=None):
    if engine is not None and not isinstance(engine, ProofBackedConstraintEngine):
        raise ValueError("host canonical search requires a ProofBackedConstraintEngine")
    return CanonicalCertificateSearch(engine, contract_sha256, branch_id, cancelled, search_budget)
