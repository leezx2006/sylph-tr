"""Independent certificate consumption and viable-prefix protection.

Control doubles explicitly have no formal authority. The marked real test
executes installed Lean and fails, rather than skipping, if it is unavailable.
"""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
from unittest.mock import patch

import pytest

from sylph_tr.generation.direct_tamarin_actions import DecisionStatus, DirectDecision, apply_direct_action
from sylph_tr.generation.direct_tamarin_state import DirectTamarinState, new_direct_tamarin_state
from sylph_tr.generation.direct_tamarin_types import BinderDecl, FactKind, FactOccurrence, FactSignature, RuleFragment, RulePosition, TamSort, VariableTerm
from sylph_tr.generation.online_constraint_engine import ProofBackedConstraintEngine, check_with_constraints, generate_dynamic_constraints
from sylph_tr.generation.stable_certificates import (StableCertificate, StableCertificateKind, StableCertificateCache,
    bind_stable_certificate, find_stable_certificates, stable_certificate_binding, verify_stable_certificate)
from sylph_tr.verification.lean_kernel_client import LeanKernelClient, LeanKernelError
from sylph_tr.evaluation.execution_budget import ExecutionBudget, ExecutionBudgetExceeded, execution_budget_scope
from unit.test_direct_tamarin_generator import PythonOracleKernel, action


ROOT = Path(__file__).resolve().parents[2]
CONTRACT = "c" * 64


class UnitKernel(PythonOracleKernel):
    """Controlled independent-check boundary; not Lean or prover evidence."""
    def __init__(self, answer=True, error=None):
        self.answer, self.error, self.calls = answer, error, 0

    def checker_identity(self):
        return {"identity_sha256": "e" * 64, "kind": "explicit_unit_control_only"}

    def verify_certificate(self, state, certificate):
        self.calls += 1
        if self.error:
            raise self.error
        return self.answer if verify_stable_certificate(state, certificate) else False


def unbound_sealed():
    signature = FactSignature(1, "Evt", 1, False, FactKind.ORDINARY)
    fact = FactOccurrence(1, RulePosition.ACTION, signature, (VariableTerm(9, TamSort.MESSAGE),))
    return DirectTamarinState("SealedBad", fact_signatures=(signature,), sealed_rules=(RuleFragment(1, "R", (), (fact,)),))


def inspect(engine, states, **kwargs):
    return engine.check_candidate_states(states, contract_sha256=CONTRACT, branch_id="workflow:branch-a", **kwargs)


def proposal_for(state, kernel):
    binding = stable_certificate_binding(state, contract_sha256=CONTRACT, branch_id="workflow:branch-a",
        parent_branch_sha256=None, checker_identity_sha256=kernel.checker_identity()["identity_sha256"])
    return bind_stable_certificate(find_stable_certificates(state)[0], binding)


def test_unchecked_witness_cannot_empty_action_schema_or_authorize_pruning():
    state = unbound_sealed()
    assert "OpenRule" in generate_dynamic_constraints(state).allowed_operations
    result = check_with_constraints(state, action("OpenRule", rule_id=2, name="Other"))
    assert result["branch_prunable"] is False
    assert result["decision_class"] == "stable_error_witness_unchecked"


def test_empty_certificate_inventory_cannot_vacuously_authorize_branch_rejection():
    state = new_direct_tamarin_state("Safe")
    forged = DirectDecision(DecisionStatus.BRANCH_REJECTED, state, certificates=())
    with patch("sylph_tr.generation.online_constraint_engine.apply_direct_action", return_value=forged):
        with pytest.raises(LeanKernelError, match="no independently checked"):
            ProofBackedConstraintEngine(UnitKernel()).check(state, action("Finish"))


def test_draft_can_add_binder_and_fresh_origin_then_finish_without_false_prune():
    kernel = UnitKernel()
    engine = ProofBackedConstraintEngine(kernel)
    state = new_direct_tamarin_state("Completable")
    for operation in [action("DeclareFact", fact_id=1, name="Fr", arity=1, persistent=False, kind="fresh"),
                      action("DeclareFact", fact_id=2, name="Evt", arity=1, persistent=False, kind="ordinary"),
                      action("OpenRule", rule_id=1, name="R"),
                      action("AddAction", fact_id=2, arguments=[{"kind": "variable", "binder_id": 9, "sort": "fresh"}])]:
        state = apply_direct_action(state, operation).state
    report = inspect(engine, [state])
    assert report["disposition"] == "continue" and report["branch_prunable"] is False
    assert "direct.variable.unbound" in report["checks"][0]["open_obligations"]
    assert kernel.calls == 0
    for operation in [action("DeclareBinder", binder_id=9, name="n", sort="fresh"),
                      action("AddPremise", fact_id=1, arguments=[{"kind": "variable", "binder_id": 9, "sort": "fresh"}]),
                      action("SealRule"), action("Finish")]:
        checked = engine.check(state, operation)
        assert checked["status"] in {"accept", "finish_ready"}
        state = DirectTamarinState.from_data(checked["state"])
    assert state.completed


def test_missing_future_producer_remains_an_open_obligation_not_a_stable_error():
    st = FactSignature(1, "St", 1, False, FactKind.ORDINARY)
    incoming = FactSignature(2, "In", 1, False, FactKind.INPUT)
    binder = BinderDecl(1, "x", TamSort.MESSAGE)
    variable = VariableTerm(1, TamSort.MESSAGE)
    consumer = RuleFragment(1, "Consume", (binder,), (FactOccurrence(1, RulePosition.PREMISE, st, (variable,)),))
    state = DirectTamarinState("FutureProducer", fact_signatures=(st, incoming), sealed_rules=(consumer,))
    report = inspect(ProofBackedConstraintEngine(UnitKernel()), [state])
    assert report["disposition"] == "continue"
    assert "producer:fact:1" in report["checks"][0]["open_obligations"]
    producer = RuleFragment(2, "Produce", (binder,), (FactOccurrence(2, RulePosition.PREMISE, incoming, (variable,)),
        FactOccurrence(2, RulePosition.CONCLUSION, st, (variable,))))
    completed = state.advance(sealed_rules=state.sealed_rules + (producer,))
    assert ProofBackedConstraintEngine(UnitKernel()).check(completed, action("Finish"))["status"] == "finish_ready"


@pytest.mark.parametrize("field,value", [("branch_id", "workflow:branch-b"), ("contract_sha256", "a" * 64),
    ("state_sha256", "d" * 64), ("state_parent_sha256", "b" * 64), ("semantics_version", "old"), ("checker_identity_sha256", "f" * 64)])
def test_rehashed_cross_branch_contract_parent_or_version_replay_cannot_prune(field, value):
    from sylph_tr.generation.direct_tamarin_types import canonical_sha256
    state, kernel = unbound_sealed(), UnitKernel()
    proposal = proposal_for(state, kernel)
    proposal["binding"][field] = value
    proposal["certificate_sha256"] = canonical_sha256({k: v for k, v in proposal.items() if k != "certificate_sha256"})
    report = inspect(ProofBackedConstraintEngine(kernel), [state], cached_certificates=[proposal])
    assert report["disposition"] == "stop" and report["branch_prunable"] is False
    assert kernel.calls == 0


@pytest.mark.parametrize("answer", [False, None, 1, "true"])
def test_only_exact_independent_true_can_authorize_a_stable_prune(answer):
    report = inspect(ProofBackedConstraintEngine(UnitKernel(answer)), [unbound_sealed()])
    assert report["disposition"] == "stop" and report["branch_prunable"] is False


@pytest.mark.parametrize("error,reason", [(LeanKernelError("late", status="timeout"), "timeout"),
    (LeanKernelError("missing", status="unavailable"), "unavailable"),
    (ExecutionBudgetExceeded("no more"), "budget_exhausted")])
def test_resource_and_tool_failures_stop_without_claiming_static_impossibility(error, reason):
    report = inspect(ProofBackedConstraintEngine(UnitKernel(error=error)), [unbound_sealed()])
    assert report["disposition"] == "stop" and report["branch_prunable"] is False
    assert report["stop_reason"] == reason


def test_cancellation_after_kernel_answer_does_not_commit_a_prune():
    kernel = UnitKernel()
    report = inspect(ProofBackedConstraintEngine(kernel), [unbound_sealed()], cancelled=lambda: kernel.calls > 0)
    assert report["stop_reason"] == "cancelled" and report["branch_prunable"] is False


def test_persisted_witness_is_rechecked_instead_of_reusing_previous_success(tmp_path):
    state, kernel = unbound_sealed(), UnitKernel()
    cache = StableCertificateCache(tmp_path)
    first = inspect(ProofBackedConstraintEngine(kernel, cache), [state])
    assert first["branch_prunable"] is True and kernel.calls > 0
    restored = UnitKernel(answer=False)
    report = inspect(ProofBackedConstraintEngine(restored, StableCertificateCache(tmp_path)), [state])
    assert restored.calls == 1 and report["branch_prunable"] is False
    assert report["disposition"] == "stop"


def test_reordered_or_reparented_prefix_inventory_cannot_inherit_a_prune():
    state, kernel = unbound_sealed(), UnitKernel()
    unrelated = new_direct_tamarin_state("AnotherRoot")
    report = inspect(ProofBackedConstraintEngine(kernel), [state, unrelated])
    assert report["disposition"] == "stop" and report["branch_prunable"] is False
    assert kernel.calls == 0


def test_parallel_branches_have_separate_cache_bindings_and_cannot_replay_results(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    state = unbound_sealed()
    cache = StableCertificateCache(tmp_path)
    def run(branch):
        return ProofBackedConstraintEngine(UnitKernel(), cache).check_candidate_states(
            [state], contract_sha256=CONTRACT, branch_id=branch)
    with ThreadPoolExecutor(max_workers=2) as executor:
        left, right = list(executor.map(run, ["branch-a", "branch-b"]))
    assert left["branch_prunable"] and right["branch_prunable"]
    assert len(list(tmp_path.glob("*.json"))) == 2
    old = left["checks"][0]["checked_certificates"][0]["proposal"]
    kernel = UnitKernel()
    replayed = ProofBackedConstraintEngine(kernel, cache).check_candidate_states(
        [state], contract_sha256=CONTRACT, branch_id="branch-b", cached_certificates=[old])
    assert replayed["disposition"] == "stop" and not replayed["branch_prunable"]
    assert kernel.calls == 0


@pytest.mark.parametrize("mutation", [lambda p: p.update(passed=True),
    lambda p: p["certificate"].update(kind="future_unknown_kind"),
    lambda p: p["certificate"].update(binder_id=1_000_001),
    lambda p: p["certificate"].update(kind={"malicious": ["nested"]}),
    lambda p: p.update(certificate_sha256={"bad": "not-a-digest"})])
def test_malicious_or_unknown_certificate_structure_is_rejected_before_kernel(mutation):
    state, kernel = unbound_sealed(), UnitKernel()
    package = proposal_for(state, kernel)
    mutation(package)
    report = inspect(ProofBackedConstraintEngine(kernel), [state], cached_certificates=[package])
    assert report["disposition"] == "stop" and not report["branch_prunable"]
    assert kernel.calls == 0


def test_bad_certificate_content_and_boolean_index_never_reach_kernel():
    state, kernel = unbound_sealed(), UnitKernel()
    bad = StableCertificate(StableCertificateKind.UNBOUND_VARIABLE, occurrence_index=True, binder_id=9)
    with patch("sylph_tr.generation.online_constraint_engine.find_stable_certificates", return_value=(bad,)):
        report = inspect(ProofBackedConstraintEngine(kernel), [state])
    assert report["disposition"] == "stop" and kernel.calls == 0
    assert report["branch_prunable"] is False


def test_actual_goal_candidate_loop_consumes_gate_and_tool_stop_does_not_exhaust_other_designs():
    from sylph_tr.generation.search.signature_operator_search import synthesize_signature_operator_graph
    from unit.test_signature_goal_search import signature_goal
    calls = []
    def gate(materialized, candidate_id):
        assert materialized["semantic_action_plan"]["steps"]
        calls.append(candidate_id)
        return {"disposition": "stop", "branch_prunable": False, "stop_reason": "unavailable", "diagnostic": "unit missing kernel"}
    result = synthesize_signature_operator_graph(signature_goal(), candidate_kernel_checker=gate)
    assert len(calls) == 1
    assert result["supported"] is False
    assert result["goal_search"]["certificate_search_check"]["branch_prunable"] is False
    assert result["diagnostics"][0]["code"] == "signature_goal.kernel_check_stopped"


@pytest.mark.parametrize("input_kind", ["goal", "environment"])
def test_actual_candidate_target_mutation_is_checked_and_next_candidate_survives(input_kind):
    _assert_actual_candidate_target_mutation(input_kind, UnitKernel())


def _assert_actual_candidate_target_mutation(input_kind, kernel, *, can_authorize=True):
    import sylph_tr.generation.search.certificate_search as adapter
    from sylph_tr.generation.search.signature_operator_search import synthesize_signature_operator_graph
    from unit.test_signature_goal_search import signature_goal
    from unit.test_signature_operator_search import _renamed_signature_environment
    root = signature_goal() if input_kind == "goal" else _renamed_signature_environment()
    if input_kind == "environment":
        root["states"].append({"id": "declaredProofPending", "owner": "Authority", "access_roles": ["Authority"],
            "persistent": False, "initial": False, "fields": ["authority_nonce"]})
    compiler = adapter.compile_semantic_action_plan
    proposals, reports = [], []
    def compiler_drift(plan, environment):
        projection = compiler(plan, environment)
        proposals.append(projection)
        if len(proposals) == 1:
            projection = deepcopy(projection)
            source = projection["compiled_protocol"]["model_spthy"]
            projection["compiled_protocol"]["model_spthy"] = source.rsplit("end", 1)[0] + (
                "rule InjectedFresh:\n  [ In(~orphan) ] --[]-> [ Out(~orphan) ]\n\nend\n")
        return projection
    checker = adapter.CanonicalCertificateSearch(ProofBackedConstraintEngine(kernel), CONTRACT, "unit:workflow")
    def gate(materialized, candidate_id):
        report = checker(materialized, candidate_id)
        reports.append(report)
        return report
    with patch.object(adapter, "compile_semantic_action_plan", side_effect=compiler_drift):
        result = synthesize_signature_operator_graph(root, candidate_kernel_checker=gate)
    if not can_authorize:
        assert reports[0]["disposition"] == "stop" and not reports[0]["branch_prunable"]
        assert "real Lean transport authority" in reports[0]["diagnostic"]
        assert len(reports) == 1 and result["supported"] is False
        return
    assert reports[0]["branch_prunable"] is True, reports[0]
    real = isinstance(kernel, LeanKernelClient)
    assert reports[0]["proof_authority"] == ("lean_static_stable_error_only" if real else "none_test_double")
    assert reports[0]["kernel_check_attempts"] > 0
    assert (reports[0]["kernel_process_calls"] > 0) is real
    assert any(row["disposition"] == "semantic_prune" for row in reports[0]["checks"])
    assert result["supported"] is True, result.get("diagnostics")
    assert len(reports) >= 2 and reports[-1]["disposition"] == "continue"
    assert reports[-1]["candidate_id"] != reports[0]["candidate_id"]
    assert reports[-1]["branch_prunable"] is False
    assert reports[-1]["checks"][-1]["open_obligations"] == []
    assert result["proof_authority"] == "none"


@pytest.mark.kernel_transport_boundary
def test_synthetic_checker_cannot_authorize_semantic_pruning_of_a_valid_stable_witness():
    kernel = UnitKernel()
    report = inspect(ProofBackedConstraintEngine(kernel), [unbound_sealed()])
    assert report["disposition"] == "stop" and report["branch_prunable"] is False
    assert "real Lean transport authority" in report["diagnostic"]
    assert report["kernel_process_calls"] == 0


@pytest.mark.kernel_transport_boundary
def test_synthetic_checker_cannot_remove_actual_canonical_candidate_then_continue():
    _assert_actual_candidate_target_mutation("goal", UnitKernel(), can_authorize=False)


def test_missing_kernel_discovery_is_a_structured_stop_at_actual_retrieval_search_boundary():
    from sylph_tr.generation.search.retrieval_search import search_with_retrieval_context
    from unit.test_signature_goal_search import signature_goal
    with patch("sylph_tr.verification.canonical_kernel_bridge.discover_canonical_kernel", side_effect=LeanKernelError("unit unavailable")):
        result = search_with_retrieval_context(signature_goal(), canonical_kernel_check=True,
            canonical_contract_sha256=CONTRACT, canonical_branch_id="unit:missing")
    composition = result["composition"]
    report = composition["goal_search"]["certificate_search_check"]
    assert report["disposition"] == "stop" and report["branch_prunable"] is False
    assert report["stop_reason"] == "kernel_unavailable"
    assert result["search_receipt"]["kernel_search_enabled"] is True
    assert len(composition["goal_search"]["owner_attempts"]) == 1


def test_nested_certificate_checks_use_remaining_search_time_without_reset():
    from sylph_tr.generation.search.search_budget import SearchBudget, SearchLimits
    clock, timeouts = [0.0], []
    budget = SearchBudget(SearchLimits(timeout_seconds=5), clock=lambda: clock[0])
    class TimedUnitKernel(UnitKernel):
        def verify_certificate_checked(self, state, certificate, *, cancelled, timeout_seconds):
            timeouts.append(timeout_seconds)
            self.calls += 1
            clock[0] += 0.75
            return {"status": "checked", "value": verify_stable_certificate(state, certificate),
                    "execution": {"kernel_process_calls": 0, "authority": "unit_control_only"}}
    with budget.run():
        clock[0] = 3.0
        report = inspect(ProofBackedConstraintEngine(TimedUnitKernel()), [unbound_sealed()], remaining_seconds=budget.remaining_seconds)
    assert timeouts == [2.0, 1.25]
    assert report["branch_prunable"] is True and report["proof_authority"] == "none_test_double"


@pytest.mark.parametrize("overrun", [False, True])
def test_kernel_transport_clamps_global_and_search_deadline_and_keeps_dispatch_count(tmp_path, overrun):
    import sylph_tr.runtime.providers.cancellable_process as transport
    kernel = LeanKernelClient(ROOT / "formal", sys.executable, timeout_seconds=30)
    clock, timeouts = [0.0], []
    def process(command, **kwargs):
        timeouts.append(kwargs["timeout"])
        clock[0] += 5 if overrun else 0.1
        return subprocess.CompletedProcess(command, 0, '"SYLPH_TR_LEAN_VERSION:4.33.0"\ntrue\n', '')
    budget = ExecutionBudget("unit", 10, 0, 0, clock=lambda: clock[0])
    with patch.object(transport, "run_cancellable_process", side_effect=process):
        if overrun:
            with pytest.raises(ExecutionBudgetExceeded) as error:
                with execution_budget_scope(budget):
                    clock[0] = 6
                    kernel.evaluate_bool_checked("", "true", timeout_seconds=3)
            assert error.value.execution["kernel_process_calls"] == 1
            assert error.value.execution["status"] == "budget_exhausted"
        else:
            with execution_budget_scope(budget):
                clock[0] = 6
                result = kernel.evaluate_bool_checked("", "true", timeout_seconds=3)
            assert result["execution"]["kernel_process_calls"] == 1
    assert timeouts == [3]


def test_native_kernel_cancellation_reclaims_process_after_marker_handshake(tmp_path):
    from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
    marker = tmp_path / "started"
    script = tmp_path / "owned.py"
    script.write_text("import pathlib,time\npathlib.Path(" + repr(str(marker)) + ").write_text('started')\ntime.sleep(30)\n", encoding="utf-8")
    if sys.platform == "win32":
        executable = tmp_path / "unit-lean.cmd"
        executable.write_text('@"' + sys.executable + '" "' + str(script) + '"\n', encoding="utf-8")
    else:
        executable = tmp_path / "unit-lean"
        executable.write_text('#!/bin/sh\nexec "' + sys.executable + '" "' + str(script) + '"\n')
        executable.chmod(0o700)
    kernel = LeanKernelClient(ROOT / "formal", str(executable), timeout_seconds=30)
    cancel = threading.Event()
    errors = []
    def run():
        try:
            kernel.evaluate_bool_checked("", "true", cancelled=cancel.is_set)
        except Exception as exc:
            errors.append(exc)
    worker = threading.Thread(target=run)
    worker.start()
    deadline = time.monotonic() + 5
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    try:
        assert marker.exists(), "actual owned child must start before cancellation is tested"
    finally:
        cancel.set()
        worker.join(timeout=4)
    assert not worker.is_alive()
    assert len(errors) == 1 and isinstance(errors[0], TaskCancelledError)
    assert errors[0].execution["kernel_process_calls"] == 1


@pytest.mark.real_lean
def test_installed_lean_checks_a_real_stable_witness_and_rejects_wrong_content():
    from sylph_tr.verification.canonical_kernel_bridge import discover_canonical_kernel
    kernel = discover_canonical_kernel()
    state = unbound_sealed()
    result = inspect(ProofBackedConstraintEngine(kernel), [state])
    assert result["branch_prunable"] is True, result
    checked = result["checks"][0]["checked_certificates"][0]["verification"]
    assert checked["execution"]["lean_version"] == "4.33.0"
    assert checked["probe_sha256"]
    bad = StableCertificate(StableCertificateKind.UNBOUND_VARIABLE, occurrence_index=0, binder_id=77)
    assert kernel.verify_certificate(state, bad) is False


@pytest.mark.real_lean
def test_real_lean_search_consumes_actual_target_certificate_before_next_candidate():
    from sylph_tr.verification.canonical_kernel_bridge import discover_canonical_kernel
    kernel = discover_canonical_kernel()
    _assert_actual_candidate_target_mutation("goal", kernel)


@pytest.mark.real_lean
def test_real_lean_cancel_reclaims_the_host_selected_process_after_marker(tmp_path):
    from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
    from sylph_tr.verification.canonical_kernel_bridge import discover_canonical_kernel
    kernel = replace(discover_canonical_kernel(), timeout_seconds=40)
    known_wsl = sys.platform == "win32" and Path(kernel.lake_path).name.lower() == "lake-wsl.cmd"
    marker = tmp_path / "lean-started"
    done = tmp_path / "lean-finished"
    def probe_path(path):
        value = str(path.resolve())
        if known_wsl:
            assert len(value) >= 3 and value[1] == ":", "the known WSL wrapper requires a Windows drive-qualified path"
            return "/mnt/" + value[0].lower() + "/" + value[3:].replace("\\", "/")
        return value
    delay_ms = 20000 if known_wsl else 2000
    cancel, errors = threading.Event(), []
    declarations = ('def cancellationWitness : IO Bool := do\n  IO.FS.writeFile '
        + json.dumps(probe_path(marker), ensure_ascii=False) + ' "started"\n  IO.sleep '
        + str(delay_ms) + '\n  IO.FS.writeFile ' + json.dumps(probe_path(done), ensure_ascii=False) + ' "finished"\n  pure true')
    def run():
        try:
            kernel.evaluate_bool_checked(declarations, "cancellationWitness", cancelled=cancel.is_set)
        except Exception as exc:
            errors.append(exc)
    worker = threading.Thread(target=run)
    worker.start()
    deadline = time.monotonic() + 30
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.025)
    observed_start = time.monotonic()
    try:
        assert marker.exists(), "actual Lean execution must reach its marker"
    finally:
        cancel.set()
        worker.join(timeout=8)
    assert not worker.is_alive()
    assert len(errors) == 1 and isinstance(errors[0], TaskCancelledError), errors
    receipt = errors[0].execution
    assert receipt["kernel_process_calls"] == 1
    if known_wsl:
        assert receipt["process_lifetime_guard"] == "wsl_owned_group_with_host_lease_and_monotonic_timeout"
        assert receipt["supervisor_receipt"]["reason"] in {"host_cancelled_or_disconnected", "nonce_and_birth_bound_cleanup_completed"}
    else:
        # Wait beyond the child's uncancelled write deadline, so merely marking
        # the worker cancelled while leaving native Lean alive cannot pass.
        while time.monotonic() < observed_start + delay_ms / 1000 + 0.5:
            time.sleep(0.025)
        assert not done.exists(), "native Lean survived cancellation and wrote its delayed completion marker"
    assert not done.exists()
