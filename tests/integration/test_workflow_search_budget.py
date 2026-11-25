"""Offline workflow budget integration; no private catalog, model or prover."""
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from sylph_tr.benchmark import server as api
from sylph_tr.generation.search_budget import SearchBudget, SearchLimits, SearchStopped
from sylph_tr.hashing import canonical_sha256
from integration.test_retrieval_search_server import runtime
from unit.test_signature_goal_search import signature_goal
from unit.test_sketch_guidance import public_fixture
from current_requirements import current_import_fixture


def _goal_payload():
    return {"natural_language": "Authenticate Applicant to Authority.",
            "signature_goal": signature_goal(), "executable_operator_mode": True,
            "text_rag_enabled": False, "provider": "deepseek"}


def test_synchronous_goal_admission_records_actual_search_spending(runtime):
    # Dropping the synchronous admission budget must lose this persisted usage.
    job = runtime.start_semantic_action_workflow(_goal_payload())
    ledger_path = runtime._workflow_job_dir(job.workflow_id) / "search-budget.json"
    assert ledger_path.is_file(), "synchronous signature Goal search has no host budget ledger"
    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    assert ledger["budget"]["usage"]["expanded_nodes"] > 0
    assert ledger["budget"]["in_flight"] is False
    assert job.public_dict()["search_budget"]["usage"]["expanded_nodes"] > 0
    assert job.public_dict()["accepted"] is False


def test_synchronous_budget_exhaustion_is_a_terminal_task_not_an_exception(runtime, monkeypatch):
    # Admission is CPU search too; its stop must reach the caller as an honest
    # terminal task result without queuing generation or discarding the ledger.
    budget = SearchBudget(SearchLimits(max_branch_attempts=0))
    monkeypatch.setattr(api.ResourceSearchBudget, "for_candidates", lambda *_args, **_kwargs: budget)
    job = runtime.start_semantic_action_workflow(_goal_payload())
    assert job.state == "budget_exhausted"
    assert job.result["status"] == "budget_exhausted"
    assert job.public_dict()["accepted"] is False
    assert job.result["search_budget"]["usage"]["branch_attempts"] == 0


def test_native_admission_cutoff_is_a_terminal_task(runtime, monkeypatch):
    payload = _goal_payload()
    goal = payload["signature_goal"]
    goal["inputs"] = [{"value_id": f"field{i}", "kind": "request", "source": "initial",
                       "source_role": "Applicant" if i % 2 else "Authority"} for i in range(8)]
    goal["agreement_fields"] = [f"field{i}" for i in range(8)]
    search = api.search_with_retrieval_context

    def one_native_candidate(*args, **kwargs):
        return search(*args, **kwargs, max_candidates=1)

    monkeypatch.setattr(api, "search_with_retrieval_context", one_native_candidate)
    job = runtime.start_semantic_action_workflow(payload)
    assert job.state == "budget_exhausted"
    assert job.result["status"] == "budget_exhausted"
    assert job.public_dict()["accepted"] is False


def test_search_persists_in_flight_before_native_work_and_settles_after_stop(runtime, monkeypatch):
    budget = SearchBudget(SearchLimits(max_branch_attempts=0))
    monkeypatch.setattr(api.ResourceSearchBudget, "for_candidates", lambda *_args, **_kwargs: budget)
    search = api.search_with_retrieval_context
    observed = []

    def inspect_durable_marker(*args, **kwargs):
        paths = list((runtime.artifacts_root / "generation-workflows").glob("*/search-budget.json"))
        assert len(paths) == 1
        observed.append(json.loads(paths[0].read_text(encoding="utf-8"))["budget"]["in_flight"])
        return search(*args, **kwargs)

    monkeypatch.setattr(api, "search_with_retrieval_context", inspect_durable_marker)
    job = runtime.start_semantic_action_workflow(_goal_payload())
    assert observed == [True]
    ledger = json.loads((runtime._workflow_job_dir(job.workflow_id) / "search-budget.json").read_text(encoding="utf-8"))
    assert ledger["budget"]["in_flight"] is False
    assert ledger["budget"]["status"] == "budget_exhausted"


@pytest.mark.parametrize("entry", ["native", "workflow"])
def test_concurrent_owner_search_is_rejected_without_queued_duplicate_work(runtime, monkeypatch, entry):
    environment, _ = public_fixture()
    job = runtime.start_semantic_action_workflow({"natural_language": "Authenticate Alice to Bob.",
        "requirement_environment": current_import_fixture(environment, "Authenticate Alice to Bob."), "provider": "deepseek"})
    entered, release = threading.Event(), threading.Event()
    budget = SearchBudget(SearchLimits(max_branch_attempts=0))
    runtime._workflow_search_budgets[job.workflow_id] = budget
    search = api.search_with_retrieval_context
    packet = runtime._build_workflow_retrieval(job, phase="initial",
        natural_language=job.natural_language, atomic_only=True,
        requirement_environment=job.requirement_environment, search_root=signature_goal())

    def invoke():
        if entry == "native":
            return runtime._run_workflow_search(job.workflow_id, signature_goal())
        return runtime._search_workflow_candidate(job, signature_goal(),
            retrieval=packet, synthesis_constraints={})

    def hold_native_boundary(*args, **kwargs):
        entered.set()
        release.wait(3)
        return search(*args, **kwargs)

    monkeypatch.setattr(api, "search_with_retrieval_context", hold_native_boundary)
    with ThreadPoolExecutor(max_workers=1) as executor:
        running = executor.submit(invoke)
        assert entered.wait(3)
        try:
            with pytest.raises(ValueError, match="concurrent search"):
                invoke()
        finally:
            release.set()
        with pytest.raises(SearchStopped):
            running.result(timeout=3)


def test_second_runtime_cannot_reload_live_owner_or_spend_a_stale_allowance(runtime, monkeypatch):
    job = runtime.start_semantic_action_workflow(_goal_payload())
    initial_spending = job.result["search_budget"]["usage"]["expanded_nodes"]
    runtime._update_workflow_job(job.workflow_id, state="rejected")
    second = replace(runtime)
    monkeypatch.setattr(second, "_require_capability", lambda *_: None)
    monkeypatch.setattr(second._task_executor, "submit", lambda *_: None)
    try:
        with pytest.raises(ValueError, match="search budget.*lease"):
            second.retry_generation_workflow(job.workflow_id)
        runtime.close()
        retried = second.retry_generation_workflow(job.workflow_id)
        assert retried.result["search_budget"]["usage"]["expanded_nodes"] > initial_spending
    finally:
        second.close()


@pytest.mark.parametrize("damage", ["in_flight", "owner_binding"])
def test_incomplete_or_foreign_budget_ledger_cannot_restore(runtime, damage):
    environment, _ = public_fixture()
    job = runtime.start_semantic_action_workflow({
        "natural_language": "Authenticate Alice to Bob.",
        "requirement_environment": current_import_fixture(environment, "Authenticate Alice to Bob."), "executable_operator_mode": True,
        "text_rag_enabled": False, "provider": "deepseek"})
    runtime._update_workflow_job(job.workflow_id, state="interrupted")
    path = runtime._workflow_job_dir(job.workflow_id) / "search-budget.json"
    ledger = json.loads(path.read_text(encoding="utf-8"))
    if damage == "in_flight":
        ledger["budget"]["in_flight"] = True
        ledger["budget"]["snapshot_sha256"] = canonical_sha256({
            k: v for k, v in ledger["budget"].items() if k != "snapshot_sha256"})
    else:
        ledger["binding"]["natural_language_sha256"] = "0" * 64
    ledger["sha256"] = canonical_sha256({k: v for k, v in ledger.items() if k != "sha256"})
    path.write_text(json.dumps(ledger), encoding="utf-8")
    runtime._workflow_jobs.clear()
    runtime._workflow_search_budgets.clear()
    runtime._workflow_search_budget_owners.clear()
    runtime._restore_runtime_state()
    with pytest.raises(ValueError, match="search budget.*new task"):
        runtime.retry_generation_workflow(job.workflow_id)


def test_retry_and_restoration_keep_one_cumulative_search_allowance(runtime):
    # Copying a fresh ledger per retry allows an older parent to mint quota.
    original = runtime.start_semantic_action_workflow(_goal_payload())
    first_used = original.public_dict().get("search_budget", {}).get("usage", {}).get("expanded_nodes", 0)
    assert first_used > 0, "admission search did not spend a tracked allowance"
    runtime._update_workflow_job(original.workflow_id, state="rejected")
    retry = runtime.retry_generation_workflow(original.workflow_id)
    second_used = retry.public_dict()["search_budget"]["usage"]["expanded_nodes"]
    assert second_used > first_used
    runtime._update_workflow_job(retry.workflow_id, state="rejected")
    runtime._workflow_jobs.clear()
    runtime._workflow_search_budgets.clear()
    runtime._workflow_search_budget_owners.clear()
    runtime._restore_runtime_state()
    restored_retry = runtime.retry_generation_workflow(original.workflow_id)
    assert restored_retry.public_dict()["search_budget"]["usage"]["expanded_nodes"] > second_used
    snapshot = json.loads((runtime._workflow_job_dir(restored_retry.workflow_id) / "workflow.json").read_text(encoding="utf-8"))
    assert snapshot["_host_search_budget_owner"] == original.workflow_id
    assert not (runtime._workflow_job_dir(restored_retry.workflow_id) / "search-budget.json").exists()


def test_counterexample_search_keeps_initial_admission_spending(runtime):
    job = runtime.start_semantic_action_workflow(_goal_payload())
    initial_used = job.result["search_budget"]["usage"]["expanded_nodes"]
    packet = runtime._build_workflow_retrieval(job, phase="initial",
        natural_language=job.natural_language, atomic_only=True,
        requirement_environment=job.requirement_environment, search_root=job.signature_goal)
    first = runtime._search_workflow_candidate(job, job.signature_goal,
        retrieval=packet, synthesis_constraints={})
    first_used = job.result["search_budget"]["usage"]["expanded_nodes"]
    assert first["supported"] is True
    assert first_used > initial_used
    repair_packet = runtime._build_workflow_retrieval(job, phase="repair",
        natural_language=job.natural_language, atomic_only=True,
        requirement_environment=job.requirement_environment, search_root=job.signature_goal)
    runtime._search_workflow_candidate(job, job.signature_goal, retrieval=repair_packet,
        synthesis_constraints={"blocked_candidate_ids": [first["search"]["accepted_candidate_id"]]})
    assert job.result["search_budget"]["usage"]["expanded_nodes"] > first_used
    assert job.public_dict()["accepted"] is False


def test_caller_cannot_supply_search_allowance(runtime):
    environment, _ = public_fixture()
    with pytest.raises(ValueError, match="host authority"):
        runtime.start_semantic_action_workflow({"natural_language": "Authenticate Alice to Bob.",
            "requirement_environment": current_import_fixture(environment, "Authenticate Alice to Bob."), "provider": "deepseek",
            "search_budget": {"max_expanded_nodes": 999999999}})


def test_worker_search_observes_cancellation_set_after_retrieval(runtime, monkeypatch):
    # Missing the worker Event at the CPU-search boundary would instead search
    # successfully and reach the forbidden provider/proof boundary below.
    environment, _ = public_fixture()
    job = runtime.start_semantic_action_workflow({
        "natural_language": "Authenticate Alice to Bob.",
        "requirement_environment": current_import_fixture(environment, "Authenticate Alice to Bob."), "executable_operator_mode": True,
        "text_rag_enabled": False, "provider": "deepseek"})
    cancelled = threading.Event()
    retrieve = runtime._build_workflow_retrieval

    def cancel_at_action_search(*args, **kwargs):
        packet = retrieve(*args, **kwargs)
        if kwargs.get("requirement_environment"):
            cancelled.set()
        return packet

    def forbidden(*args, **kwargs):
        pytest.fail("cancelled CPU search reached a model or prover boundary")

    monkeypatch.setattr(runtime, "_build_workflow_retrieval", cancel_at_action_search)
    monkeypatch.setattr(api, "urlopen", forbidden)
    monkeypatch.setattr(api, "run_semantic_action_pipeline", forbidden)
    runtime._execute_semantic_action_workflow(job.workflow_id, cancelled)
    assert job.state == "cancelled", job.error
    assert job.result["search_budget"]["status"] == "cancelled"
    assert job.public_dict()["accepted"] is False


def test_legacy_workflow_without_budget_cannot_retry_with_fresh_allowance(runtime):
    # Old snapshots lack evidence of search spending. A retry must not mint a
    # new allowance merely because the historical in-memory object is absent.
    environment, _ = public_fixture()
    job = runtime.start_semantic_action_workflow({
        "natural_language": "Authenticate Alice to Bob.",
        "requirement_environment": current_import_fixture(environment, "Authenticate Alice to Bob."), "executable_operator_mode": True,
        "text_rag_enabled": False, "provider": "deepseek"})
    runtime._update_workflow_job(job.workflow_id, state="interrupted")
    directory = runtime._workflow_job_dir(job.workflow_id)
    snapshot = json.loads((directory / "workflow.json").read_text(encoding="utf-8"))
    snapshot.pop("_host_search_budget_owner", None)
    (directory / "workflow.json").write_text(json.dumps(snapshot), encoding="utf-8")
    ledger = directory / "search-budget.json"
    if ledger.exists():
        ledger.unlink()
    runtime._workflow_jobs.clear()
    getattr(runtime, "_workflow_search_budgets", {}).clear()
    getattr(runtime, "_workflow_search_budget_owners", {}).clear()
    runtime._restore_runtime_state()
    with pytest.raises(ValueError, match="search budget.*new task"):
        runtime.retry_generation_workflow(job.workflow_id)
