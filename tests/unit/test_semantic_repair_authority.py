"""Repair authority tests. Fixed provider responses are not LLM experiments."""
from copy import deepcopy
from types import SimpleNamespace
import json
import threading

import pytest

from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment
from sylph_tr.generation.planning.semantic_action_plan import (
    apply_semantic_action_plan_patch, compile_semantic_action_plan, SemanticActionError,
    semantic_action_plan_patch_contract, SEMANTIC_ACTION_PLAN_PATCH_VERSION,
)
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.workflow.stages.semantic_execution_global_repair import run_global_repair
from unit.test_semantic_action_plan import base_environment, base_plan


def stage_job(**changes):
    return SimpleNamespace(workflow_id="repair-test", result={}, natural_language="Alice signs Bob's challenge.",
        excluded_family_ids=[], model="fixed-offline", model_timeout_seconds=10,
        task_mode="synthesize_new", document_contract=None, clarification_id=None,
        fixed_semantic_action_plan=None, synthesis_constraints={}, **changes)


def global_stage(plan, proposed, diagnostic):
    requests, evaluations, attempts = [], [], []
    def generate(**request):
        requests.append(request)
        return deepcopy(proposed)
    def evaluate(candidate, env, composition):
        evaluations.append(deepcopy(candidate))
        return {"status": "semantic_fidelity_required", "accepted": False}
    host = SimpleNamespace(_call_generation_chat=generate, _model_call_context=SimpleNamespace(),
        _model_ledger_snapshot=lambda _: {}, _update_workflow_job=lambda *a, **k: None,
        _build_workflow_retrieval=lambda *a, **k: {}, _workflow_prompt_guidance=lambda *a: {})
    ports = SimpleNamespace(canonical_sha256=canonical_sha256,
        semantic_action_plan_contract=lambda env: {}, _make_semantic_action_checkpoint=lambda *a, **k: {})
    result = run_global_repair(host, action_diagnostic=diagnostic, action_retrieval={},
        atomic_only_retrieval=False, cancel_event=threading.Event(),
        environment=validate_requirement_environment(base_environment()), evaluate=evaluate,
        global_repair_attempts=attempts, global_repair_fingerprints=set(), job=stage_job(),
        operator_composition={}, operator_repair_decision=None, plan=plan, public_environment={},
        repair_deterministic_lifecycle_failures=lambda plan, result, env: (plan, result),
        repair_policy=SimpleNamespace(begin=lambda **k: None, finish=lambda **k: None),
        result={"status": "semantic_action_rejected", "accepted": False, "diagnostic": diagnostic},
        workflow_id="repair-test", _ports=ports)
    return result, requests, evaluations, attempts


def test_global_cycle_repair_cannot_delete_commit_to_remove_dependency():
    parent = base_plan()
    proposed = deepcopy(parent)
    proposed["steps"][-1]["operations"].pop(-2)
    result, requests, evaluations, attempts = global_stage(parent, proposed,
        {"code": "plan.cyclic_step_dependencies", "path": "steps", "message": "cycle"})
    assert evaluations == [], "unauthorized event deletion reached the full evaluator"
    assert result.plan == parent
    assert not any(row.get("accepted") for row in attempts)


def test_terminal_completion_provider_receives_bound_authority_and_revalidates():
    parent = base_plan()
    parent["steps"][-1]["operations"].pop()
    proposed = deepcopy(parent)
    proposed["steps"][-1]["operations"].append({"kind": "terminate"})
    result, requests, evaluations, attempts = global_stage(parent, proposed,
        {"code": "lifecycle.no_terminal_transition", "path": "steps", "message": "missing terminal"})
    assert evaluations == [proposed]
    assert result.plan == proposed
    payload = json.loads(requests[0]["messages"][-1]["content"])
    authority = payload["repair_authority"]
    assert authority["binding"]["parent_candidate_sha256"] == canonical_sha256(parent)
    assert authority["binding"]["task_id"] == "repair-test"
    assert attempts[0]["repair_authority_sha256"] == authority["scope_sha256"]


def authority_api():
    from sylph_tr.generation.repair import semantic_repair_authority as api
    return api


def bound_scope(plan=None, diagnostic=None, **kwargs):
    api = authority_api()
    return api.build_repair_authority(plan or base_plan(), validate_requirement_environment(base_environment()),
        diagnostic or {"code": "event.commit_before_verification", "path": "steps[2].operations[4]", "message": "missing verified_auth"},
        job=stage_job(), candidate_id="parent-1", **kwargs)


@pytest.mark.parametrize("changed", ["candidate", "environment", "diagnostic", "task", "frozen", "isolation"])
def test_authority_rejects_stale_or_cross_bound_patch(changed):
    api = authority_api()
    parent, env, job = base_plan(), validate_requirement_environment(base_environment()), stage_job()
    diagnostic = {"code": "event.commit_before_verification", "path": "steps[2].operations[4]", "message": "missing verified_auth"}
    scope = api.build_repair_authority(parent, env, diagnostic, job=job, candidate_id="parent-1")
    if changed == "candidate":
        parent["steps"][-1]["operations"].reverse()
    elif changed == "environment":
        raw = base_environment()
        raw["security_goals"][0]["id"] = "AnotherGoal"
        env = validate_requirement_environment(raw)
    elif changed == "diagnostic":
        diagnostic = {**diagnostic, "code": "scope.unbound_value"}
    elif changed == "task":
        job.workflow_id = "other-task"
    elif changed == "frozen":
        job.fixed_semantic_action_plan = deepcopy(parent)
    else:
        job.excluded_family_ids = ["forbidden-family"]
    with pytest.raises(api.RepairAuthorityError, match="identity"):
        api.validate_repair_candidate(scope, parent, deepcopy(parent), env, diagnostic, job=job, candidate_id="parent-1")


def test_analysis_finds_distant_state_producer_but_not_unrelated_same_name():
    scope = bound_scope()
    assert "BobChallenge" in scope["relevant_step_ids"]
    assert scope["claim"] == "conservative_related_range_not_root_cause"
    assert scope["immutable_requirement_sha256"]


def test_bounded_incomplete_scope_never_grants_edit_authority():
    scope = bound_scope(max_nodes=1)
    assert not scope["complete"]
    assert scope["editable_step_ids"] == []
    assert scope["decision"] == "analysis_budget_exhausted"


def test_existing_attack_is_not_source_deviation_permission():
    api = authority_api()
    job = stage_job()
    job.task_mode = "model_existing"
    scope = api.build_repair_authority(base_plan(), validate_requirement_environment(base_environment()),
        {"code": "verifier.proof_rejected", "path": "steps[2]", "message": "attack"},
        job=job, candidate_id="parent", result={"attack_found": True, "semantic_fidelity_passed": False})
    assert scope["decision"] == "needs_fidelity_review"
    assert scope["editable_step_ids"] == []


def test_registered_contract_blocks_cross_requirement_replacement():
    api = authority_api()
    scope = api.build_repair_authority(base_plan(), validate_requirement_environment(base_environment()),
        {"code": "lifecycle.missing_continuation_state", "path": "steps", "message": "state"},
        job=stage_job(), candidate_id="parent", phase="cross", host_contract={"task_id": "registered", "requirements_sha256": "frozen"})
    assert scope["decision"] == "needs_authorized_revision"
    assert scope["immutable_contract_blockers"]


def test_local_patch_cannot_remove_event_or_introduce_undeclared_reference():
    api = authority_api()
    parent = base_plan()
    env = validate_requirement_environment(base_environment())
    diagnostic = {"code": "event.commit_before_verification", "path": "steps[2].operations[4]", "message": "missing verified_auth"}
    job = stage_job()
    scope = api.build_repair_authority(parent, env, diagnostic, job=job, candidate_id="parent")
    for variant in ("delete", "reference"):
        candidate = deepcopy(parent)
        if variant == "delete":
            candidate["steps"][-1]["operations"].pop(-2)
        else:
            candidate["steps"][-1]["operations"][3]["key_ref"] = "unknown_key"
        with pytest.raises(api.RepairAuthorityError):
            api.validate_repair_candidate(scope, parent, candidate, env, diagnostic, job=job, candidate_id="parent")


def test_cross_regenerated_actions_cannot_drop_existing_commit():
    api = authority_api()
    parent = base_plan()
    candidate = deepcopy(parent)
    candidate["steps"][-1]["operations"].pop(-2)
    with pytest.raises(api.RepairAuthorityError, match="continuation"):
        api.validate_continuation_action_repair(parent, candidate, [],
            {"requirements": []})


def test_cross_regenerated_actions_can_add_exact_state_between_host_named_steps():
    api = authority_api()
    parent = base_plan()
    candidate = deepcopy(parent)
    candidate["steps"][0]["operations"].append({"kind": "create_state", "state_id": "Carry"})
    candidate["steps"][2]["operations"].insert(0, {"kind": "consume_state", "state_id": "Carry"})
    state = {"state_id": "Carry", "owner": "Bob", "fields": ["challenge"]}
    evidence = {"requirements": [{"role": "Bob", "consumer_step_id": "BobAccept",
        "missing_value_refs": ["challenge"], "producer_steps": {"challenge": "BobChallenge"}}]}
    audit = api.validate_continuation_action_repair(parent, candidate, [state], evidence)
    assert audit["existing_actions_preserved"] is True
    assert audit["semantic_preservation_proved"] is False
    candidate["steps"][0]["operations"][-1]["state_id"] = "Other"
    with pytest.raises(api.RepairAuthorityError):
        api.validate_continuation_action_repair(parent, candidate, [state], evidence)


@pytest.mark.parametrize("quantifier", ["all-traces", "exists-trace"])
def test_operator_search_does_not_redesign_existing_protocol_after_counterexample(quantifier):
    from sylph_tr.runtime.workflow.stages.semantic_execution_operator_search import run_operator_search
    searches = []
    job = stage_job()
    job.task_mode, job.operator_cegis_enabled = "model_existing", True
    original = base_plan()
    host = SimpleNamespace(_build_workflow_retrieval=lambda *a, **k: {},
        _search_workflow_candidate=lambda *a, **k: searches.append(k) or {"supported": False})
    ports = SimpleNamespace(canonical_sha256=canonical_sha256, AttackCausalityError=ValueError,
        build_operator_attack_slice=lambda **k: {"analysis_sha256": "test", "actions": []},
        classify_repair_escalation=lambda x: {})
    result = run_operator_search(host, atomic_only_retrieval=False,
        environment=validate_requirement_environment(base_environment()), evaluate=lambda *a: pytest.fail("must not reverify a redesigned model"),
        job=job, operator_composition={"search": {"accepted_candidate_id": "parent"}},
        operator_plan=original, operator_search_environment={}, plan=original,
        result={"status": "proof_rejected", "proofs": [{"lemma": "Goal", "status": "falsified", "trace_quantifier": quantifier}]},
        workflow_id="repair-test", _ports=ports)
    assert searches == []
    assert result.plan == original


def test_deterministic_repair_rejects_changed_frozen_plan():
    api = authority_api()
    parent = base_plan()
    candidate = deepcopy(parent)
    candidate["steps"][-1]["operations"].reverse()
    job = stage_job()
    job.fixed_semantic_action_plan = deepcopy(parent)
    with pytest.raises(api.RepairAuthorityError, match="frozen"):
        api.validate_deterministic_repair(parent, candidate,
            validate_requirement_environment(base_environment()),
            {"code": "scope.unbound_value", "path": "steps[2].operations[0]", "message": "x"}, job=job)


def test_synthesis_mode_does_not_authorize_new_protocol_messages():
    api = authority_api()
    env = validate_requirement_environment(base_environment())
    raw = deepcopy(env.normalized)
    raw["messages"][0]["fields"].append("alice_id")
    changed = validate_requirement_environment(raw)
    with pytest.raises(api.RepairAuthorityError, match="authorized"):
        api.validate_design_repair(base_plan(), base_plan(), env, changed, job=stage_job())


def local_stage(parent, proposed_operations, *, reorder_steps=False):
    from sylph_tr.runtime.workflow.stages.semantic_execution_local_repair import run_local_repair
    env = validate_requirement_environment(base_environment())
    parent = deepcopy(parent)
    if reorder_steps:
        parent["steps"] = [parent["steps"][0], parent["steps"][2], parent["steps"][1]]
    with pytest.raises(SemanticActionError) as failed:
        compile_semantic_action_plan(parent, env)
    requests, evaluations, attempts = [], [], []
    def generate(**request):
        requests.append(request)
        return {"schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION, "protocol_id": "SignedChallenge",
            "step_id": "BobAccept", "operations": deepcopy(proposed_operations)}
    def evaluate(candidate, environment, composition):
        try:
            compile_semantic_action_plan(candidate, environment)
        except SemanticActionError as exc:
            outcome = {"status": "semantic_action_rejected", "accepted": False, "diagnostic": exc.to_data()}
        else:
            outcome = {"status": "semantic_fidelity_required", "accepted": False}
        evaluations.append((deepcopy(candidate), deepcopy(outcome)))
        return outcome
    host = SimpleNamespace(_call_generation_chat=generate, _model_call_context=SimpleNamespace(),
        _update_workflow_job=lambda *a, **k: None,
        _build_workflow_retrieval=lambda *a, **k: {"retrieval_sha256": "empty-public", "retrieved_family_ids": [], "authority": "public"},
        _workflow_prompt_guidance=lambda *a: {})
    ports = SimpleNamespace(canonical_sha256=canonical_sha256,
        semantic_action_plan_patch_contract=semantic_action_plan_patch_contract,
        apply_semantic_action_plan_patch=apply_semantic_action_plan_patch,
        SemanticActionError=SemanticActionError, previous_patch_feedback=lambda *a: [],
        _make_semantic_action_checkpoint=lambda *a, **k: {})
    job = stage_job()
    frozen_contract = {'task_id': 'trusted-test', 'hidden_property': 'NEVER_EXPOSE_HIDDEN_PROPERTY',
        'natural_language': job.natural_language, 'requirement_environment': deepcopy(env.normalized),
        'task_mode': job.task_mode, 'document_contract': job.document_contract}
    result = run_local_repair(host, atomic_only_retrieval=False, cancel_event=threading.Event(),
        environment=env, evaluate=evaluate, job=job, model_local_repair_count=0,
        operator_composition={}, operator_repair_decision=None, plan=parent, public_environment={},
        repair_attempts=attempts, repair_deterministic_lifecycle_failures=lambda p, r, e: (p, r),
        repair_policy=SimpleNamespace(begin=lambda **k: "local", finish=lambda **k: None),
        requirement_semantic_plan=None,
        result={"status": "semantic_action_rejected", "accepted": False, "diagnostic": failed.value.to_data()},
        workflow_id="repair-test", _ports=ports,
        host_contract=frozen_contract)
    return result, requests, evaluations, attempts


def test_local_provider_uses_original_occurrence_after_host_rescheduling():
    parent = base_plan()
    parent["steps"][-1]["operations"][3:5] = list(reversed(parent["steps"][-1]["operations"][3:5]))
    result, requests, evaluations, attempts = local_stage(parent, base_plan()["steps"][-1]["operations"], reorder_steps=True)
    assert len(evaluations) == 1
    assert evaluations[0][1]["status"] == "semantic_fidelity_required"
    payload = json.loads(requests[0]["messages"][-1]["content"])
    assert payload["failed_step"]["step_id"] == "BobAccept"
    assert payload["repair_authority"]["failed_step_id"] == "BobAccept"
    assert "NEVER_EXPOSE_HIDDEN_PROPERTY" not in json.dumps(requests)
    assert attempts[0]["patch_authority_check"]["requires_complete_reverification"] is True
    assert result.result["accepted"] is False


def test_local_patch_rechecks_affected_verification_not_just_removed_diagnostic():
    parent = base_plan()
    # This second fault already belongs to the parent; the patch is authorized
    # only to reorder verification/Commit, not to invent a different key.
    parent["steps"][-1]["operations"][3]["key_ref"] = "alice_sk"
    parent["steps"][-1]["operations"][3:5] = list(reversed(parent["steps"][-1]["operations"][3:5]))
    ops = base_plan()["steps"][-1]["operations"]
    ops[3]["key_ref"] = "alice_sk"
    result, requests, evaluations, attempts = local_stage(parent, ops)
    assert evaluations[0][1]["status"] == "semantic_action_rejected"
    assert evaluations[0][1]["diagnostic"]["code"] == "type.verification_key"
    assert result.result["accepted"] is False


def test_order_repair_cannot_change_an_otherwise_correct_verification_key():
    parent = base_plan()
    parent["steps"][-1]["operations"][3:5] = list(reversed(parent["steps"][-1]["operations"][3:5]))
    ops = base_plan()["steps"][-1]["operations"]
    ops[3]["key_ref"] = "alice_sk"
    result, requests, evaluations, attempts = local_stage(parent, ops)
    assert evaluations == []
    assert attempts[0]["status"] == "patch_not_authorized"
    assert result.result["accepted"] is False


def test_identical_failed_local_patch_stops_without_second_model_call():
    parent = base_plan()
    parent["steps"][-1]["operations"][3:5] = list(reversed(parent["steps"][-1]["operations"][3:5]))
    result, requests, evaluations, attempts = local_stage(parent, parent["steps"][-1]["operations"])
    assert len(requests) == 1
    assert evaluations == []
    assert any(row.get("status") == "stalled_identical_local_failure" for row in attempts)


def test_shared_value_name_in_another_local_scope_is_not_a_dependency_edge():
    parent = base_plan()
    parent["steps"].append({"step_id": "Unrelated", "role": "Alice", "operations": [
        {"kind": "build_transcript", "output_ref": "auth_transcript", "components": ["alice_id", "bob_id"]},
        {"kind": "terminate"}]})
    scope = bound_scope(parent)
    assert "Unrelated" not in scope["relevant_step_ids"]
    assert "BobChallenge" in scope["relevant_step_ids"]


def test_fixing_event_order_does_not_authorize_changing_transcript_content():
    parent = base_plan()
    parent["steps"][-1]["operations"][3:5] = list(reversed(parent["steps"][-1]["operations"][3:5]))
    proposed = base_plan()["steps"][-1]["operations"]
    proposed[2]["components"] = ["alice_id", "challenge"]
    result, requests, evaluations, attempts = local_stage(parent, proposed)
    assert evaluations == [], "correcting ordering must not grant a new transcript design"
    assert attempts[0]["status"] == "patch_not_authorized"


@pytest.mark.parametrize("mode", [None, "invented"])
def test_missing_or_unknown_task_mode_cannot_grant_repair_authority(mode):
    api = authority_api()
    job = stage_job()
    job.task_mode = mode
    scope = api.build_repair_authority(base_plan(), validate_requirement_environment(base_environment()),
        {"code": "scope.unbound_value", "path": "steps[1].operations[2]", "message": "missing"},
        job=job, candidate_id="parent")
    assert not scope["repair_allowed"]
    assert scope["decision"] == "unsupported_task_mode"
