"""Repair-driver regressions with real compilation and offline proof/LLM doubles.

The statuses below are synthetic control-flow fixtures, never proof evidence.
They use the current compiler's model/IR/property identities, rather than
relabeling an old candidate's result after a patch. No external tool is called.
"""
from copy import deepcopy
import io
import json
import threading

import pytest

from integration.test_retrieval_search_server import runtime  # noqa: F401
from unit.test_semantic_action_plan import base_environment, base_plan
from current_requirements import current_import_fixture
from sylph_tr.benchmark import server as api
from sylph_tr.benchmark.candidate_property_binding import bind_property_documents
from sylph_tr.benchmark.local_repair import previous_patch_feedback
from sylph_tr.evaluation.local_repair import repair_levels, record_repair_revalidation, repair_statistics
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from sylph_tr.hashing import canonical_sha256


AUTHORITY = "offline_control_flow_fixture_not_a_tamarin_or_llm_result"
SOURCE = "Public synthetic repair test: Alice authenticates to Bob."


@pytest.mark.parametrize('outcome,complete,accepted', [
    ('all_proved', True, False), ('falsified', True, False), ('unknown', False, False),
    ('tool_error', False, False), ('stale_model', False, False), ('missing_goal', False, False),
    ('forged_acceptance', True, False), ('strict_host_result', True, True), ('missing_static', False, False),
])
def test_repair_layers_require_complete_bound_results_for_every_target(outcome, complete, accepted):
    environment, plan = _environment(), base_plan()
    statuses = {'L2': outcome} if outcome in {'falsified', 'unknown', 'tool_error'} else {}
    result = _proof_result(environment, plan, statuses)
    if outcome == 'stale_model': result['model_sha256'] = '0' * 64
    if outcome == 'missing_goal': result['proofs'].pop()
    if outcome == 'missing_static': result['static_check'] = None
    if outcome in {'forged_acceptance', 'strict_host_result'}:
        result.update(status='verified', accepted=True)
    if outcome == 'strict_host_result':
        result.update(semantic_fidelity_passed=True, strict_acceptance={'passed':True}, unified_verdict={'accepted':True})
    attempt = {'repair_levels': repair_levels(template_applicable=True, delta_compliant=True)}
    record_repair_revalidation(attempt, plan, environment, result)
    assert attempt['repair_levels'] == dict(template_applicable=True, delta_compliant=True,
        full_elaboration_succeeded=True, revalidation_completed=complete, task_accepted=accepted)
    assert attempt['accepted'] is accepted and attempt['strict_acceptance_granted'] is accepted
    assert attempt['revalidated_candidate_sha256'] == canonical_sha256(plan)
    assert repair_statistics([attempt])['task_accepted'] == int(accepted)


def test_old_candidate_proofs_do_not_complete_a_new_repair_layer():
    environment, plan = _environment(), base_plan()
    result = _proof_result(environment, plan, {})
    attempt = {'repair_levels': repair_levels(template_applicable=True, delta_compliant=True)}
    record_repair_revalidation(attempt, _with_guard(plan, 'AliceResponse'), environment, result)
    assert attempt['repair_levels']['full_elaboration_succeeded'] is True
    assert attempt['repair_levels']['revalidation_completed'] is False
    assert attempt['accepted'] is False


def _environment():
    result = current_import_fixture(base_environment(), SOURCE)
    goal = result["security_goals"][0]
    result["security_goals"] = [{**deepcopy(goal), "id": identifier} for identifier in ("L0", "L1", "L2")]
    semantics = result['source_semantics']
    context = semantics['goal_contexts'][0]
    acceptance = next(c for c in semantics['behavior_constraints'] if c['kind'] == 'accept')
    semantics['goal_contexts'] = [{**deepcopy(context), 'goal_id': identifier,
        'acceptance_id': identifier+'Acceptance'} for identifier in ('L0', 'L1', 'L2')]
    semantics['behavior_constraints'] = [c for c in semantics['behavior_constraints'] if c['kind'] != 'accept'] + [
        {**deepcopy(acceptance), 'constraint_id': identifier+'Acceptance', 'goal_id': identifier}
        for identifier in ('L0', 'L1', 'L2')]
    return result


def _step(plan, identifier):
    return next(row for row in plan["steps"] if row["step_id"] == identifier)


def _with_guard(plan, identifier):
    # Reorder independent local operations inside the same declared atomic
    # group. It changes candidate identity without inventing a source check.
    result = deepcopy(plan)
    operations = _step(result, identifier)['operations']
    left, right = {'AliceResponse': (2, 3), 'BobChallenge': (1, 2), 'BobAccept': (0, 1)}[identifier]
    operations[left], operations[right] = operations[right], operations[left]
    return result


def _patch(environment, plan, identifier, **changes):
    return {"schema_version": "sylph-tr.semantic-action-plan-patch/1.0",
            "protocol_id": environment["protocol_id"], "step_id": identifier,
            "operations": deepcopy(_step(plan, identifier)["operations"]), **changes}


def _assert_fixed_property_contract(environment, *plans):
    documents = [compile_semantic_action_plan(plan, environment)["compiled_protocol"]["property_ast"]
                 for plan in plans]
    for document in documents[1:]:
        bind_property_documents(documents[0], document)


def _transport(replies, requests):
    def send(request, **_kwargs):
        requests.append(json.loads(request.data))
        assert replies, "unbudgeted fixed-provider request"
        response = {"choices": [{"message": {"content": json.dumps(replies.pop(0))}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}
        return io.BytesIO(json.dumps(response).encode("utf-8"))
    return send


def _payload(wire):
    return json.loads(wire["messages"][-1]["content"])


def _proof_result(environment, plan, statuses, *, selected_step="AliceResponse"):
    """Mirror pipeline identity and raw-output shape without forging queue tags."""
    projection = compile_semantic_action_plan(plan, environment)
    compiled = projection["compiled_protocol"]
    properties = compiled["property_ast"]["properties"]
    proofs, obligations = [], []
    for prop in properties:
        lemma, kind = prop["id"], prop["kind"]
        quantifier = "exists-trace" if kind == "exists_trace" else "all-traces"
        status = statuses.get(lemma, "verified")
        stdout = (f"{lemma} ({quantifier}): {status} (3 steps)\n"
                  if status in {"verified", "falsified"} else "")
        proofs.append({"lemma": lemma, "property_kind": kind, "trace_quantifier": quantifier,
                       "status": status, "return_code": 1 if status == "tool_error" else 0,
                       "stdout": stdout, "stderr": "fixture tool failure" if status == "tool_error" else "",
                       "output_truncated": False, "model_sha256": compiled["model_sha256"],
                       "authority": AUTHORITY})
        obligations.append({"lemma": lemma, "property_kind": kind, "trace_quantifier": quantifier})
    failed = [row["lemma"] for row in proofs if row["status"] != "verified"]
    executability = all(row["status"] == "verified" for row in proofs if row["property_kind"] == "exists_trace")
    return {"schema_version": "sylph-tr.semantic-action-pipeline-result/1.0",
            "status": "proof_rejected" if failed else "semantic_fidelity_required", "accepted": False,
            "semantic_fidelity_passed": False, "executability_proved": executability,
            "security_goal_proved": not failed, "model_sha256": compiled["model_sha256"],
            "projection_sha256": projection["projection_sha256"], "typed_action_ir": projection["typed_action_ir"],
            "property_ast": deepcopy(compiled["property_ast"]), "proof_obligations": obligations,
            "proofs": proofs, "rule_seal_report": {"passed": True, "authority": AUTHORITY},
            "static_check": {"status": "passed", "authority": AUTHORITY},
            "repair_scope": {"repair_allowed": bool(failed), "selected_step_id": selected_step,
                             "candidate_step_ids": ["AliceResponse", "BobAccept"], "failed_lemmas": failed,
                             "authority": AUTHORITY}, "authority": AUTHORITY}


def _execute(runtime, environment):
    job = runtime.start_semantic_action_workflow({
        "natural_language": SOURCE,
        "requirement_environment": environment, "provider": "deepseek",
        "executable_operator_mode": False, "operator_cegis_enabled": False, "text_rag_enabled": False,
    })
    runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    return runtime.get_generation_workflow(job.workflow_id)


@pytest.fixture
def authorized_proof_progress_driver(monkeypatch):
    """Exercise the driver *after* an explicit synthetic edit authorization.

    Production intentionally rejects arbitrary verifier.proof_rejected edits.
    These tests isolate the subsequent monotonic-progress policy with one
    authorized local operation permutation, never counterfeit a host proof receipt or
    claim that proof failure itself authorizes a real protocol redesign.
    """
    from sylph_tr.runtime.workflow.stages import semantic_execution_local_repair as stage
    real_build, real_validate = stage.build_repair_authority, stage.validate_repair_candidate

    def build(plan, environment, diagnostic, **kwargs):
        authority = real_build(plan, environment, diagnostic, **kwargs)
        if diagnostic.get("code") != "verifier.proof_rejected":
            return authority
        assert kwargs["result"]["authority"] == AUTHORITY
        assert authority["decision"] == "unsupported_repair_diagnostic"
        step_id = plan["steps"][int(diagnostic["path"].split("[", 1)[1].split("]", 1)[0])]["step_id"]
        body = {**authority, "decision": "allowed", "repair_allowed": True, "complete": True,
                "editable_step_ids": [step_id], "failed_step_id": step_id,
                "authority": AUTHORITY}
        body.pop("scope_sha256")
        return {**body, "scope_sha256": canonical_sha256(body)}

    def validate(authority, parent, candidate, environment, diagnostic, **kwargs):
        if authority.get("authority") != AUTHORITY:
            return real_validate(authority, parent, candidate, environment, diagnostic, **kwargs)
        assert diagnostic["code"] == "verifier.proof_rejected"
        assert authority["binding"]["parent_candidate_sha256"] == canonical_sha256(parent)
        assert authority["scope_sha256"] == canonical_sha256({k: v for k, v in authority.items() if k != "scope_sha256"})
        if candidate != parent:
            stripped = deepcopy(candidate)
            operations = _step(stripped, authority["failed_step_id"])["operations"]
            left, right = {'AliceResponse': (2, 3), 'BobChallenge': (1, 2), 'BobAccept': (0, 1)}[authority['failed_step_id']]
            operations[left], operations[right] = operations[right], operations[left]
            assert stripped == parent, "fixture authorization permits only its local reorder"
        return {"authority": AUTHORITY, "structural_authority_checked": True,
                "requires_complete_reverification": True, "semantic_preservation_proved": False}

    monkeypatch.setattr(stage, "build_repair_authority", build)
    monkeypatch.setattr(stage, "validate_repair_candidate", validate)


@pytest.mark.parametrize("extra_characters", [0, 60_000])
def test_invalid_patch_feedback_reaches_next_request_bound_to_unchanged_candidate(runtime, monkeypatch, extra_characters):
    environment, good = _environment(), base_plan()
    bad = deepcopy(good)
    next(op for op in _step(bad, "AliceResponse")["operations"] if op["kind"] == "sign_registered")["key_ref"] = "alice_pk"
    invalid = _patch(environment, good, "AliceResponse",
                     schema_version="test-unsupported-patch-version" + "x" * extra_characters)
    requests, evaluated = [], []
    monkeypatch.setattr(api, "urlopen", _transport([bad, invalid, _patch(environment, good, "AliceResponse")], requests))

    def evaluate(**kwargs):
        candidate = kwargs["semantic_action_plan"]
        evaluated.append(canonical_sha256(candidate))
        try:
            return _proof_result(kwargs["requirement_environment"], candidate, {})
        except SemanticActionError as error:
            return {"status": "semantic_action_rejected", "accepted": False,
                    "semantic_fidelity_passed": False, "executability_proved": False,
                    "security_goal_proved": False, "diagnostic": error.to_data(), "authority": AUTHORITY}

    monkeypatch.setattr(api, "run_semantic_action_pipeline", evaluate)
    done = _execute(runtime, environment)
    assert len(requests) == 3, (done.error, done.result)
    second = _payload(requests[2])
    feedback = second.get("previous_patch_feedback")
    assert isinstance(feedback, dict), "the next local request omits its rejected patch diagnosis"
    assert feedback["patch_diagnostic"]["code"] == "patch.version"
    if extra_characters:
        bounded = feedback["proposed_patch"]
        assert bounded["truncated"] is True
        assert bounded["sha256"] == canonical_sha256(invalid)
        assert bounded["original_characters"] > extra_characters
        assert len(bounded["preview"]) <= 12_000
        assert len(json.dumps(feedback)) < 14_000
    else:
        assert feedback["proposed_patch"] == invalid
    assert feedback["current_candidate_sha256"] == canonical_sha256(bad)
    assert feedback["failed_step_id"] == "AliceResponse"
    assert second["dependency_context"]["candidate_sha256"] == canonical_sha256(bad)
    assert second["failed_step"] == _step(bad, "AliceResponse")
    assert evaluated == [canonical_sha256(bad), canonical_sha256(good)]
    assert done.public_dict()["accepted"] is False


def _replace_status(result, lemma, status):
    row = next(row for row in result["proofs"] if row["lemma"] == lemma)
    row["status"] = status
    row["return_code"] = 1 if status == "tool_error" else 0
    row["stdout"] = (f"{lemma} ({row['trace_quantifier']}): {status} (3 steps)\n"
                     if status in {"verified", "falsified"} else "")
    row["stderr"] = "fixture tool failure" if status == "tool_error" else ""


@pytest.mark.parametrize("defect", [
    "prior_verified_falsified", "prior_verified_unknown", "remaining_unknown", "remaining_timeout",
    "remaining_tool_error", "missing_target", "duplicate_target", "wrong_quantifier", "nonzero_verified",
    "contradictory_stdout", "truncated_output", "stale_model", "stale_projection", "stale_ir",
    "changed_property", "executability_falsified", "prior_executability_falsified", "no_falsified_reduction",
])
def test_inconsistent_or_regressing_proof_result_cannot_commit_progress(runtime, monkeypatch, defect, authorized_proof_progress_driver):
    """Proof improvement is advisory only and requires all original identities.

    L0 was already verified. The nominal next candidate settles both L1/L2;
    every mutation below invalidates that progress without changing the plan's
    fixed target set. Unknown/timeout/tool_error are deliberately not attacks.
    """
    environment, original = _environment(), _with_guard(base_plan(), "BobChallenge")
    patched = _with_guard(original, "AliceResponse")
    _assert_fixed_property_contract(environment, original, patched)
    original_hash, patched_hash = canonical_sha256(original), canonical_sha256(patched)
    before = _proof_result(environment, original, {"L1": "falsified", "L2": "falsified"})
    after = _proof_result(environment, patched, {}, selected_step="BobAccept")
    target = next(row for row in after["proofs"] if row["lemma"] == "L1")
    if defect.startswith("prior_verified_"):
        _replace_status(after, "L0", defect.removeprefix("prior_verified_"))
    elif defect.startswith("remaining_"):
        _replace_status(after, "L2", defect.removeprefix("remaining_"))
    elif defect == "missing_target":
        after["proofs"] = [row for row in after["proofs"] if row["lemma"] != "L2"]
    elif defect == "duplicate_target":
        # Keep the total length correct: uniqueness must not be inferred from
        # the number of rows alone (L1 is repeated while L2 disappears).
        after["proofs"] = [deepcopy(target) if row["lemma"] == "L2" else row for row in after["proofs"]]
    elif defect == "wrong_quantifier":
        target["trace_quantifier"] = "exists-trace"
        target["stdout"] = "L1 (exists-trace): verified (3 steps)\n"
    elif defect == "nonzero_verified":
        target["return_code"] = 1
    elif defect == "contradictory_stdout":
        target["stdout"] = "L1 (all-traces): falsified (3 steps)\n"
    elif defect == "truncated_output":
        target["output_truncated"] = True
    elif defect.startswith("stale_"):
        key = {"stale_model": "model_sha256", "stale_projection": "projection_sha256",
               "stale_ir": "typed_action_ir"}[defect]
        stale = before[key]
        if defect == 'stale_model':
            # Reordering independent operations can render identical bytes.
            # Use an actually different compiled rule name as the stale model.
            old = deepcopy(original); old['steps'][0]['step_id'] = 'OldBobChallenge'
            stale = compile_semantic_action_plan(old, environment)['compiled_protocol']['model_sha256']
        assert stale != after[key], "stale evidence must have a different identity"
        after[key] = deepcopy(stale)
    elif defect == "changed_property":
        prop = next(row for row in after["property_ast"]["properties"] if row["id"] == "L1")
        prop["kind"] = "noninjective_agreement"
    elif defect == "executability_falsified":
        executable = next(row for row in after["proofs"] if row["property_kind"] == "exists_trace")
        _replace_status(after, executable["lemma"], "falsified")
    elif defect == "prior_executability_falsified":
        executable = next(row for row in before["proofs"] if row["property_kind"] == "exists_trace")
        _replace_status(before, executable["lemma"], "falsified")
    elif defect == "no_falsified_reduction":
        _replace_status(after, "L1", "falsified")
        _replace_status(after, "L2", "falsified")
    else:
        raise AssertionError(f"unhandled test defect {defect}")
    # Deliberately retain the optimistic outer flags: they cannot substitute
    # for checking each target and the candidate-bound evidence underneath.
    requests, evaluated = [], []
    monkeypatch.setattr(api, "urlopen", _transport([
        original, _patch(environment, patched, "AliceResponse"),
        _patch(environment, patched, "AliceResponse")], requests))

    def evaluate(**kwargs):
        digest = canonical_sha256(kwargs["semantic_action_plan"])
        evaluated.append(digest)
        assert digest in {original_hash, patched_hash}
        return deepcopy(before if digest == original_hash else after)

    monkeypatch.setattr(api, "run_semantic_action_pipeline", evaluate)
    done = _execute(runtime, environment)
    # A rejected proof attempt leaves the original candidate authoritative.
    # The current driver then stops the identical failure before a duplicate
    # provider request, rather than spending the old fixture's third call.
    assert len(requests) == 2, (defect, done.error, done.result)
    next_request = _payload(requests[1])
    assert next_request["failed_step"]["step_id"] == "AliceResponse"
    assert next_request["dependency_context"]["candidate_sha256"] == original_hash
    assert next_request["conservative_repair_scope"]["failed_lemmas"] == ["L1", "L2"]
    assert evaluated == [original_hash, patched_hash]
    attempts = done.result["semantic_action_repairs"]
    assert attempts
    assert all(attempt["status"] != "provisional_proof_progress" for attempt in attempts)
    assert attempts[0]["status"] == "stalled_original_failure_not_eliminated"
    assert attempts[0]["proof_progress"]["allowed"] is False
    assert attempts[-1]["status"] == "stalled_identical_local_failure"
    assert not any(attempt.get("candidate_committed", False) for attempt in attempts)
    assert not any(attempt.get("strict_acceptance_granted", False) for attempt in attempts)
    assert canonical_sha256(done.result["semantic_action_plan"]) == original_hash
    assert done.result["model_sha256"] == before["model_sha256"]
    assert done.public_dict()["accepted"] is False


def test_unapproved_proof_failure_cannot_authorize_a_model_repair(runtime, monkeypatch):
    """No synthetic authorization fixture here: production policy stays closed."""
    environment, original = _environment(), _with_guard(base_plan(), "BobChallenge")
    requests = []
    monkeypatch.setattr(api, "urlopen", _transport([original], requests))
    monkeypatch.setattr(api, "run_semantic_action_pipeline", lambda **kwargs:
        _proof_result(kwargs["requirement_environment"], kwargs["semantic_action_plan"], {"L1": "falsified"}))
    done = _execute(runtime, environment)
    assert len(requests) == 1
    assert done.result["repair_disposition"] == "unsupported_repair_diagnostic"
    assert done.result["repair_authority"]["repair_allowed"] is False
    assert done.result["semantic_action_plan"] == original
    assert done.public_dict()["accepted"] is False


def test_verified_partial_progress_advances_to_new_step_with_new_candidate_evidence(runtime, monkeypatch, authorized_proof_progress_driver):
    environment, original = _environment(), _with_guard(base_plan(), "BobChallenge")
    partial = _with_guard(original, "AliceResponse")
    complete = _with_guard(partial, "BobAccept")
    _assert_fixed_property_contract(environment, original, partial, complete)
    candidates = {canonical_sha256(original): ({"L1": "falsified", "L2": "falsified"}, "AliceResponse"),
                  canonical_sha256(partial): ({"L2": "falsified"}, "BobAccept"),
                  canonical_sha256(complete): ({}, "BobAccept")}
    requests, evaluated = [], []
    monkeypatch.setattr(api, "urlopen", _transport([
        original, _patch(environment, partial, "AliceResponse"), _patch(environment, complete, "BobAccept")], requests))

    def evaluate(**kwargs):
        candidate = kwargs["semantic_action_plan"]
        digest = canonical_sha256(candidate)
        evaluated.append(digest)
        assert digest in candidates
        statuses, selected = candidates[digest]
        return _proof_result(kwargs["requirement_environment"], candidate, statuses, selected_step=selected)

    monkeypatch.setattr(api, "run_semantic_action_pipeline", evaluate)
    done = _execute(runtime, environment)
    assert len(requests) == 3, (done.error, done.result)
    next_request = _payload(requests[2])
    assert next_request["failed_step"]["step_id"] == "BobAccept", "partial proof progress was discarded"
    assert next_request["dependency_context"]["candidate_sha256"] == canonical_sha256(partial)
    assert next_request["conservative_repair_scope"]["failed_lemmas"] == ["L2"]
    assert next_request.get("previous_patch_feedback") is None
    assert evaluated == [canonical_sha256(original), canonical_sha256(partial), canonical_sha256(complete)]
    first = done.result["semantic_action_repairs"][0]
    assert first["status"] == "provisional_proof_progress"
    assert first["accepted"] is False and first["candidate_committed"] is True
    assert first["strict_acceptance_granted"] is False
    assert canonical_sha256(done.result["semantic_action_plan"]) == canonical_sha256(complete)
    assert done.result["model_sha256"] == compile_semantic_action_plan(complete, environment)["compiled_protocol"]["model_sha256"]
    assert done.semantic_action_checkpoint["semantic_action_plan_sha256"] == canonical_sha256(complete)
    assert done.semantic_action_checkpoint["semantic_action_plan"] == complete
    assert done.public_dict()["accepted"] is False


def test_previous_patch_feedback_is_not_reused_after_candidate_commit():
    original = base_plan()
    partial = _with_guard(original, "AliceResponse")
    patch = _patch(_environment(), partial, "AliceResponse")
    rejected = {"plan_sha256_before": canonical_sha256(original), "failed_step_id": "AliceResponse",
                "proposed_patch": patch, "accepted": False, "status": "patch_rejected",
                "patch_diagnostic": {"code": "patch.fixture", "path": "operations", "message": "fixture rejection"}}
    committed = {**deepcopy(rejected), "status": "provisional_proof_progress", "candidate_committed": True,
                 "plan_sha256_after": canonical_sha256(partial), "patch_diagnostic": None}
    assert previous_patch_feedback([rejected], original, "AliceResponse")["patch_diagnostic"]["code"] == "patch.fixture"
    assert previous_patch_feedback([rejected, committed], partial, "AliceResponse") is None
    assert previous_patch_feedback([rejected, committed], partial, "BobAccept") is None


def test_budget_exhaustion_keeps_provisional_checkpoint_but_not_strict_acceptance(runtime, monkeypatch, authorized_proof_progress_driver):
    environment, original = _environment(), _with_guard(base_plan(), "BobChallenge")
    partial = _with_guard(original, "AliceResponse")
    _assert_fixed_property_contract(environment, original, partial)
    original_hash, partial_hash = canonical_sha256(original), canonical_sha256(partial)
    requests, evaluated = [], []
    monkeypatch.setattr(api, "urlopen", _transport([
        original, _patch(environment, partial, "AliceResponse"),
        _patch(environment, partial, "BobAccept", schema_version="invalid-second-and-last-local-patch")], requests))

    def evaluate(**kwargs):
        candidate = kwargs["semantic_action_plan"]
        digest = canonical_sha256(candidate)
        evaluated.append(digest)
        assert digest in {original_hash, partial_hash}
        statuses = {"L1": "falsified", "L2": "falsified"} if digest == original_hash else {"L2": "falsified"}
        return _proof_result(kwargs["requirement_environment"], candidate, statuses,
                             selected_step="AliceResponse" if digest == original_hash else "BobAccept")

    monkeypatch.setattr(api, "run_semantic_action_pipeline", evaluate)
    done = _execute(runtime, environment)
    assert len(requests) == 3 and evaluated == [original_hash, partial_hash]
    last_request = _payload(requests[2])
    assert last_request["failed_step"]["step_id"] == "BobAccept"
    assert last_request["dependency_context"]["candidate_sha256"] == partial_hash
    assert last_request.get("previous_patch_feedback") is None
    assert done.semantic_action_checkpoint["semantic_action_plan_sha256"] == partial_hash
    assert done.semantic_action_checkpoint["semantic_action_plan"] == partial
    assert done.result["semantic_action_plan"] == partial
    assert done.result["status"] == "proof_rejected" and done.state == "rejected"
    assert {row["lemma"]: row["status"] for row in done.result["proofs"] if row["lemma"] in {"L0", "L1", "L2"}} == {
        "L0": "verified", "L1": "verified", "L2": "falsified"}
    assert done.result["model_sha256"] == compile_semantic_action_plan(partial, environment)["compiled_protocol"]["model_sha256"]
    attempts = done.result["semantic_action_repairs"]
    assert len(attempts) == 2
    assert attempts[0]["status"] == "provisional_proof_progress" and attempts[0]["candidate_committed"] is True
    assert attempts[1]["patch_diagnostic"]["code"] == "patch.version"
    assert not any(attempt.get("strict_acceptance_granted", False) for attempt in attempts)
    assert done.public_dict()["accepted"] is False
