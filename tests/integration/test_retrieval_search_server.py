"""Production orchestration and provider wire payload, using offline transports.

Compiler is real; provider/proof results are labelled fixtures, never success
evidence. Empty host configuration prevents opening private research material.
"""
from copy import deepcopy
import io
import json
from pathlib import Path
import threading
import sys

import pytest

from sylph_tr.benchmark import server as api
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from sylph_tr.hashing import canonical_sha256, text_sha256
from unit.test_sketch_guidance import public_fixture
from unit.test_signature_goal_search import signature_goal
from current_requirements import current_import_fixture


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    for name in ("SYLPH_TR_ENV_FILE", "SYLPH_TR_RAG_RELEASE", "SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE"):
        monkeypatch.setenv(name, "")
    isolated_root = tmp_path / "repo"
    isolated_root.mkdir()
    value = api.BenchmarkApiRuntime(repository_root=isolated_root,
        cases_path=tmp_path / "unused", artifacts_root=tmp_path / "artifacts",
        # Existing-file resolution only; the proof boundary below is replaced,
        # and the verification runner forbids every subprocess execution.
        tamarin=sys.executable, codex_cli_path=str(tmp_path / "NO_MODEL"),
        console_token="test-only", deepseek_api_key="DISABLED_TRANSPORT_FIXTURE",
        host_task_registry={"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}},
        trusted_public_rag_catalog=[], benchmark_rag_manifest={}, executable_operator_mode_default=False)
    monkeypatch.setattr(value, "_require_capability", lambda *_: None)
    monkeypatch.setattr(value._task_executor, "submit", lambda *_: None)
    try:
        yield value
    finally:
        value.close()


@pytest.mark.parametrize("enabled", [False, True])
def test_generation_repair_and_retry_use_one_bound_context_at_provider_boundary(runtime, monkeypatch, tmp_path, enabled):
    environment, correct = public_fixture()
    environment = current_import_fixture(environment, 'Authenticate Alice to Bob.')
    bad = deepcopy(correct)
    failed = next(s for s in bad["steps"] if any(o["kind"] == "sign_registered" for o in s["operations"]))
    next(o for o in failed["operations"] if o["kind"] == "sign_registered")["key_ref"] = next(
        k["id"] for k in environment["keys"] if k["kind"] == "verification_public")
    correct_step = next(s for s in correct["steps"] if s["step_id"] == failed["step_id"])
    replies = [bad, {"schema_version": "sylph-tr.semantic-action-plan-patch/1.0",
        "protocol_id": environment["protocol_id"], "step_id": failed["step_id"], "operations": correct_step["operations"]}]
    requests = []

    def transport(request, **kwargs):
        requests.append(json.loads(request.data))
        assert replies, "unbudgeted model call"
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(replies.pop(0))},
            "finish_reason": "stop"}], "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}).encode())

    def verify(**kwargs):
        try:
            compile_semantic_action_plan(kwargs["semantic_action_plan"], kwargs["requirement_environment"])
        except SemanticActionError as error:
            return {"status": "semantic_action_rejected", "accepted": False, "semantic_fidelity_passed": False,
                "executability_proved": False, "security_goal_proved": False, "diagnostic": error.to_data()}
        return {"status": "semantic_fidelity_required", "accepted": False, "semantic_fidelity_passed": False,
                "executability_proved": True, "security_goal_proved": True, "proofs": []}

    monkeypatch.setattr(api, "urlopen", transport)
    monkeypatch.setattr(api, "run_semantic_action_pipeline", verify)
    job = runtime.start_semantic_action_workflow({"natural_language": "Authenticate Alice to Bob.",
        "requirement_environment": environment, "provider": "deepseek", "executable_operator_mode": False,
        "text_rag_enabled": enabled})
    runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    done = runtime.get_generation_workflow(job.workflow_id)
    assert len(requests) == 2, (done.error, done.result)
    records = done.result.get("retrieval_search_audit", [])
    assert records, "generation and repair still lack a shared retrieval/search audit"
    for wire in requests:
        payload = json.loads(wire["messages"][-1]["content"])
        binding = payload["retrieval_search_binding"]
        record = next(r for r in records if r.get("binding", {}).get("candidate_id") == binding["candidate_id"])
        assert binding["prompt_context_sha256"] == canonical_sha256(record["prompt_context"])
        assert payload["atomic_guidance"] == record["prompt_context"]["atomic_guidance"]
        assert payload["dependency_context"] == record["prompt_context"]["dependency_context"]
        assert bool(payload["atomic_guidance"]["operators"]) is enabled
        assert record["operator_priority"] == ([o["operator_id"] for o in payload["atomic_guidance"]["operators"]] if enabled else [])
        assert "security_goals" not in payload["public_requirement_environment"]
        brief = payload.get("protocol_requirement_brief")
        assert isinstance(brief, dict), "six-category requirement view never reached the provider"
        assert list(brief["sections"]) == ["participants", "cryptography", "initial_trust",
            "interaction", "state_and_threat", "goals"]
        assert brief["binding"]["candidate_id"] == binding["candidate_id"]
        assert brief["binding"]["source_sha256"] == record["binding"]["natural_language_sha256"]
        assert brief["task_mode"] == job.task_mode
        assert brief["authority"] == "public_input_navigation_not_acceptance"
        assert brief["sections"]["goals"]["security_goal_status"] == "not_structurally_extracted"
        assert '"security_goals":' not in json.dumps(brief)
        assert all(goal["id"] not in json.dumps(brief) for goal in environment["security_goals"])
    repair = json.loads(requests[1]["messages"][-1]["content"])
    assert repair["dependency_context"]["candidate_sha256"] == canonical_sha256(bad)
    assert repair["retrieval_search_binding"]["phase"] == "repair"
    assert done.public_dict()["accepted"] is False
    retry = runtime.retry_generation_workflow(job.workflow_id)
    runtime._execute_semantic_action_workflow(retry.workflow_id, threading.Event())
    retried = runtime.get_generation_workflow(retry.workflow_id)
    assert retried.text_rag_enabled is enabled
    assert len(requests) == 2  # unchanged checkpoint is not resampled
    assert retried.public_dict()["accepted"] is False
    assert all(r["binding"]["candidate_id"].startswith(retry.workflow_id) for r in
               retried.result["retrieval_search_audit"] if r.get("schema_version") == "sylph-tr.retrieval-search-context/1.0")
    (tmp_path / "requests-fixture-only.json").write_text(json.dumps(requests, indent=2), encoding="utf-8")


def test_host_search_receives_guidance_but_timeout_never_becomes_attack_or_acceptance(runtime, monkeypatch):
    calls = []
    def verify(**kwargs):
        compile_semantic_action_plan(kwargs["semantic_action_plan"], kwargs["requirement_environment"])
        calls.append(kwargs)
        return {"status": "proof_timeout", "accepted": False, "semantic_fidelity_passed": False,
                "executability_proved": False, "security_goal_proved": False,
                "proofs": [{"lemma": "HostInjectiveAgreement", "status": "timeout"}]}
    monkeypatch.setattr(api, "run_semantic_action_pipeline", verify)
    monkeypatch.setattr(runtime, "_call_generation_chat", lambda **_: pytest.fail("host branch called LLM"))
    job = runtime.start_semantic_action_workflow({"natural_language": "Authenticate Applicant to Authority.",
        "signature_goal": signature_goal(), "executable_operator_mode": True, "text_rag_enabled": True,
        "provider": "deepseek"})
    runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    done = runtime.get_generation_workflow(job.workflow_id)
    assert len(calls) == 1, (done.error, done.result)
    receipts = [r for r in done.result.get("retrieval_search_audit", []) if r.get("schema_version") == "sylph-tr.retrieval-guided-search-receipt/1.0"]
    assert receipts, "host search is still separate from retrieval context"
    assert receipts[-1]["operator_priority"]
    assert receipts[-1]["strict_acceptance_granted"] is False
    assert not any(r.get("blocking_constraint") for r in done.result.get("operator_cegis", []))
    assert done.public_dict()["accepted"] is False


def _two_candidate_design_contract(goal, source):
    """Finite public authorization, declared before either verification call."""
    from sylph_tr.generation.search.signature_operator_search import synthesize_signature_operator_graph
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context
    seed = synthesize_signature_operator_graph(goal)
    context = prepare_retrieval_search_context(natural_language=source, candidate_id='declared-public-fixture',
        phase='initial', rag_enabled=True, requirement_environment=seed['goal_requirement_environment'], trusted_catalog=[])
    first = synthesize_signature_operator_graph(goal, operator_priority=context['operator_priority'])
    first_id = first['search']['accepted_candidate_id']
    second = synthesize_signature_operator_graph(goal, operator_priority=context['operator_priority'],
        synthesis_constraints={'blocked_candidate_ids': [first_id]})
    assert first['supported'] and second['supported']
    spans = [{'start': 0, 'end': len(source), 'quote': source}]
    holes = []
    for artifact, field in (('requirement_environment', 'augmented_requirement_environment'),
                            ('semantic_action_plan', 'semantic_action_plan')):
        before, after = first[field], second[field]
        assert set(before) == set(after)
        for key in sorted(before):
            if before[key] != after[key]:
                holes.append({'id': artifact + '-' + key, 'source_spans': deepcopy(spans),
                    'target': {'artifact': artifact, 'pointer': '/' + key},
                    'allowed_values': [deepcopy(before[key]), deepcopy(after[key])]})
    return ({'schema_version': 'sylph-tr.protocol-document-contract/1.0',
        'protocol_id': goal['protocol_id'], 'task_mode': 'synthesize_new',
        'source': {'id': 'explicit-two-candidate-public-fixture', 'revision': '1', 'sha256': text_sha256(source)},
        'obligations': [{'id': 'frozen-protocol-id', 'category': 'roles_and_identity', 'source_spans': spans,
            'target': {'artifact': 'requirement_environment', 'pointer': '/protocol_id'}, 'expected': goal['protocol_id']}],
        'holes': holes, 'ambiguities': [], 'unsupported_requirements': [], 'assumptions': []},
        [first_id, second['search']['accepted_candidate_id']])


@pytest.mark.parametrize('authorized', [False, True])
def test_bound_counterexample_refreshes_context_before_searching_next_graph(runtime, monkeypatch, authorized):
    from integration.test_semantic_action_server_adapter import _synthetic_bound_counterexample
    candidates = []
    def verify(**kwargs):
        candidates.append(kwargs["operator_composition"]["search"]["accepted_candidate_id"])
        if len(candidates) == 1:
            evidence = _synthetic_bound_counterexample(kwargs, "HostInjectiveAgreement")
            evidence['proofs'][0]['trace_quantifier'] = 'all-traces'
            return evidence
        return {"status": "semantic_fidelity_required", "accepted": False, "semantic_fidelity_passed": False,
                "executability_proved": True, "security_goal_proved": True, "proofs": []}
    monkeypatch.setattr(api, "run_semantic_action_pipeline", verify)
    monkeypatch.setattr(runtime, "_call_generation_chat", lambda **_: pytest.fail("host branch called LLM"))
    source = 'Authenticate Applicant to Authority.'
    contract, declared_candidates = _two_candidate_design_contract(signature_goal(), source)
    job = runtime.start_semantic_action_workflow({"natural_language": source,
        "signature_goal": signature_goal(), "executable_operator_mode": True, "text_rag_enabled": True,
        "provider": "deepseek", **({'document_contract': contract} if authorized else {})})
    runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    done = runtime.get_generation_workflow(job.workflow_id)
    if not authorized:
        assert candidates == declared_candidates[:1]
        assert done.result['repair_disposition'] == 'needs_authorized_revision'
        assert done.result['operator_cegis'][0]['terminal_reason'] == 'needs_authorized_revision'
        assert done.public_dict()['accepted'] is False
        return
    assert candidates == declared_candidates and candidates[0] != candidates[1], (done.error, done.result)
    audit = done.result["retrieval_search_audit"]
    receipts = [r for r in audit if r.get("schema_version") == "sylph-tr.retrieval-guided-search-receipt/1.0"]
    assert len(receipts) == 2, "counterexample search bypasses the shared retrieval/search boundary"
    contexts = {r["context_sha256"]: r for r in audit if "context_sha256" in r and "binding" in r}
    feedback = contexts[receipts[-1]["context_sha256"]]
    assert feedback["binding"]["phase"] == "repair"
    assert feedback["binding"]["candidate_sha256"] is not None
    assert receipts[0]["input_sha256"] == receipts[-1]["input_sha256"]  # frozen root
    assert receipts[0]["native_budget"] == receipts[-1]["native_budget"]
    assert done.public_dict()["accepted"] is False


def test_equal_retrieval_packets_do_not_alias_candidate_contexts(runtime):
    environment, good = public_fixture()
    environment = current_import_fixture(environment, 'Authenticate Alice to Bob.')
    bad = deepcopy(good)
    next(o for s in bad["steps"] for o in s["operations"] if o["kind"] == "sign_registered")["key_ref"] = next(
        k["id"] for k in environment["keys"] if k["kind"] == "verification_public")
    job = runtime.start_semantic_action_workflow({"natural_language": "Authenticate Alice to Bob.",
        "requirement_environment": environment, "provider": "deepseek", "executable_operator_mode": False})
    first = runtime._build_workflow_retrieval(job, phase="repair", natural_language=job.natural_language,
        requirement_environment=environment, plan=good)
    second = runtime._build_workflow_retrieval(job, phase="repair", natural_language=job.natural_language,
        requirement_environment=environment, plan=bad)
    assert first == second  # equal query/ranking is legitimate, not a digest collision
    assert runtime._workflow_retrieval_context(job, first)["binding"]["candidate_sha256"] == canonical_sha256(good)
    assert runtime._workflow_retrieval_context(job, second)["binding"]["candidate_sha256"] == canonical_sha256(bad)
    with pytest.raises(ValueError, match="current workflow context"):
        runtime._workflow_retrieval_context(job, deepcopy(first))  # historical bytes are not a live handle
    cancelled = threading.Event()
    cancelled.set()
    runtime._execute_semantic_action_workflow(job.workflow_id, cancelled)
    with pytest.raises(ValueError, match="current workflow context"):
        runtime._workflow_retrieval_context(job, first)  # previous execution handle


@pytest.mark.parametrize("enabled", [False, True])
def test_benchmark_retry_keeps_frozen_policy_across_the_shared_boundary(runtime, tmp_path, enabled):
    from unit.test_semantic_action_plan import base_environment, base_plan
    from unit.test_semantic_action_rag import public_test_snapshot
    from sylph_tr.benchmark.host_contracts import HostContractStore
    from sylph_tr.generation.semantic_action_plan import validate_requirement_environment
    snapshot = public_test_snapshot()
    environment = dict(validate_requirement_environment(base_environment()).normalized)
    source = "Public test: Alice signs a challenge for Bob."
    environment = current_import_fixture(environment, source)
    registry = {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {"public-test": {
        "natural_language": source, "requirement_environment": environment,
        "threat_model": {"network": "active", "keys": "uncompromised"},
        "property_ast": compile_semantic_action_plan(base_plan(), environment)["compiled_protocol"]["property_ast"],
        "review_scope": ["test fixture only"], "interpretation_status": "needs_review", "benchmark_mode": True}}}
    runtime._contract_store = HostContractStore(tmp_path / "independent-benchmark-trust", registry,
        source_fingerprint=api._LOADED_SOURCE_FINGERPRINT)
    runtime.benchmark_rag_manifest = snapshot["benchmark_policy"].manifest
    runtime.trusted_public_rag_catalog = snapshot["trusted_catalog"]
    job = runtime.start_semantic_action_workflow({"host_task_id": "public-test", "natural_language": source,
        "provider": "deepseek", "executable_operator_mode": False, "text_rag_enabled": enabled,
        "benchmark_mode": True})
    frozen_policy = runtime._rag_policy(job)
    first = runtime._build_workflow_retrieval(job, phase="initial", natural_language=source,
        requirement_environment=environment, excluded_family_ids=job.excluded_family_ids)
    runtime._update_workflow_job(job.workflow_id, state="rejected")
    # Mutable global configuration cannot weaken the inherited task contract.
    runtime.benchmark_rag_manifest = {}
    retry = runtime.retry_generation_workflow(job.workflow_id)
    second = runtime._build_workflow_retrieval(retry, phase="retry", natural_language=source,
        requirement_environment=environment, excluded_family_ids=retry.excluded_family_ids)
    assert runtime._rag_policy(retry) == frozen_policy
    assert first["policy_sha256"] == second["policy_sha256"]
    assert first["retrieved_units"] == second["retrieved_units"]
    prompt = runtime._workflow_prompt_guidance(retry, second)
    assert bool(prompt["retrieved_cross_family_semantics"]) is enabled
    assert "needham-schroeder-lowe" not in second["retrieved_family_ids"]
    assert retry.public_dict()["accepted"] is False


def test_proof_only_resume_preserves_audit_without_reactivating_old_handles(runtime, tmp_path, monkeypatch):
    from types import SimpleNamespace
    from sylph_tr.benchmark.host_contracts import HostContractStore
    from sylph_tr.generation.semantic_action_plan import validate_requirement_environment
    environment, plan = public_fixture()
    environment = dict(validate_requirement_environment(environment).normalized)
    source = "Public test: Alice authenticates to Bob."
    environment = current_import_fixture(environment, source)
    registry = {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {"public-test": {
        "natural_language": source, "requirement_environment": environment,
        "threat_model": {"network": "active", "keys": "uncompromised"},
        "property_ast": compile_semantic_action_plan(plan, environment)["compiled_protocol"]["property_ast"],
        "review_scope": ["test fixture only"], "interpretation_status": "needs_review", "benchmark_mode": False}}}
    runtime._contract_store = HostContractStore(tmp_path / "independent-resume-trust", registry,
        source_fingerprint=api._LOADED_SOURCE_FINGERPRINT)
    job = runtime.start_semantic_action_workflow({"host_task_id": "public-test", "natural_language": source,
        "provider": "deepseek", "executable_operator_mode": False, "text_rag_enabled": True})
    packet = runtime._build_workflow_retrieval(job, phase="initial", natural_language=source,
        requirement_environment=environment)
    runtime._update_workflow_job(job.workflow_id, state="paused", result={
        "run_id": "test-proof-fixture", "semantic_action_plan": plan, "retrieval": packet})
    audit = deepcopy(job.result["retrieval_search_audit"])
    # Model the absence of live process state after restoration. This is a
    # deterministic orchestration test, not a real prover/process-resume test.
    runtime._retrieval_search_audit.clear()
    runtime._retrieval_search_handles.clear()
    runtime._retrieval_packets.clear()
    monkeypatch.setattr(runtime, "_queue_for_job", lambda _: SimpleNamespace(_read=lambda _: {}))
    monkeypatch.setattr(runtime, "_run_bound_semantic_pipeline", lambda *_args, **_kwargs: {
        "status": "semantic_fidelity_required", "accepted": False})
    monkeypatch.setattr(runtime._task_executor, "submit", lambda _key, work: work(threading.Event()))
    runtime.resume_semantic_action_workflow(job.workflow_id, {})
    assert job.state == "awaiting_fidelity", job.error
    assert job.result.get("retrieval_search_audit") == audit
    assert job.public_dict()["accepted"] is False
    with pytest.raises(ValueError, match="current workflow context"):
        runtime._workflow_retrieval_context(job, packet)


def test_direct_goal_request_and_call_ledger_identify_the_same_guidance(runtime, monkeypatch):
    requests = []
    def transport(request, **kwargs):
        requests.append(json.loads(request.data))
        # Intentionally invalid public requirement plan; this test ends at
        # the request boundary and does not pretend to generate a protocol.
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": "{}"},
            "finish_reason": "stop"}], "usage": {}}).encode())
    monkeypatch.setattr(api, "urlopen", transport)
    job = runtime.start_semantic_action_workflow({"natural_language": "Authenticate Applicant to Authority.",
        "signature_goal": signature_goal(), "executable_operator_mode": False,
        "text_rag_enabled": False, "provider": "deepseek"})
    runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    assert requests, job.error
    payload = json.loads(requests[0]["messages"][-1]["content"])
    context = next(r for r in job.result["retrieval_search_audit"] if r.get("binding", {}).get("candidate_id")
        == payload["retrieval_search_binding"]["candidate_id"])
    assert payload["atomic_guidance"]["operators"] == []
    ledger = runtime._model_ledger_snapshot(job.workflow_id)["model_call_records"]
    assert ledger[0]["retrieval_sha256"] == canonical_sha256(context["retrieval"])
    assert job.public_dict()["accepted"] is False
