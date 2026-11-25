"""Stage boundaries preserve public payloads and cannot require a full runtime."""
from copy import deepcopy
import importlib
import importlib.util
import json
from types import SimpleNamespace
import threading

import pytest

from sylph_tr.benchmark import server as api
from unit.test_semantic_action_plan import base_environment, base_plan


def stage(name):
    path = f"sylph_tr.benchmark.semantic_execution_{name}"
    assert importlib.util.find_spec(path) is not None, f"missing independently callable {name} stage"
    return importlib.import_module(path)


def test_existing_environment_needs_no_model_and_retains_disabled_retrieval():
    module = stage("requirements")
    calls = []
    packet = {"retrieval_sha256": "public-only", "enabled": False}
    context = SimpleNamespace()
    def no_model(**kwargs):
        raise AssertionError("declared environment must not be reinterpreted")
    def retrieve(job, **kwargs):
        calls.append(kwargs)
        return packet
    host = SimpleNamespace(_build_workflow_retrieval=retrieve, _model_call_context=context,
                           _call_generation_chat=no_model)
    job = SimpleNamespace(result={}, executable_operator_mode=False, signature_goal=None,
        retrieval_scope="public_and_atomic",
        signature_goal_mode=False, natural_language="Public fixture", excluded_family_ids=[],
        requirement_environment=base_environment())
    result = module.prepare_requirements(host, job, "fixture", threading.Event(),
                                        _ports=api._runtime_semantic_execution_dependencies())
    # Normalization adds defaults; the semantic input remains unchanged.
    assert result.environment.normalized["values"] == base_environment()["values"]
    assert result.environment.protocol_id == base_environment()["protocol_id"]
    assert job.requirement_environment == base_environment()
    assert result.requirement_semantic_plan is None
    assert result.design_retrieval is packet
    assert context.retrieval_payload is packet
    assert calls[0]["atomic_only"] is False
    assert calls[0]["phase"] == "initial"


def test_action_generation_delivers_filtered_public_context_and_checkpoint():
    requirements = stage("requirements")
    module = stage("actions")
    from sylph_tr.generation.semantic_action_plan import validate_requirement_environment
    environment = validate_requirement_environment(base_environment())
    packet = {"retrieval_scope": "public", "retrieved_family_ids": [],
        "retrieved_target_family": False, "forbidden_oracle_material_present": False,
        "retrieval_sha256": "p", "retrieved_operator_ids": [], "operator_catalog_sha256": "o",
        "retrieved_atomic_operator_ids": [], "atomic_operator_catalog_sha256": "a", "authority": "public"}
    req = requirements.RequirementStage(environment, {}, None, None, [], False, packet, False, None)
    requests, updates = [], []
    plan = base_plan()
    def generate(**kwargs):
        requests.append(kwargs)
        return deepcopy(plan)
    host = SimpleNamespace(_build_workflow_retrieval=lambda *a, **k: packet,
        _model_call_context=SimpleNamespace(), _model_ledger_snapshot=lambda _: {},
        _update_workflow_job=lambda *a, **k: updates.append(k),
        _workflow_prompt_guidance=lambda *a: {"public_guidance": "fixture"},
        _call_generation_chat=generate)
    job = SimpleNamespace(result={}, signature_goal=None, executable_operator_mode=False,
        clarification_id=None, task_mode="synthesize_new",
        natural_language="Public fixture", excluded_family_ids=[], synthesis_constraints={},
        benchmark_mode=False, text_rag_enabled=False, semantic_action_checkpoint=None,
        model="fixture", model_timeout_seconds=30)
    result = module.generate_actions(host, job, "fixture", threading.Event(), req,
                                    _ports=api._runtime_semantic_execution_dependencies())
    assert result.plan == plan
    assert len(requests) == 1
    request = requests[0]
    payload = json.loads(request["messages"][1]["content"])
    assert "security_goals" not in payload["public_requirement_environment"]
    assert payload["public_guidance"] == "fixture"
    assert request["schema_name"] == "semantic_action_plan"
    assert request["max_tokens"] == 8000
    assert updates[-1]["semantic_action_checkpoint"]["semantic_action_plan"] == plan


def test_evaluation_uses_current_environment_and_never_reuses_prior_candidate():
    module = stage("evaluation")
    from pathlib import Path
    observed = []
    def pipeline(job, **kwargs):
        observed.append(kwargs)
        return {"status": "semantic_action_rejected", "accepted": False}
    host = SimpleNamespace(_run_bound_semantic_pipeline=pipeline,
        _update_workflow_job=lambda *a, **k: None, artifacts_root=Path("isolated"), tamarin="fixture")
    ports = SimpleNamespace(SemanticActionPipelineConfig=lambda **k: k, resolve_tamarin_binary=lambda value: value)
    job = SimpleNamespace(result={}, executable_operator_mode=True, document_contract=None,
        natural_language="public", rule_seal_timeout_seconds=1, static_timeout_seconds=2, proof_timeout_seconds=3)
    state = module.EvaluationState()
    for revision in (1, 2):
        result = module.evaluate_candidate(host, job, "id", {"candidate": revision},
            environment=SimpleNamespace(normalized={"revision": revision}),
            operator_composition={"revision": revision}, direct_signature_goal=False,
            source_admission={"allowed_to_search": True}, repair_attempts=[], state=state,
            cancel_event=threading.Event(), _ports=ports)
        assert result["accepted"] is False
    assert [x["run_id"] for x in observed] == ["id-evaluation-001", "id-evaluation-002"]
    assert [x["requirement_environment"] for x in observed] == [{"revision": 1}, {"revision": 2}]
    assert [x["operator_composition"] for x in observed] == [{"revision": 1}, {"revision": 2}]


def test_running_evaluation_discards_previous_proofs_and_fidelity_but_keeps_frozen_context():
    module = stage('evaluation')
    from pathlib import Path
    updates = []
    old = dict(model_sha256='old', proofs=[{'lemma':'old', 'status':'verified'}],
        semantic_fidelity_passed=True, security_goal_proved=True, executability_proved=True,
        strict_execution_receipt={'old':True}, strict_acceptance={'passed':True}, unified_verdict={'accepted':True},
        canonical_kernel_check={'passed':True}, typed_action_ir={'old':True},
        requirement_stage={'frozen':True}, cross_layer_feedback=[{'diagnostic':'retained'}])
    job = SimpleNamespace(result=deepcopy(old), executable_operator_mode=False, document_contract=None,
        natural_language='frozen', rule_seal_timeout_seconds=1, static_timeout_seconds=1, proof_timeout_seconds=1)
    host = SimpleNamespace(_run_bound_semantic_pipeline=lambda *a, **k: {'status':'semantic_action_rejected','accepted':False},
        _update_workflow_job=lambda *a, **k: updates.append(k), artifacts_root=Path('unused'), tamarin='fixture')
    result = module.evaluate_candidate(host, job, 'current', {'candidate':'new'},
        environment=SimpleNamespace(normalized={}), operator_composition={}, direct_signature_goal=False,
        source_admission={}, repair_attempts=[], state=module.EvaluationState(), cancel_event=threading.Event(),
        _ports=SimpleNamespace(SemanticActionPipelineConfig=lambda **k:k, resolve_tamarin_binary=lambda x:x))
    running = updates[0]['result']
    for key in ('model_sha256','proofs','strict_execution_receipt','strict_acceptance','unified_verdict','canonical_kernel_check','typed_action_ir'):
        assert key not in running
    assert not any(running[key] for key in ('accepted','semantic_fidelity_passed','security_goal_proved','executability_proved'))
    assert running['requirement_stage'] == old['requirement_stage']
    assert running['cross_layer_feedback'] == old['cross_layer_feedback']
    assert result == {'status':'semantic_action_rejected','accepted':False,'source_admission':{},'evaluation_run_id':'current-evaluation-001'}
    assert job.result == old


@pytest.mark.parametrize("status,want", [("semantic_fidelity_required", "awaiting_fidelity"),
    ("timeout", "timeout"), ("unknown", "rejected"), ("tool_error", "rejected")])
def test_completion_does_not_promote_machine_or_inconclusive_status(status, want):
    module = stage("completion")
    from sylph_tr.hashing import canonical_sha256
    updates = []
    host = SimpleNamespace(_model_ledger_snapshot=lambda _: {},
        _update_workflow_job=lambda *a, **k: updates.append(k))
    module.complete_workflow(host, "id", threading.Event(),
        result={"status": status, "accepted": False}, plan={}, requirement_stage={},
        requirement_semantic_plan=None, requirement_elaboration=None, requirement_semantic_plan_attempts=[],
        repair_attempts=[], global_repair_attempts=[], cross_layer_feedback=[],
        repair_policy=SimpleNamespace(summary=lambda: {}), rag_isolation={}, action_retrieval={},
        operator_composition={}, operator_cegis=[], operator_repair_decision=None,
        _ports=SimpleNamespace(TaskCancelledError=RuntimeError, canonical_sha256=canonical_sha256))
    assert updates[0]["state"] == want
    assert updates[0]["result"]["accepted"] is False


@pytest.mark.parametrize("part", ["requirements", "actions", "evaluation", "deterministic", "completion", "ports", "cross_repair", "global_repair", "local_repair", "operator_search"])
def test_stage_bytes_change_both_evidence_identities(part, monkeypatch):
    from pathlib import Path
    module = stage(part)
    path = Path(module.__file__).resolve()
    original_hash, original_read = api._sha256_file, Path.read_bytes
    before = api._generation_runtime_code_sha256(), api._verification_semantics_sha256()
    monkeypatch.setattr(api, "_sha256_file", lambda p: "f" * 64 if Path(p).resolve() == path else original_hash(p))
    monkeypatch.setattr(Path, "read_bytes", lambda p: original_read(p) + (b"\n# changed" if p.resolve() == path else b""))
    assert api._generation_runtime_code_sha256() != before[0]
    assert api._verification_semantics_sha256() != before[1]
