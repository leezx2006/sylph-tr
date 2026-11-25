"""Actual candidate admission, bounded local execution and unchanged authority."""
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
import pytest

from unit.test_v7_release import public_request, candidate
from sylph_tr.hashing import text_sha256
from sylph_tr.runtime.providers import local_lora_provider as provider
from sylph_tr.runtime.workflow import semantic_action_pipeline as pipeline
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.training import local_candidate


@pytest.mark.parametrize("value", [True, [], {}, {"provider": "unknown"},
    {"provider": "compiler", "max_repairs": 1}, {"provider": "v7_lora", "path": "elsewhere"},
    {"provider": "v7_lora", "max_new_tokens": True}, {"provider": "v7_lora", "max_new_tokens": 8193},
    {"provider": "v7_lora", "timeout_seconds": "300"}, {"provider": "v7_lora", "max_repairs": 2}])
def test_candidate_options_reject_unknowns_types_and_bounds(value):
    with pytest.raises(ValueError): provider.candidate_options(value)


def test_cpu_profile_does_not_impersonate_historical_cuda(monkeypatch):
    installed = {**local_candidate.RUNTIME_VERSIONS, "torch": "2.9.1+cpu"}
    monkeypatch.setattr(local_candidate.importlib.metadata, "version", installed.__getitem__)
    cpu = local_candidate.runtime_packages(execution_profile="cpu_nf4")
    assert cpu["versions_match"] and not cpu["historical_execution_profile"]
    assert not local_candidate.runtime_packages()["versions_match"]
    assert not cpu["models_initialized"] and not cpu["inference_verified"]
    with pytest.raises(ValueError): local_candidate.runtime_packages(execution_profile="auto")


@pytest.fixture
def local_host(tmp_path, monkeypatch):
    # Legacy candidate execution controls; real RAG binding is tested separately.
    monkeypatch.setattr(provider, '_prepare_code_context', lambda *args: None)
    request = public_request()
    env = elaborate_requirement_semantic_plan(request["requirement_semantic_plan"], source_text=request["source_text"])["requirement_environment"]
    host = SimpleNamespace(repository_root=Path(__file__).resolve().parents[2], artifacts_root=tmp_path,
        security=SimpleNamespace(max_model_calls_per_workflow=7), _model_call_ledgers={})
    job = SimpleNamespace(workflow_id="a"*24, natural_language=request["source_text"], result={},
        candidate_requirement_plan=request["requirement_semantic_plan"],
        candidate_generation={"provider": "v7_lora", "max_repairs": 1})
    def update(_id, **kwargs): job.result = deepcopy(kwargs["result"])
    host._update_workflow_job = update
    identity = tmp_path / "base.json"
    identity.write_text('{}')
    config = {"configuration_sha256": "b"*64, "base_model": tmp_path, "base_manifest": identity,
              "artifacts": tmp_path, "python_executable": Path(__import__('sys').executable),
              "execution_profile": "cpu_nf4", "cpu_threads": 4}
    monkeypatch.setattr(provider, "load_runtime_config", lambda _: config)
    kwargs = dict(run_id="actual-candidate", requirement_environment=env,
        semantic_action_plan=request["semantic_action_plan"], source_text=request["source_text"],
        config=pipeline.SemanticActionPipelineConfig(tamarin="not-a-real-prover", artifact_dir=tmp_path / "proof"))
    return host, job, request, kwargs


def install_worker(monkeypatch, texts, status="candidate_generated_not_accepted"):
    calls=[]
    def worker(request, **kwargs):
        calls.append(deepcopy(request))
        assert kwargs["execution_profile"] == "cpu_nf4" and kwargs["run_audit"] is False
        directory=kwargs["output"]; directory.mkdir(parents=True)
        (directory / "candidate.spthy").write_text(texts[min(len(calls)-1,len(texts)-1)], encoding="utf-8")
        return {"status":status,"accepted":False,"fresh_inference_attempts":1,
                "usage":{"input_tokens":20,"output_tokens":30,"hit_token_limit":False}}
    monkeypatch.setattr(provider,"run_local_candidate",worker)
    return calls


@pytest.mark.parametrize("status", ["timeout", "cancelled", "tool_error", "token_budget_exhausted"])
def test_failed_local_calls_are_counted_without_any_proof_or_fallback(local_host, monkeypatch, status):
    host, job, req, kwargs=local_host
    calls=install_worker(monkeypatch,[candidate(req)],status)
    def forbidden(**_): pytest.fail("failed inference cannot enter proof execution")
    result=provider.run_bound_lora_pipeline(host,job,pipeline_kwargs=kwargs,evaluate_pipeline=forbidden)
    assert result["status"]==status and not result["accepted"]
    assert len(calls)==1 and len(host._model_call_ledgers[job.workflow_id])==1
    assert host._model_call_ledgers[job.workflow_id][0]["provider_called"]
    assert not result["lora_generation"]["compiler_fallback_used"]


def test_actual_malformed_output_reaches_current_compiler_and_independent_surface_checker(local_host,monkeypatch):
    host,job,req,kwargs=local_host
    job.candidate_generation["max_repairs"]=0
    actual="theory InvalidCandidate\nbegin\nend\n"
    install_worker(monkeypatch,[actual])
    def forbidden(*args,**kwargs): pytest.fail("invalid actual output must not reach Tamarin")
    monkeypatch.setattr(pipeline,"seal_compiled_protocol_rules",forbidden)
    result=provider.run_bound_lora_pipeline(host,job,pipeline_kwargs=kwargs,evaluate_pipeline=pipeline.run_semantic_action_pipeline)
    assert result["status"]=="compilation_evidence_rejected" and not result["accepted"]
    assert result["lora_generation"]["selected_model_sha256"]==text_sha256(actual)
    assert result["compiler_reference_sha256"]!=text_sha256(actual)


@pytest.mark.parametrize('usage', [None, {}, {'hit_token_limit':False}, {'input_tokens':True,'output_tokens':3}])
def test_incomplete_usage_is_recorded_without_crashing_or_claiming_exact_zero(local_host,monkeypatch,usage):
    host,job,req,kwargs=local_host
    monkeypatch.setattr(provider,'run_local_candidate',lambda *a,**kw:dict(
        status='tool_error',accepted=False,fresh_inference_attempts=1,usage=usage))
    result=provider.run_bound_lora_pipeline(host,job,pipeline_kwargs=kwargs,
        evaluate_pipeline=lambda **kw:pytest.fail('failed worker must not reach proof'))
    assert result['status']=='tool_error'
    row=host._model_call_ledgers[job.workflow_id][0]
    assert row['provider_called'] and row['usage_missing'] is True
    assert row['total_tokens'] is None


def test_actual_candidate_passes_lowering_and_kernel_but_missing_tool_stays_a_tool_failure(local_host,monkeypatch):
    host,job,req,kwargs=local_host
    job.candidate_generation["max_repairs"]=0
    actual=candidate(req)+"\n\n"
    install_worker(monkeypatch,[actual])
    result=provider.run_bound_lora_pipeline(host,job,pipeline_kwargs=kwargs,evaluate_pipeline=pipeline.run_semantic_action_pipeline)
    assert result["status"]=="tool_unavailable",result
    assert result["canonical_kernel_check"]["passed"]
    assert result["canonical_kernel_check"]["binding"]["model_sha256"]==text_sha256(actual)
    assert not result["accepted"] and not result["lora_generation"]["compiler_fallback_used"]


@pytest.mark.parametrize("mutation", ["role", "restriction", "goal", "persistent_state"])
def test_rehashed_external_changes_cannot_bypass_frozen_obligations(local_host,monkeypatch,mutation):
    host,job,req,kwargs=local_host
    job.candidate_generation["max_repairs"]=0
    original=candidate(req)
    if mutation=='role': actual=original.replace('Alice','Mallory')
    elif mutation=='restriction': actual=original.replace('\nend', '\nrestriction Filter:\n  "All x #i. K(x) @ i ==> F"\n\nend')
    elif mutation=='goal': actual=original.replace('==>', '<=>',1)
    else:
        from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
        compiled=compile_semantic_action_plan(req['semantic_action_plan'],kwargs['requirement_environment'])['compiled_protocol']
        state=next(f['name'] for u in compiled['codegen_units'] if u['kind']=='rule'
                   for f in u['premises']+u['conclusions'] if 'PendingChallenge' in f['name'])
        actual=original.replace(state+'(', '!'+state+'(',1)
    assert actual!=original
    install_worker(monkeypatch,[actual])
    result=provider.run_bound_lora_pipeline(host,job,pipeline_kwargs=kwargs,evaluate_pipeline=pipeline.run_semantic_action_pipeline)
    assert result['status']=='compilation_evidence_rejected',result
    assert not result['accepted'] and result['lora_generation']['selected_model_sha256']==text_sha256(actual)


@pytest.mark.parametrize('rejected',['compilation_evidence_rejected','static_rejected'])
def test_repair_uses_actual_failed_code_and_never_changes_plans(local_host,monkeypatch,rejected):
    host,job,req,kwargs=local_host
    bad="theory Bad\nbegin\nend\n"; good=candidate(req)
    calls=install_worker(monkeypatch,[bad,good])
    evaluated=[]
    def evaluate(**args):
        evaluated.append(args)
        return {"status":rejected if len(evaluated)==1 else "semantic_fidelity_required","accepted":False,
                "diagnostic":{"code":"fixture.structural_mismatch"}}
    result=provider.run_bound_lora_pipeline(host,job,pipeline_kwargs=kwargs,evaluate_pipeline=evaluate)
    assert len(calls)==2 and calls[1]["task"]=="repair" and calls[1]["erroneous_model"]==bad
    assert calls[0]["semantic_action_plan"]==calls[1]["semantic_action_plan"]==req["semantic_action_plan"]
    assert [args["candidate_model_spthy"] for args in evaluated]==[bad,good]
    assert evaluated[0]["run_id"]!=evaluated[1]["run_id"]
    assert not result["accepted"] and not result["lora_generation"]["compiler_fallback_used"]
    assert len(host._model_call_ledgers[job.workflow_id])==2
    from sylph_tr.runtime.providers.call_evidence import verify_model_call_directory
    for row in host._model_call_ledgers[job.workflow_id]:
        assert verify_model_call_directory(host.artifacts_root/row["artifact_directory"])["passed"]


def test_budget_and_requirement_drift_stop_before_loading(local_host,monkeypatch):
    host,job,req,kwargs=local_host
    def forbidden(*args,**kwargs): pytest.fail("no model calls allowed")
    monkeypatch.setattr(provider,"run_local_candidate",forbidden)
    host._model_call_ledgers[job.workflow_id]=[{"provider_called":True} for _ in range(7)]
    result=provider.run_bound_lora_pipeline(host,job,pipeline_kwargs=kwargs,evaluate_pipeline=forbidden)
    assert result["status"]=="budget_exhausted" and not result["accepted"]
    kwargs["requirement_environment"]={**kwargs["requirement_environment"],"protocol_id":"Changed"}
    with pytest.raises(ValueError,match="frozen_requirement_plan_mismatch"):
        provider.run_bound_lora_pipeline(host,job,pipeline_kwargs=kwargs,evaluate_pipeline=forbidden)


def test_resume_reuses_identical_candidate_and_rejects_tampering(local_host,monkeypatch):
    host,job,req,kwargs=local_host
    calls=install_worker(monkeypatch,[candidate(req)])
    result=provider.run_bound_lora_pipeline(host,job,pipeline_kwargs=kwargs,
        evaluate_pipeline=lambda **args:{"status":"paused","accepted":False})
    job.result=result
    monkeypatch.setattr(provider,"verify_adapters",lambda _:None)
    monkeypatch.setattr(provider,"verify_local_base",lambda *_:None)
    resumed_ids=[]
    def resume(**args):
        resumed_ids.append(args['run_id'])
        return {"status":"semantic_fidelity_required","accepted":False}
    second=provider.run_bound_lora_pipeline(host,job,pipeline_kwargs=kwargs,
        evaluate_pipeline=resume)
    assert len(calls)==1 and not second["accepted"]
    assert resumed_ids==[kwargs['run_id']+'-lora-0']
    selected_id=job.result['lora_generation'].pop('selected_run_id')
    with pytest.raises(ValueError,match='proof_resume_identity_mismatch'):
        provider.run_bound_lora_pipeline(host,job,pipeline_kwargs=kwargs,evaluate_pipeline=resume)
    job.result['lora_generation']['selected_run_id']=selected_id
    Path(job.result["lora_generation"]["selected_model_path"]).write_text("tampered",encoding="utf-8")
    with pytest.raises(ValueError,match="selected_candidate_changed"):
        provider.run_bound_lora_pipeline(host,job,pipeline_kwargs=kwargs,evaluate_pipeline=lambda **_:None)


def test_public_workflow_preparation_binds_exact_trimmed_source_and_preserves_authority():
    from tools.training.prepare_local_lora_workflow import workflow_request
    from sylph_tr.runtime.api.server import _validated_semantic_action_checkpoint
    request=public_request()
    payload=workflow_request(request,task_mode='model_existing',max_new_tokens=512,max_repairs=0)
    assert payload['natural_language']==request['source_text'].strip()
    assert payload['candidate_requirement_plan']==request['requirement_semantic_plan']
    assert payload['task_mode']=='model_existing'
    assert payload['candidate_generation']['max_new_tokens']==512
    assert payload['candidate_generation']['max_repairs']==0
    assert not payload['operator_cegis_enabled'] and payload['text_rag_enabled']
    assert payload['retrieval_scope']=='public_and_atomic'
    assert not ({'accepted','user_confirmed','semantic_fidelity_passed'} & set(payload))
    _validated_semantic_action_checkpoint(payload['semantic_action_checkpoint'],
        source_text=payload['natural_language'],requirement_environment=payload['requirement_environment'])
    with pytest.raises(ValueError,match='task mode'):
        workflow_request(request,task_mode='guess')
