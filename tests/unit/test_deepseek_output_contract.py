"""Real workflow/provider request assembly; HTTP and prover responses are fixtures.

No API secrets, frozen experiment files, hidden catalogs, or paid calls.
"""
from copy import deepcopy
import io
import json
import sys
import threading
from urllib.error import HTTPError

import pytest

from sylph_tr.benchmark import server as api
from sylph_tr.benchmark.call_evidence import verify_model_call_directory
from sylph_tr.generation.semantic_action_plan import (
    compile_semantic_action_plan, validate_requirement_environment, SemanticActionError,
    semantic_action_plan_patch_contract, apply_semantic_action_plan_patch,
)
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_benchmark_rag_isolation import policy, host_manifest
from current_requirements import current_import_fixture


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    for name in ("SYLPH_TR_ENV_FILE", "SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE", "SYLPH_TR_HOST_TASK_REGISTRY",
                 "SYLPH_TR_PUBLIC_RAG_CATALOG", "SYLPH_TR_PUBLIC_RAG_MANIFEST", "SYLPH_TR_BENCHMARK_RAG_MANIFEST"):
        monkeypatch.setenv(name, "")
    root=tmp_path/"empty-host"
    root.mkdir()
    instance=api.BenchmarkApiRuntime(repository_root=root,cases_path=root/"unused",artifacts_root=tmp_path/"artifacts",
        deepseek_api_key="offline-fixture-not-a-secret",deepseek_base_url="https://fixture.invalid",deepseek_model="deepseek-v4-pro",
        console_token="offline-fixture",tamarin=sys.executable,strict_json_schema_decoding=False,executable_operator_mode_default=False,
        host_task_registry={"schema_version":"sylph-tr.host-task-registry/1.0","tasks":{}},
        benchmark_rag_manifest={},public_rag_manifest={},trusted_public_rag_catalog=[])
    instance._model_call_context.provider="deepseek"
    instance._model_call_context.workflow_id="offline-output-contract"
    yield instance
    instance.close()


def response(value):
    return io.BytesIO(json.dumps({"model":"deepseek-v4-pro","choices":[{"message":{"content":json.dumps(value)},
        "finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":10,"total_tokens":20}}).encode())


def delivered_schema(packet):
    found=[]
    for message in packet["messages"]:
        try: data=json.loads(message["content"])
        except ValueError: continue
        if isinstance(data,dict) and "response_schema" in data:
            assert message["role"]=="system"
            found.append(data["response_schema"])
    assert len(found)==1, "Host output schema must reach actual provider messages exactly once"
    return found[0]


def test_json_mode_without_schema_or_retrieval_supplies_explicit_json_instruction(runtime,monkeypatch):
    sent=[]
    def http(request,**kwargs):
        packet=json.loads(request.data)
        sent.append(packet)
        assert "json" in " ".join(m["content"] for m in packet["messages"]).lower()
        return response({"answer":1})
    monkeypatch.setattr(api,"urlopen",http)
    original=[{"role":"user","content":"Return one object."}]
    runtime._call_generation_chat(messages=original,model="deepseek-v4-pro",temperature=0,max_tokens=4000,timeout_seconds=10)
    assert original==[{"role":"user","content":"Return one object."}]
    assert sent[0]["response_format"]=={"type":"json_object"}


@pytest.mark.parametrize("strict",[False,True])
def test_provider_delivers_exact_nested_contract_without_mutating_inputs(runtime,monkeypatch,strict):
    runtime.strict_json_schema_decoding=strict
    schema=semantic_action_plan_patch_contract(base_environment(),failed_step_id="BobAccept",role="Bob")
    before=deepcopy(schema)
    messages=[{"role":"user","content":json.dumps({"context":{},"natural_language":"Repair this step."})}]
    original=deepcopy(messages)
    sent=[]
    def http(request,**kwargs):
        packet=json.loads(request.data)
        sent.append(packet)
        assert delivered_schema(packet)==before
        return response({})
    monkeypatch.setattr(api,"urlopen",http)
    result=runtime._call_generation_chat(messages=messages,model="deepseek-v4-pro",temperature=0,max_tokens=4000,
        timeout_seconds=10,response_schema=schema,schema_name="semantic_action_step_patch")
    assert messages==original and schema==before
    assert sent[0]["messages"][-1]==original[-1]
    assert result["_sylph_structured_output"]["strict"] is strict
    ledger=runtime._model_ledger_snapshot("offline-output-contract")
    record=ledger["model_call_records"][0]
    assert verify_model_call_directory(runtime.artifacts_root/record["artifact_directory"])["passed"]


def test_schema_fallback_preserves_contract_and_accounts_for_both_attempts(runtime,monkeypatch):
    runtime.strict_json_schema_decoding=True
    schema={"type":"object","properties":{"value":{"enum":["allowed"]}},"required":["value"],"additionalProperties":False}
    sent=[]
    def http(request,**kwargs):
        packet=json.loads(request.data)
        sent.append(packet)
        if len(sent)==1:
            raise HTTPError(request.full_url,400,"unsupported",{},io.BytesIO(b"unsupported response_format"))
        assert delivered_schema(packet)==schema
        return response({"value":"allowed"})
    monkeypatch.setattr(api,"urlopen",http)
    result=runtime._call_generation_chat(messages=[{"role":"user","content":"Return an object."}],
        model="deepseek-v4-pro",temperature=0,max_tokens=4000,timeout_seconds=10,response_schema=schema)
    assert [r["response_format"]["type"] for r in sent]==["json_schema","json_object"]
    assert sent[0]["messages"]==sent[1]["messages"]
    assert result["_sylph_structured_output"]["strict"] is False
    assert runtime._model_ledger_snapshot("offline-output-contract")["model_calls"]==2


@pytest.mark.parametrize("rag_enabled",[False,True])
def test_canonical_local_repair_delivers_same_patch_envelope_and_keeps_rag_switch(runtime,monkeypatch,rag_enabled):
    env,correct=base_environment(),base_plan()
    env=current_import_fixture(env,"Authenticate Alice to Bob.")
    bad=deepcopy(correct)
    del bad["steps"][2]["operations"][2]
    normalized=validate_requirement_environment(env).normalized
    checkpoint=api._make_semantic_action_checkpoint(bad,normalized,source_text="Authenticate Alice to Bob.")
    monkeypatch.setattr(runtime,"_require_capability",lambda *_args,**_kwargs:None)
    monkeypatch.setattr(runtime._task_executor,"submit",lambda *_args,**_kwargs:None)
    monkeypatch.setattr(runtime,"_rag_policy",lambda *_args,**_kwargs:policy(host_manifest()))
    job=runtime.start_semantic_action_workflow({"natural_language":"Authenticate Alice to Bob.",
        "requirement_environment":env,"provider":"deepseek","model":"deepseek-v4-pro",
        "text_rag_enabled":rag_enabled,"executable_operator_mode":False,"repair_policy":{"mode":"off"}},
        semantic_action_checkpoint=checkpoint)
    sent=[]
    patch={"schema_version":"sylph-tr.semantic-action-plan-patch/1.0","protocol_id":"SignedChallenge",
        "step_id":"BobAccept","operations":correct["steps"][2]["operations"]}
    def http(request,**kwargs):
        packet=json.loads(request.data)
        sent.append(packet)
        schema=delivered_schema(packet)
        assert set(schema["required"])=={"schema_version","protocol_id","step_id","operations"}
        assert schema["additionalProperties"] is False
        assert "role" not in schema["properties"]
        body=json.loads(packet["messages"][-1]["content"])
        assert "role" in body["instruction"] and "not" in body["instruction"]
        assert "Keep its step_id and role" not in body["instruction"]
        assert bool(body["atomic_guidance"]["operators"]) is rag_enabled
        assert "security_goals" not in body["public_requirement_environment"]
        return response(patch)
    evaluations=[]
    def pipeline(**kwargs):
        evaluations.append(deepcopy(kwargs["semantic_action_plan"]))
        try: compile_semantic_action_plan(kwargs["semantic_action_plan"],kwargs["requirement_environment"])
        except SemanticActionError as exc:
            return {"status":"semantic_action_rejected","accepted":False,"diagnostic":exc.to_data()}
        return {"status":"tool_error","accepted":False,"executability_proved":False,"security_goal_proved":False,
            "diagnostic":{"code":"fixture.no_prover","message":"Compiler only; no machine proof claimed"}}
    monkeypatch.setattr(api,"urlopen",http)
    monkeypatch.setattr(api,"run_semantic_action_pipeline",pipeline)
    runtime._execute_semantic_action_workflow(job.workflow_id,threading.Event())
    assert len(sent)==1,job.error
    assert job.error is None,job.error
    assert evaluations[-1]==correct
    assert job.result["semantic_action_plan"]==correct
    assert job.public_dict()["accepted"] is False
    records=runtime._model_ledger_snapshot(job.workflow_id)["model_call_records"]
    assert len(records)==1
    assert verify_model_call_directory(runtime.artifacts_root/records[0]["artifact_directory"])["passed"]


@pytest.mark.parametrize("fault",["old_envelope","wrong_identity","extra_role","wrong_key"])
def test_local_gate_does_not_repair_or_accept_invalid_model_output(fault):
    env,plan=base_environment(),base_plan()
    patch={"schema_version":"sylph-tr.semantic-action-plan-patch/1.0","protocol_id":"SignedChallenge",
        "step_id":"BobAccept","operations":deepcopy(plan["steps"][2]["operations"])}
    if fault=="old_envelope":
        del patch["schema_version"]
        del patch["protocol_id"]
        patch["role"]="Bob"
    elif fault=="wrong_identity": patch["protocol_id"]="Other"
    elif fault=="extra_role": patch["role"]="Bob"
    else:
        next(op for op in patch["operations"] if op["kind"]=="verify_registered_signature")["key_ref"]="alice_sk"
    before=deepcopy(patch)
    with pytest.raises(SemanticActionError): apply_semantic_action_plan_patch(plan,patch,env)
    assert patch==before
