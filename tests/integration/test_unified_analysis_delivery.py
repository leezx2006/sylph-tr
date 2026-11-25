"""Real prompt/provider adapters; HTTP replies are fixed, never LLM evidence."""
from copy import deepcopy
import io
import json
from types import SimpleNamespace

import pytest

from integration.test_retrieval_search_server import runtime
from unit.test_protocol_document_contract import document_contract, SOURCE
from unit.test_semantic_action_plan import base_environment, base_plan
from sylph_tr.benchmark import server as api
from sylph_tr.generation.semantic_action_plan import semantic_action_plan_contract
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256


@pytest.mark.parametrize("rag_enabled", [False, True])
def test_current_host_analysis_and_contract_reach_actual_http_request(runtime, monkeypatch, tmp_path, rag_enabled):
    env, correct = base_environment(), base_plan()
    doc = document_contract()
    env["security_goals"][0]["id"] = "PrivateGoalDoNotSend"
    bad = deepcopy(correct)
    bad["steps"][2]["operations"][3]["key_ref"] = "alice_sk"
    job = SimpleNamespace(workflow_id="delivery-check", document_contract=doc, task_mode="synthesize_new",
        retrieval_scope="atomic_only",
        benchmark_mode=False, excluded_family_ids=[], text_rag_enabled=rag_enabled)
    requests = []
    def transport(request, **kwargs):
        requests.append(json.loads(request.data))
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(correct)},
            "finish_reason": "stop"}], "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}).encode())
    monkeypatch.setattr(api, "urlopen", transport)
    runtime.strict_json_schema_decoding = False
    runtime._model_call_context.provider = "deepseek"
    runtime._model_call_context.workflow_id = job.workflow_id
    for phase, plan in (("initial", None), ("repair", bad), ("retry", bad)):
        packet = runtime._build_workflow_retrieval(job, phase=phase, natural_language=SOURCE,
            requirement_environment=env, plan=plan, atomic_only=True,
            failed_step_id="BobAccept" if plan else None)
        payload = runtime._workflow_prompt_guidance(job, packet)
        runtime._model_call_context.retrieval_payload = packet
        runtime._call_generation_chat(messages=[{"role": "user", "content": json.dumps(payload)}],
            model="offline-transport-fixture", temperature=0, max_tokens=1000, timeout_seconds=1,
            response_schema=semantic_action_plan_contract(env), schema_name="semantic_action_plan")
        wire = requests[-1]
        actual = json.loads(wire["messages"][-1]["content"])
        context = actual["dependency_context"]
        semantic = context["semantic_analysis"]
        assert semantic["binding"]["public_contract_sha256"] == canonical_sha256(doc)
        assert semantic["binding"]["candidate_sha256"] == (canonical_sha256(plan) if plan else None)
        assert semantic["binding"]["candidate_id"] == actual["retrieval_search_binding"]["candidate_id"]
        assert "PrivateGoalDoNotSend" not in json.dumps(actual)
        assert bool(actual["atomic_guidance"]["operators"]) is rag_enabled
        assert semantic["proof_authority"] == "none"
        if phase == "initial":
            assert semantic["prefix_status"] == "unknown_not_yet_generated"
        else:
            assert semantic["diagnostic"]["code"] == "type.verification_key"
        # JSON mode is not strict decoding; nevertheless actual provider messages
        # carry the real role/key constrained schema, and local checks remain.
        assert wire["response_format"] == {"type": "json_object"}
        schema = json.loads(wire["messages"][0]["content"])["response_schema"]
        assert validate_json_schema(correct, schema)["passed"]
        wrong_key = deepcopy(correct)
        wrong_key["steps"][1]["operations"][2]["key_ref"] = "alice_pk"
        assert not validate_json_schema(wrong_key, schema)["passed"]
        audit = runtime._workflow_retrieval_context(job, packet)
        assert actual["retrieval_search_binding"]["prompt_context_sha256"] == canonical_sha256(audit["prompt_context"])
        assert audit["prompt_context"]["dependency_context"] == context
    assert len(requests) == 3
    job.document_contract = deepcopy(doc)
    job.document_contract["source"]["revision"] = "revised-after-retrieval"
    with pytest.raises(ValueError, match="contract"):
        runtime._workflow_prompt_guidance(job, packet)
    assert len(requests) == 3
    (tmp_path / "fixed-http-requests.json").write_text(json.dumps({"origin": "fixed_transport_not_llm",
        "requests": requests}, ensure_ascii=False, indent=2), encoding="utf-8")
