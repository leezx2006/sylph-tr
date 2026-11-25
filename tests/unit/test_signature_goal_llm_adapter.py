from copy import deepcopy
import json
import threading
from unittest.mock import patch

import pytest

from integration.test_semantic_action_server_adapter import _runtime
from unit.test_signature_common_goal_review import fixture
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan


def model_fixture():
    goal, candidate = fixture("fixed", 0)
    p = signed_challenge_requirement_plan()
    renames = {"Alice": goal["signer"], "Bob": goal["verifier"],
        "alice_id": "HostSignerIdentity", "bob_id": "HostVerifierIdentity",
        "challenge": "HostSignatureChallenge", "auth_transcript": "HostSignatureTranscript",
        "AliceAuthentication": "HostSignatureAuthentication", "alice_signature": "HostSignatureEvidence",
        "verified_auth": "HostSignatureVerified"}
    def rename(x):
        if isinstance(x, dict): return {k: v if k == "kind" else rename(v) for k,v in x.items()}
        if isinstance(x, list): return [rename(v) for v in x]
        return renames.get(x, x) if isinstance(x, str) else x
    p = rename(p)
    p["protocol_id"] = goal["protocol_id"]
    env = candidate["augmented_requirement_environment"]
    p["transcripts"] = [{"transcript_id": k, "components": v} for k,v in env["semantic_relations"]["transcripts"].items()]
    p["messages"] = [{"message_id": m["id"], **{k:m[k] for k in ("sender","receiver","fields")}} for m in env["messages"]]
    p["states"] = [{"state_id": s["id"], "lifecycle": "linear", **{k:s[k] for k in ("owner","access_roles","initial","fields")}} for s in env["states"]]
    p["security_intents"] = [{"goal_id": "HostExecutable", "kind": "exists_trace"},
        {"goal_id": "HostInjectiveAgreement", "kind": "injective_agreement",
         "claimant_role": goal['signer'], "verifier_role": goal['verifier'],
         "session_ref": "HostSignatureChallenge", "acceptance_id": "HostAcceptance",
         "agreement_fields": ["HostSignerIdentity","HostVerifierIdentity","HostSignatureChallenge"],
         "verified_ref": "HostSignatureVerified"}]
    p['behavior_constraints'] = [dict(constraint_id='HostAcceptance', kind='accept', role=goal['verifier'],
        goal_id='HostInjectiveAgreement', state_id='HostSignatureChallenge_pending_state', state_access='consume_state',
        verified_refs=['HostSignatureVerified'], condition='all_verified')]
    from current_requirements import source_message_occurrences
    p['behavior_constraints'].extend(source_message_occurrences(p['messages']))
    p["threat_model"] = {"network": "active_dolev_yao", "compromises": []}
    p["threat_assumptions"] = ["The adversary controls the public network.", "Dolev-Yao without key compromise."]
    p["modeling_abstractions"] = ["Two fixed identities; uncompromised signing key."]
    from current_requirements import source_atomic_groups
    actions=candidate['semantic_action_plan']
    comparisons=[]
    for step in actions['steps']:
        for op in step['operations']:
            if op['kind']=='compare_bound_field':
                comparisons.append(dict(constraint_id='HostPayloadCheck',kind='compare',role=step['role'],
                    left_ref=op['left_ref'],right_ref=op['right_ref'],acceptance_id='HostAcceptance',
                    input_message_id=p['messages'][1]['message_id']))
    p['behavior_constraints'].extend(comparisons)
    p['atomic_groups']=source_atomic_groups(actions,comparisons)
    return goal, p, candidate["semantic_action_plan"]


@pytest.mark.parametrize("weaken", [False, True, "malformed"])
def test_frozen_goal_llm_route_never_searches_or_exposes_template_and_checks_goal(tmp_path, weaken):
    runtime = _runtime(tmp_path)
    goal, design, plan = model_fixture()
    if weaken is True:
        design["security_intents"][1]["kind"] = "noninjective_agreement"
    if weaken == "malformed":
        plan.pop("steps")
    def no_search(*args, **kwargs):
        raise AssertionError("direct LLM arm cannot obtain a searched design")
    calls = []
    def model(**kwargs):
        body = json.loads(kwargs["messages"][-1]["content"])
        assert body["frozen_signature_goal"] == goal
        assert not body.get("retrieved_cross_family_semantics")
        assert not body.get("retrieved_executable_operators")
        calls.append(kwargs["schema_name"])
        return deepcopy(design if kwargs["schema_name"] == "requirement_semantic_plan" else plan)
    try:
        with patch.object(runtime,"_require_capability"), patch.object(runtime._task_executor,"submit"), patch("sylph_tr.generation.search.retrieval_search.synthesize_signature_operator_graph",side_effect=no_search):
            job=runtime.start_semantic_action_workflow({"natural_language":"Authenticate the badge.",
                "signature_goal":goal,"executable_operator_mode":False,"text_rag_enabled":False})
        assert job.requirement_environment == {}
        assert job.result["requirement_stage"]["protocol_id"] == goal["protocol_id"]
        with patch.object(runtime,"_call_generation_chat",side_effect=model), patch("sylph_tr.generation.search.retrieval_search.synthesize_signature_operator_graph",side_effect=no_search), patch("sylph_tr.benchmark.server.run_semantic_action_pipeline",return_value={
            "status":"semantic_action_rejected" if weaken == "malformed" else "semantic_fidelity_required",
            "diagnostic":{"code":"semantic.fields"} if weaken == "malformed" else None,
            "accepted":False,"semantic_fidelity_passed":False,
            "executability_proved":True,"security_goal_proved":True,"proofs":[]}):
            runtime._execute_semantic_action_workflow(job.workflow_id,threading.Event())
        done=runtime.get_generation_workflow(job.workflow_id)
        assert calls == ["requirement_semantic_plan","semantic_action_plan"], (done.error, done.result)
        assert done.signature_goal == goal
        assert done.result["common_goal_review"]["passed"] is (not weaken), done.result
        assert done.public_dict()["common_goal_review"] == done.result["common_goal_review"]
        assert done.state == ("rejected" if weaken else "awaiting_fidelity")
        assert done.result["accepted"] is False
        if weaken == "malformed":
            assert done.result["status"] == "semantic_action_rejected"
        if weaken is False:
            runtime._semantic_fidelity_trust = {"test": "test-only-key"}
            # A frozen search goal is not an independently registered task
            # contract. A fake review cannot promote this diagnostic result or
            # re-run the generator/prover under a newly invented authority.
            previous_result = deepcopy(done.result)
            with patch("sylph_tr.benchmark.server.run_semantic_action_pipeline") as proof_pipeline:
                with pytest.raises(ValueError, match="new host-frozen task"):
                    runtime.submit_semantic_action_fidelity(job.workflow_id,{"test_only":True})
            proof_pipeline.assert_not_called()
            unchanged = runtime.get_generation_workflow(job.workflow_id)
            assert unchanged.state == "awaiting_fidelity"
            assert unchanged.result == previous_result
            assert unchanged.public_dict()["accepted"] is False
            assert unchanged.public_dict()["unified_verdict"]["status"] == "needs_revalidation"
        with patch.object(runtime,"_require_capability"), patch.object(runtime._task_executor,"submit"), patch("sylph_tr.generation.search.retrieval_search.synthesize_signature_operator_graph",side_effect=no_search):
            retried=runtime.retry_generation_workflow(job.workflow_id)
        assert retried.executable_operator_mode is False
        assert retried.signature_goal == goal
    finally:
        runtime.close()


def test_goal_llm_runner_uses_frozen_goal_not_private_case_material():
    from tools.evaluation.run_signature_operator_llm_baseline import _build_workflow_payload
    goal, _, _ = model_fixture()
    payload = _build_workflow_payload({"natural_language": "Authenticate.", "signature_goal": goal,
        "reference_model": "DO_NOT_SEND", "requirement_environment": {"secret": "oracle"}})
    assert payload["signature_goal"] == goal
    assert payload["executable_operator_mode"] is False
    assert "DO_NOT_SEND" not in json.dumps(payload)
    assert "requirement_environment" not in payload


def test_goal_llm_runner_pins_inputs_across_resume(tmp_path, monkeypatch):
    import sys
    from tools.evaluation import run_signature_operator_llm_baseline as cli
    goal, _, _ = model_fixture()
    cases = tmp_path / "goals.json"
    cases.write_text(json.dumps({"cases":[{"case_id":"badge","natural_language":"Authenticate.","signature_goal":goal}]}),encoding="utf-8")
    output = tmp_path / "output"
    monkeypatch.setattr(sys,"argv",["baseline","--signature-goals",str(cases),"--artifact-dir",str(output)])
    def request(method, url, payload=None, **kwargs):
        if method == "POST":
            assert payload["signature_goal"] == goal
        return {"workflow_id":"test-workflow","state":"rejected","result":{
            "accepted":False,"semantic_fidelity_passed":False,"executability_proved":False,"security_goal_proved":False}}
    monkeypatch.setattr(cli,"_request_json",request)
    assert cli.main() == 0
    report=json.loads((output/"REPORT.json").read_text(encoding="utf-8"))
    assert report["arm"] == "A_llm_direct_frozen_signature_goal"
    assert report["counts"]["strict_three_endpoint"] == 0
    def no_post(method, *args, **kwargs):
        assert method != "POST", "terminal workflow must not be submitted twice"
        return request(method,*args,**kwargs)
    monkeypatch.setattr(cli,"_request_json",no_post)
    assert cli.main() == 0
    goal["max_messages"] += 1
    cases.write_text(json.dumps({"cases":[{"case_id":"badge","natural_language":"Authenticate.","signature_goal":goal}]}),encoding="utf-8")
    with pytest.raises((ValueError,SystemExit),match="input|configuration"):
        cli.main()


def test_goal_llm_baseline_refuses_template_rag(tmp_path):
    runtime=_runtime(tmp_path)
    goal,_,_=model_fixture()
    try:
        with patch.object(runtime,"_require_capability"), pytest.raises(ValueError,match="RAG"):
            runtime.start_semantic_action_workflow({"natural_language":"Authenticate.","signature_goal":goal,
                "executable_operator_mode":False,"text_rag_enabled":True})
    finally:
        runtime.close()
