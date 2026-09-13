"""Real compiler inputs; synthetic verifier output tests the binding boundary.

These fixtures are not a security proof. A live Tamarin replay is a separate gate.
"""

from copy import deepcopy

import pytest

from sylph_tr.benchmark import semantic_action_pipeline as pipeline
from sylph_tr.generation.attack_causality import AttackCausalityError
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph
from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.proofs import extract_attack_trace
from unit.test_signature_goal_search import signature_goal


@pytest.fixture
def evidence():
    goal = signature_goal()
    goal.update(inputs=[], agreement_fields=[])
    c = synthesize_signature_operator_graph(goal, synthesis_constraints={"explore_state_reuse_first": True})
    projection = compile_semantic_action_plan(c["semantic_action_plan"], c["augmented_requirement_environment"])
    projection = pipeline._bind_executable_operator_provenance(projection, c["semantic_action_plan"], c)
    stdout = (
        "lemma HostInjectiveAgreement:\n"
        "case Step_witnessTransition001\ncase Step_witnessTransition002\n"
        "case case_1\nSOLVED // trace found\nend\n"
        "HostInjectiveAgreement (all-traces): falsified (4 steps)\n"
    )
    proof = {"lemma": "HostInjectiveAgreement", "property_kind": "injective_agreement",
             "status": "falsified", "return_code": 0, "output_truncated": False,
             "stdout": stdout, "stderr": "", "attack_trace": extract_attack_trace("HostInjectiveAgreement", stdout)}
    result = {"model_sha256": projection["compiled_protocol"]["model_sha256"],
              "projection_sha256": projection["projection_sha256"],
              "typed_action_ir": projection["typed_action_ir"], "proofs": [proof]}
    return c, result


def analyze(c, result):
    fn = getattr(pipeline, "build_operator_attack_slice", None)
    assert callable(fn), "canonical pipeline lacks candidate-bound operator attack slicing"
    return fn(operator_composition=c, verification_result=result, lemma="HostInjectiveAgreement")


def test_attack_slice_maps_missing_text_commit_to_real_operations_without_fake_rollback(evidence):
    c, result = evidence
    before = deepcopy((c, result))
    a = analyze(c, result)
    assert "Step_witnessTransition003" in a["slice"]["implicated_rule_names"]
    assert len(a["actions"]) == 15
    assert {(x["step_id"], x["operation_index"]) for x in a["actions"]} == {
        (s["step_id"], i) for s in c["semantic_action_plan"]["steps"] for i in range(len(s["operations"]))
    }
    assert a["host_generated_rules"] == ["SetupLtk_HostSignatureAuthenticationSigningPrivateKey"]
    assert a["rollback"] is None
    assert a["bindings"]["model_sha256"] == result["model_sha256"]
    assert a["bindings"]["attack_sha256"] == canonical_sha256(result["proofs"][0]["attack_trace"])
    assert a["analysis_sha256"] == canonical_sha256({k: v for k, v in a.items() if k != "analysis_sha256"})
    assert analyze(c, result) == a
    assert (c, result) == before


@pytest.mark.parametrize("change", ["model", "projection", "typed_ir", "origin", "missing_origin", "boolean_index",
                                     "attack", "proof_status", "return_code", "duplicate_proof", "truncated", "fatal", "wrong_goal"])
def test_inconsistent_attack_binding_is_rejected(evidence, change):
    c, result = deepcopy(evidence)
    p = result["proofs"][0]
    if change == "model": result["model_sha256"] = "0" * 64
    elif change == "projection": result["projection_sha256"] = "0" * 64
    elif change == "typed_ir": result["typed_action_ir"]["operator_action_provenance"] = []
    elif change == "origin": c["action_origins"][0]["origin"]["source_hash"] = "0" * 64
    elif change == "missing_origin": c["action_origins"].pop()
    elif change == "boolean_index": c["action_origins"][0]["operation_index"] = False
    elif change == "attack": p["attack_trace"]["rule_case_sequence"].append("InventedRule")
    elif change == "proof_status": p["status"] = "timeout"
    elif change == "return_code": p["return_code"] = 1
    elif change == "duplicate_proof": result["proofs"].append(deepcopy(p))
    elif change == "truncated": p["output_truncated"] = True
    elif change == "fatal": p["stderr"] = "fatal error: prover failed"
    elif change == "wrong_goal": p["lemma"] = "AnotherGoal"
    if change in {"origin", "missing_origin", "boolean_index"}:
        c["composition_sha256"] = canonical_sha256({k: v for k, v in c.items() if k != "composition_sha256"})
    with pytest.raises(AttackCausalityError):
        analyze(c, result)
