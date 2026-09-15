from copy import deepcopy
import json
import sys

import pytest

from unit.test_signature_goal_search import signature_goal
from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.benchmark.signature_operator_fidelity import review_signature_goal_fidelity
from sylph_tr.benchmark.semantic_action_pipeline import semantic_action_fidelity_binding_for_candidate


STAGED = {"transcript_construction_order": ["staged"]}


def test_cli_combines_staged_construction_and_cegis_flags(tmp_path, monkeypatch):
    from tools.evaluation.run_signature_operator_canonical_cegis import parse_args, _load_cases
    from tools.evaluation.run_signature_operator_canonical_cegis import _build_operator_workflow_payload
    path = tmp_path / "goals.json"
    path.write_text(json.dumps({"cases": [{"case_id": "probe", "natural_language": "Authenticate.", "signature_goal": signature_goal()}]}), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["probe", "--signature-goals", str(path), "--transcript-construction", "staged", "--public-key-mode", "derived_pinned", "--explore-state-reuse-first", "--derivation-policy", "interleaved"])
    cases = _load_cases(parse_args())
    payload = _build_operator_workflow_payload(cases[0])
    assert payload["synthesis_constraints"] == {
        "explore_state_reuse_first": True, "derivation_policy": "interleaved", "transcript_construction_order": ["staged"], "public_key_mode": "derived_pinned",
    }


def staged(goal=None, **constraints):
    result = synthesize_signature_operator_graph(goal or signature_goal(), synthesis_constraints={**STAGED, **constraints})
    assert result["supported"] is True, result.get("diagnostics")
    return result


def test_goal_search_derives_each_binding_without_a_complete_template(monkeypatch):
    import sylph_tr.generation.executable_protocol_operator as old
    import sylph_tr.generation.signature_operator_search as search
    def forbidden(*args, **kwargs):
        raise AssertionError("complete-template path used")
    monkeypatch.setattr(old, "compose_signed_challenge_vertical_slice", forbidden)
    monkeypatch.setattr(search, "_candidate_space", forbidden)
    goal = signature_goal()
    result = staged(goal)
    actions = result["goal_search"]["knowledge_plan"]["actions"]
    bindings = [row for row in actions if row.get("operator") in {"bind_identity", "bind_context"}]
    assert {row["role"] for row in bindings} == {"Applicant", "Authority"}
    assert {row["operator"] for row in bindings} == {"bind_identity", "bind_context"}
    assert all(len(row["requires"]) == 2 and len(row["produces"]) == 1 for row in bindings)
    operations = [op for step in result["semantic_action_plan"]["steps"] for op in step["operations"]]
    assert len([op for op in operations if op["kind"] == "bind_context"]) == 4
    assert result["signature_goal"] == goal
    assert result["goal_search"]["accepted_design"]["transcript_construction"] == "staged"
    projection = compile_semantic_action_plan(result["semantic_action_plan"], result["augmented_requirement_environment"])
    assert projection["compiled_protocol"]["local_derivability"]["passed"] is True


def test_layout_enumeration_changes_real_terms_but_not_frozen_goals():
    goal = signature_goal()
    constraints = {"transcript_construction_order": ["staged", "flat"]}
    first = synthesize_signature_operator_graph(goal, synthesis_constraints=constraints)
    assert first["supported"] is True, first.get("diagnostics")
    second = synthesize_signature_operator_graph(goal, synthesis_constraints={
        **constraints, "blocked_candidate_ids": [first["search"]["accepted_candidate_id"]],
    })
    assert second["supported"] is True, second.get("diagnostics")
    assert first["goal_search"]["accepted_design"]["transcript_construction"] == "staged"
    assert second["goal_search"]["accepted_design"]["transcript_construction"] == "flat"
    a, b = (r["augmented_requirement_environment"] for r in (first, second))
    assert a["security_goals"] == b["security_goals"]
    assert a["events"] == b["events"]
    assert a["semantic_relations"]["transcripts"]["HostSignatureTranscript"] != b["semantic_relations"]["transcripts"]["HostSignatureTranscript"]


def test_staged_candidate_has_trusted_executable_origins():
    result = staged()
    binding = semantic_action_fidelity_binding_for_candidate(
        semantic_action_plan=result["semantic_action_plan"],
        requirement_environment=result["augmented_requirement_environment"],
        operator_composition=result,
    )
    assert binding
    actual = [row for row in result["action_origins"] if row["operation_kind"].startswith("bind_")]
    assert actual and all(row["origin"]["operator_version"] == "sylph-tr.signature-atomic-operator/4.0" for row in actual)


def test_old_virtual_binding_contract_cannot_claim_a_real_binding_operation():
    from sylph_tr.generation.signature_operator_search import _atomic_origin
    from sylph_tr.generation.semantic_action_plan import SemanticActionError
    from sylph_tr.hashing import canonical_sha256
    result = staged()
    row = next(row for row in result["action_origins"] if row["operation_kind"] == "bind_identity")
    row["origin"] = _atomic_origin("bind_identity", row["origin"]["operator_instance_id"])
    result["composition_sha256"] = canonical_sha256({k:v for k,v in result.items() if k != "composition_sha256"})
    with pytest.raises(SemanticActionError) as caught:
        semantic_action_fidelity_binding_for_candidate(
            semantic_action_plan=result["semantic_action_plan"], requirement_environment=result["augmented_requirement_environment"],
            operator_composition=result,
        )
    assert caught.value.code == "operator.contract_mismatch"


def test_independent_tree_comparison_keeps_grouping_even_when_all_leaves_match():
    from sylph_tr.benchmark.signature_knowledge_review import reviewed_transcript_tree
    env = {"values": [{"id": ref, "type": {"kind": kind}} for ref, kind in
                      [("a", "Agent"), ("b", "Agent"), ("c", "Request"), ("pair", "Transcript"), ("nested", "Transcript"), ("flat", "Transcript")]],
           "semantic_relations": {"transcripts": {"pair": ["a", "b"], "nested": ["pair", "c"], "flat": ["a", "b", "c"]}}}
    assert reviewed_transcript_tree(env, "nested") == (("a", "b"), "c")
    assert reviewed_transcript_tree(env, "flat") == ("a", "b", "c")


@pytest.mark.parametrize("order", [[], ["unknown"], ["staged", "staged"], "staged", [None]])
def test_malformed_transcript_search_choice_is_rejected(order):
    result = synthesize_signature_operator_graph(signature_goal(), synthesis_constraints={"transcript_construction_order": order})
    assert result["supported"] is False
    assert result["diagnostics"][0]["code"] == "signature_goal.invalid_constraints"


def test_independent_review_replays_staged_terms_and_state_carry():
    result = staged(derivation_policy="interleaved")
    review = review_signature_goal_fidelity(signature_goal=signature_goal(), operator_composition=result, evaluator="test-reviewer")
    assert review["passed"] is True, review["violations"]
    assert review["evidence"]["knowledge_witness_review"]["action_projection_matches"] is True
    assert review["evidence"]["state_carry_review"]["passed"] is True


@pytest.mark.parametrize("fault", ["ports", "operation", "omitted_identity", "cycle", "tree_shape"])
def test_independent_review_rejects_forged_staged_bindings(fault):
    result = deepcopy(staged())
    witness = result["goal_search"]["knowledge_plan"]
    environment = result["augmented_requirement_environment"]
    relations = environment["semantic_relations"]["transcripts"]
    if fault == "ports":
        row = next(a for a in witness["actions"] if a.get("operator") == "bind_identity")
        row["requires"][-1] = "HostSignerIdentity"
    elif fault == "operation":
        row = next(op for step in result["semantic_action_plan"]["steps"] for op in step["operations"] if op["kind"] == "bind_context")
        row["context_ref"] = "HostSignerIdentity"
    elif fault == "omitted_identity":
        row = next(a for a in witness["actions"] if a.get("operator") == "bind_identity")
        relations[row["produces"][0]][1] = "scope"
    elif fault == "cycle":
        relations["HostSignatureTranscript"][0] = "HostSignatureTranscript"
    else:
        # Same flattened leaves, different tuple grouping: not equivalent.
        relations["HostSignatureLocalReconstruction"] = ["HostSignerIdentity", "HostSignatureChallenge", "HostVerifierIdentity", "scope", "context"]
    from sylph_tr.hashing import canonical_sha256
    witness["witness_sha256"] = canonical_sha256(witness["actions"])
    result["composition_sha256"] = canonical_sha256({k:v for k,v in result.items() if k != "composition_sha256"})
    review = review_signature_goal_fidelity(signature_goal=signature_goal(), operator_composition=result, evaluator="test-reviewer")
    assert review["passed"] is False
