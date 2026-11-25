"""Clarifications constrain existing contracts; they cannot certify fidelity."""
from copy import deepcopy
import importlib
import json
import os
import sys

import pytest

from sylph_tr.hashing import canonical_sha256, text_sha256
from unit.test_protocol_document_contract import document_contract, SOURCE


def _deny_oracle(event, args):
    if event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
        if os.fsdecode(args[0]).replace("\\", "/").rsplit("/", 1)[-1].lower() == "blind-oracle.json":
            raise AssertionError("clarification tests cannot read hidden answers")


sys.addaudithook(_deny_oracle)


def api():
    try:
        return importlib.import_module("sylph_tr.generation.requirement_clarification")
    except ModuleNotFoundError:
        pytest.fail("source-bound clarification capability is missing")


def draft_input():
    doc = document_contract()
    doc["ambiguities"] = [{"id": "coverage", "description": "Which fields are covered by the signature?",
        "source_spans": [{"start": 0, "end": 25, "quote": SOURCE[:25]}]}]
    return {"natural_language": SOURCE, "document_contract": doc, "interpretations": [{
        "ambiguity_id": "coverage", "category": "signature_coverage",
        "target": {"artifact": "semantic_action_plan", "pointer": "/steps/1/operations/0/components"},
        "options": [{"id": "nonce", "label": "Only the challenge", "value": ["nonce"]},
                    {"id": "bound", "label": "Challenge and both identities", "value": ["nonce", "alice", "bob"]}],
    }]}


def answer(draft, option="bound"):
    return {"draft_sha256": draft["draft_sha256"], "confirmed": True,
            "answers": [{"question_id": "coverage", "option_id": option}]}


def test_questions_reuse_declared_ambiguities_and_fixed_obligations_are_not_choices():
    draft = api().prepare_clarification(draft_input())
    assert [row["id"] for row in draft["questions"]] == ["coverage"]
    assert draft["questions"][0]["classification"] == "needs_user_confirmation"
    assert draft["fixed_requirements"][0]["id"] == "roles"
    assert draft["fixed_requirements"][0]["classification"] == "source_declared"
    assert draft["status"] == "needs_clarification"
    assert draft["semantic_fidelity_passed"] is False
    assert draft == api().prepare_clarification(draft_input())


def test_singleton_design_domain_is_reported_as_derived_not_a_user_guess():
    raw = draft_input()
    raw["document_contract"]["holes"] = [{"id": "layout", "source_spans": [{"start": 0, "end": 5, "quote": "Alice"}],
        "target": {"artifact": "semantic_action_plan", "pointer": "/steps/0/role"}, "allowed_values": ["Alice"]}]
    draft = api().prepare_clarification(raw)
    assert draft["host_determined"][0]["basis"] == "sole_value_in_declared_domain_not_protocol_inference"
    assert draft["host_determined"][0]["value"] == "Alice"
    assert [row["id"] for row in draft["questions"]] == ["coverage"]


def test_confirmation_creates_a_new_source_revision_and_keeps_original_evidence():
    original = draft_input()
    before = deepcopy(original)
    draft = api().prepare_clarification(original)
    result = api().resolve_clarification(draft, answer(draft))
    generated = result["generation_input"]
    assert generated["natural_language"].startswith(SOURCE + "\n")
    assert original == before
    doc = generated["document_contract"]
    assert doc["obligations"][0] == original["document_contract"]["obligations"][0]
    assert doc["ambiguities"] == []
    row = next(row for row in doc["obligations"] if row["id"] == "coverage")
    assert row["expected"] == ["nonce", "alice", "bob"]
    span = row["source_spans"][0]
    assert span["start"] > len(SOURCE)
    assert generated["natural_language"][span["start"]:span["end"]] == span["quote"]
    assert doc["source"]["sha256"] == text_sha256(generated["natural_language"])
    assert doc["source"]["revision"] != "1"
    assert result["parent_document_contract_sha256"] == canonical_sha256(original["document_contract"])
    assert result["status"] == "resolved_requires_fidelity_review"
    assert result["accepted"] is False and result["semantic_fidelity_passed"] is False
    from sylph_tr.generation.protocol_document_contract import check_document_obligations
    artifacts = {"requirement_environment": {"roles": [{"id": "Alice"}]},
                 "semantic_action_plan": {"steps": [{}, {"operations": [{"components": ["nonce"]}]}]}}
    check = check_document_obligations(doc, source_text=generated["natural_language"], artifacts=artifacts)
    assert check["constraints_satisfied"] is False, "confirmation must constrain actual compiler output"


@pytest.mark.parametrize("mutate", [
    lambda x: x.update(confirmed=False),
    lambda x: x.update(draft_sha256="0" * 64),
    lambda x: x.update(answers=[]),
    lambda x: x["answers"].append(deepcopy(x["answers"][0])),
    lambda x: x["answers"][0].update(question_id="roles"),
    lambda x: x["answers"][0].update(option_id="invented"),
    lambda x: x.update(semantic_fidelity_passed=True),
])
def test_missing_forged_or_out_of_scope_confirmation_fails_closed(mutate):
    draft = api().prepare_clarification(draft_input())
    response = answer(draft)
    mutate(response)
    with pytest.raises(ValueError):
        api().resolve_clarification(draft, response)


def test_unknown_ambiguity_and_unsupported_semantics_cannot_be_answered_away():
    raw = draft_input()
    raw["interpretations"] = []
    raw["document_contract"]["unsupported_requirements"] = [{"id": "pq", "description": "Unsupported primitive",
        "source_spans": [{"start": 0, "end": 5, "quote": "Alice"}]}]
    draft = api().prepare_clarification(raw)
    assert {row["id"] for row in draft["blockers"]} == {"coverage", "pq"}
    with pytest.raises(ValueError, match="unsupported|unmapped|blocked"):
        api().resolve_clarification(draft, {"draft_sha256": draft["draft_sha256"], "confirmed": True, "answers": []})


@pytest.mark.parametrize("target", [
    {"artifact": "requirement_environment", "pointer": "/roles"},
    {"artifact": "requirement_environment", "pointer": "/goals/0"},
    {"artifact": "property_ast", "pointer": ""},
])
def test_interpretations_cannot_overwrite_fixed_or_hidden_targets(target):
    raw = draft_input()
    raw["interpretations"][0]["target"] = target
    with pytest.raises(ValueError):
        api().prepare_clarification(raw)


def test_bound_draft_cannot_be_edited_before_resolution():
    draft = api().prepare_clarification(draft_input())
    response = answer(draft)
    draft["questions"][0]["options"][1]["value"] = []
    with pytest.raises(ValueError, match="draft"):
        api().resolve_clarification(draft, response)


def test_bare_text_reports_missing_analysis_not_no_ambiguity():
    draft = api().prepare_clarification({"natural_language": SOURCE})
    assert draft["status"] == "needs_requirement_analysis"
    assert draft["coverage"] == "declared_items_only_not_exhaustive_natural_language_analysis"
    assert not draft["ready_to_resolve"]


@pytest.mark.parametrize("field,value", [("host_task_id", "registered"), ("benchmark_mode", True)])
def test_frozen_task_changes_require_new_task_not_clarification(field, value):
    with pytest.raises(ValueError, match="immutable"):
        api().prepare_clarification({**draft_input(), field: value})


def test_source_whitespace_or_quote_changes_invalidate_document_binding():
    raw = draft_input()
    raw["natural_language"] += " changed"
    with pytest.raises(ValueError, match="source"):
        api().prepare_clarification(raw)


def test_hidden_artifact_obligations_are_never_projected_into_generator_guidance():
    raw = draft_input()
    raw["document_contract"]["obligations"].append({"id": "host-check", "category": "security_goal",
        "source_spans": [{"start": 0, "end": 5, "quote": "Alice"}],
        "target": {"artifact": "protocol_dsl", "pointer": "/properties"},
        "expected": ["EVALUATOR_ONLY_MARKER"]})
    draft = api().prepare_clarification(raw)
    resolved = api().resolve_clarification(draft, answer(draft))
    guidance = api().public_document_constraints(resolved["generation_input"]["document_contract"])
    assert "EVALUATOR_ONLY_MARKER" not in json.dumps(guidance)
    assert guidance["obligations"][-1]["expected"] == ["nonce", "alice", "bob"]
    # A whole generation artifact could contain hidden goals/reference steps.
    root = deepcopy(raw["document_contract"])
    root["obligations"][0]["target"]["pointer"] = ""
    root["obligations"][0]["expected"] = {"security_goals": "ROOT_SECRET"}
    assert "ROOT_SECRET" not in json.dumps(api().public_document_constraints(root))


def test_public_threat_contract_is_retained_without_exposing_private_goals():
    contract = document_contract()
    threat = dict(network='active_dolev_yao', compromises=[])
    contract['obligations'] += [
        dict(id='attacker', category='compromise_conditions', source_spans=[],
             target=dict(artifact='requirement_environment', pointer='/threat_model'), expected=threat),
        dict(id='hidden-goals', category='security_goal', source_spans=[],
             target=dict(artifact='requirement_environment', pointer='/security_goals'), expected=['PRIVATE_GOAL_MARKER']),
    ]
    guidance = api().public_document_constraints(contract)
    assert next(row for row in guidance['obligations'] if row['id'] == 'attacker')['expected'] == threat
    assert 'PRIVATE_GOAL_MARKER' not in json.dumps(guidance)


def test_threat_choice_can_be_answered_in_the_existing_source_contract():
    raw = draft_input()
    interpretation = raw['interpretations'][0]
    interpretation.update(category='compromise_conditions',
                          target=dict(artifact='requirement_environment', pointer='/threat_model'))
    no_reveal = dict(network='active_dolev_yao', compromises=[])
    interpretation['options'] = [dict(id='safe', label='Explicitly uncompromised keys', value=no_reveal),
        dict(id='reveal', label='Declared signing-key reveal', value=dict(network='active_dolev_yao', compromises=[
            dict(id='RevealAlice', key_id='alice_sk', timing='any_time')]))]
    draft = api().prepare_clarification(raw)
    result = api().resolve_clarification(draft, answer(draft, option='safe'))
    contract = result['generation_input']['document_contract']
    assert next(row for row in contract['obligations'] if row['id'] == 'coverage')['category'] == 'compromise_conditions'
    assert next(row for row in api().public_document_constraints(contract)['obligations']
                if row['id'] == 'coverage')['expected'] == no_reveal


def test_finite_hole_is_narrowed_only_after_explicit_confirmation():
    raw = draft_input()
    raw["document_contract"]["ambiguities"] = []
    raw["interpretations"] = []
    raw["document_contract"]["holes"] = [{"id": "choice", "source_spans": [{"start": 0, "end": 5, "quote": "Alice"}],
        "target": {"artifact": "semantic_action_plan", "pointer": "/steps/0/role"}, "allowed_values": ["Alice", "Bob"]}]
    draft = api().prepare_clarification(raw)
    assert len(draft["questions"]) == 1
    question = draft["questions"][0]
    selected = next(row for row in question["options"] if row["value"] == "Bob")
    result = api().resolve_clarification(draft, {"draft_sha256": draft["draft_sha256"], "confirmed": True,
        "answers": [{"question_id": "choice", "option_id": selected["id"]}]})
    contract = result["generation_input"]["document_contract"]
    assert contract["holes"] == []
    assert contract["obligations"][-1]["expected"] == "Bob"
    assert raw["document_contract"]["holes"][0]["allowed_values"] == ["Alice", "Bob"]


def test_large_public_constraint_guidance_fails_closed_instead_of_silent_truncation():
    contract = document_contract()
    contract["obligations"][0]["expected"] = "x" * 25000
    with pytest.raises(ValueError, match="guidance.*large"):
        api().public_document_constraints(contract)


@pytest.mark.parametrize("value", [[], {}, 1, None])
def test_malformed_categories_are_validation_errors_not_server_crashes(value):
    raw = draft_input()
    raw["interpretations"][0]["category"] = value
    with pytest.raises(ValueError):
        api().prepare_clarification(raw)


def test_confirmed_public_binding_matches_real_compiler_artifacts(tmp_path):
    from unit.test_semantic_action_plan import base_environment, base_plan
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
    from sylph_tr.generation.protocol_document_contract import check_document_obligations
    raw = draft_input()
    raw["interpretations"][0]["target"] = {"artifact": "requirement_environment", "pointer": "/semantic_relations/transcripts/auth_transcript"}
    raw["interpretations"][0]["options"][0]["value"] = ["challenge"]
    raw["interpretations"][0]["options"][1]["value"] = ["alice_id", "bob_id", "challenge"]
    draft = api().prepare_clarification(raw)
    resolved = api().resolve_clarification(draft, answer(draft))
    env = base_environment()
    env["semantic_relations"] = {"transcripts": {"auth_transcript": ["alice_id", "bob_id", "challenge"]},
                                 "authentications": {}, "hash_bindings": {}, "dh_exchanges": {}}
    plan = base_plan()
    projection = compile_semantic_action_plan(plan, env)
    check = check_document_obligations(resolved["generation_input"]["document_contract"],
        source_text=resolved["generation_input"]["natural_language"], artifacts={
            "requirement_environment": env, "semantic_action_plan": plan,
            "protocol_dsl": projection["protocol_dsl"], "typed_action_ir": projection["typed_action_ir"]})
    assert check["constraints_satisfied"] is True
    assert check["semantic_fidelity_passed"] is False
    assert projection["compiled_protocol"]["local_derivability"]["passed"] is True
    # A different human choice is not silently overwritten by the secure fixture.
    weaker = api().resolve_clarification(draft, answer(draft, "nonce"))
    conflict = check_document_obligations(weaker["generation_input"]["document_contract"],
        source_text=weaker["generation_input"]["natural_language"], artifacts={"requirement_environment": env})
    assert conflict["constraints_satisfied"] is False
    (tmp_path / "public-clarification-example.json").write_text(json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8")
    (tmp_path / "confirmed-compiler-check.json").write_text(json.dumps({"resolution": resolved,
        "structural_check": check, "conflicting_interpretation_check": conflict,
        "model_sha256": projection["compiled_protocol"]["model_sha256"],
        "real_llm_calls": 0, "real_tamarin_calls": 0}, ensure_ascii=False, indent=2), encoding="utf-8")
