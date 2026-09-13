from copy import deepcopy
import pytest

from sylph_tr.generation.protocol_dsl import compile_protocol_dsl, validate_protocol_dsl
from sylph_tr.generation.tamarin_ast import render_formula
from unit.test_protocol_dsl import challenge_response, encrypted_protocol


def authentication_fixture():
    dsl = encrypted_protocol("signature")
    dsl["compromise_capabilities"] = [{"id": "RevealAlice", "kind": "reveal_long_term_key", "key_id": "alice_key"}]
    dsl["security_properties"][1]["compromise_exceptions"] = ["RevealAlice"]
    return dsl


def test_ambiguous_auth_compromise_timing_is_rejected():
    assert not validate_protocol_dsl(authentication_fixture())["passed"]


def test_explicit_auth_compromise_is_bound_before_completion():
    dsl = authentication_fixture()
    dsl["security_properties"][1]["authentication_compromise_timing"] = "before_commit"
    result = compile_protocol_dsl(dsl)
    formula = render_formula(result["property_ast"]["properties"][1]["formula_ast"])
    assert "Reveal_alice_key('Alice')" in formula
    assert "#auth_reveal_1 < #j" in formula


@pytest.mark.parametrize("timing", ["anytime", "after_commit", None])
def test_unsupported_auth_timing_rejected(timing):
    dsl = authentication_fixture()
    dsl["security_properties"][1]["authentication_compromise_timing"] = timing
    assert not validate_protocol_dsl(dsl)["passed"]


def test_unrelated_compromise_cannot_be_accepted_as_exception():
    dsl = authentication_fixture()
    dsl["roles"].append({"id": "Mallory", "initial_knowledge": []})
    dsl["long_term_keys"][0]["owner"] = "Mallory"
    dsl["security_properties"][1]["authentication_compromise_timing"] = "before_commit"
    assert any(row["code"] == "dsl.property.authentication_compromise_participant" for row in validate_protocol_dsl(dsl)["violations"])


def test_ambiguous_repeated_trace_is_rejected_not_deduplicated():
    dsl = challenge_response()
    dsl["honest_trace"] *= 2
    dsl["security_properties"][0]["events"] *= 2
    assert not validate_protocol_dsl(dsl)["passed"]


def test_explicit_repeated_occurrences_have_distinct_ordered_times():
    dsl = challenge_response()
    dsl["honest_trace"] *= 2
    events = dsl["security_properties"][0]["events"]
    events.extend(deepcopy(events))
    for i, event in enumerate(events):
        event["occurrence"] = i
        if i >= 3:
            for term in event["arguments"]:
                if term["kind"] == "variable":
                    term["name"] += "_second"
    result = compile_protocol_dsl(dsl)
    formula = render_formula(result["property_ast"]["properties"][0]["formula_ast"])
    assert "#k < #l" in formula and "#m < #n" in formula
    assert "Na_second" in formula and "Nb_second" in formula


def test_same_occurrence_events_share_time():
    dsl = challenge_response()
    dsl["transitions"][0]["emitted_actions"].append({"name": "Also", "arguments": []})
    events = dsl["security_properties"][0]["events"]
    for i, event in enumerate(events):
        event["occurrence"] = i
    events.insert(1, {"action": "Also", "arguments": [], "occurrence": 0})
    formula = render_formula(compile_protocol_dsl(dsl)["property_ast"]["properties"][0]["formula_ast"])
    assert "Also() @ #i" in formula


def test_repeated_canonical_witness_cannot_reuse_one_occurrence():
    dsl = challenge_response()
    dsl["transitions"] = dsl["transitions"][:1]
    dsl["transitions"][0]["post_state"] = None
    dsl["states"] = []
    dsl["honest_trace"] = ["alice_challenge", "alice_challenge"]
    dsl["security_properties"] = dsl["security_properties"][:1]
    events = [deepcopy(dsl["security_properties"][0]["events"][0]) for _ in range(2)]
    dsl["security_properties"][0]["events"] = events
    for event in events:
        event["occurrence"] = 0
    assert not validate_protocol_dsl(dsl)["passed"]
