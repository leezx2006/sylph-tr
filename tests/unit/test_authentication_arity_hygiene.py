from copy import deepcopy
import pytest
from unit.test_protocol_dsl import challenge_response
from sylph_tr.generation.protocol_dsl import validate_protocol_dsl, compile_protocol_dsl, _compile_protocol_properties


@pytest.mark.parametrize("kind", ["noninjective_agreement", "injective_agreement"])
@pytest.mark.parametrize("count", [1, 3])
def test_old_agreement_rejects_unsupported_event_count(kind, count):
    dsl = challenge_response()
    prop = dsl["security_properties"][1]
    prop["kind"] = kind
    prop["events"] = deepcopy(dsl["security_properties"][0]["events"][:count])
    assert not validate_protocol_dsl(dsl)["passed"]
    with pytest.raises(ValueError):
        _compile_protocol_properties(dsl, {})


@pytest.mark.parametrize("shared", ["Nb2", "Nb22", "i2"])
def test_valid_dsl_injective_names_are_fresh(shared):
    dsl = challenge_response()
    prop = dsl["security_properties"][1]
    prop["kind"] = "injective_agreement"
    for event in prop["events"]:
        for term in event["arguments"]:
            if term.get("kind") == "variable" and term["name"] == "Na":
                term["name"] = shared
    assert validate_protocol_dsl(dsl)["passed"]
    first = compile_protocol_dsl(dsl)
    assert first == compile_protocol_dsl(dsl)
