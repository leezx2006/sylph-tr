"""The main requirement environment must not guess a role's identity value."""

from copy import deepcopy

import pytest

from unit.test_authentication_evidence import semantic_evidence_fixture
from unit.test_property_formula_hygiene import holds
from sylph_tr.generation.authentication_evidence import compile_evidence
from sylph_tr.generation.semantic_action_plan import (
    SemanticActionError,
    compile_semantic_action_plan,
)


@pytest.mark.parametrize(
    "location", ["trigger_and_witness", "trigger", "witness", "constraint_left", "constraint_right"]
)
def test_main_compiler_rejects_fixed_agents_without_explicit_identity_binding(location):
    # Removing the context boundary would accept a lemma about 'Alice' while
    # the protocol emits 'alice_id', making a fixed trigger vacuous.
    raw, plan = semantic_evidence_fixture()
    evidence = raw["security_goals"][0]["evidence"]
    branch = evidence["alternatives"][0]
    agent = {"kind": "agent", "role": "Alice"}
    peer = {"kind": "variable", "name": "peer", "type": "agent"}
    if location in {"trigger_and_witness", "trigger"}:
        evidence["trigger"]["arguments"][0] = deepcopy(agent)
        evidence["bindings"]["shared"].remove("peer")
    if location in {"trigger_and_witness", "witness"}:
        branch["witnesses"][0]["arguments"][0] = deepcopy(agent)
    if location == "trigger":
        branch["locals"] = ["peer"]
    if location.startswith("constraint_"):
        left, right = (agent, peer) if location == "constraint_left" else (peer, agent)
        branch["constraints"] = [{"left": left, "operator": "=", "right": right}]
    before = deepcopy(raw)

    with pytest.raises(SemanticActionError, match="fixed agents require an explicit identity binding") as caught:
        compile_semantic_action_plan(plan, raw)

    assert caught.value.code == "requirement.authentication_evidence"
    assert raw == before


def test_variable_identity_evidence_matches_actual_main_protocol_values():
    # A renamed or constant trigger would miss this commit and accept the
    # witness-free trace; lost shared bindings would accept the wrong peer.
    raw, plan = semantic_evidence_fixture()
    result = compile_semantic_action_plan(plan, raw)
    prop = result["compiled_protocol"]["property_ast"]["properties"][-1]
    formula = prop["formula_ast"]
    commit = ("Event_BobCommit", ("alice_id", "bob_id", "n", "t"), 1)
    running = ("Event_AliceRunning", ("alice_id", "bob_id", "n", "t"), 0)
    wrong_peer = ("Event_AliceRunning", ("mallory_id", "bob_id", "n", "t"), 0)

    assert holds(formula, [running, commit])
    assert not holds(formula, [commit])
    assert not holds(formula, [wrong_peer, commit])
    assert prop["evidence"] == raw["security_goals"][0]["evidence"]


def test_standalone_evidence_keeps_its_literal_role_constant_semantics():
    # Fixed agents remain meaningful in contexts whose events use role
    # constants directly; the main-environment restriction must stay scoped.
    raw, _ = semantic_evidence_fixture()
    evidence = raw["security_goals"][0]["evidence"]
    evidence["bindings"]["shared"].remove("peer")
    for event in [evidence["trigger"], *evidence["alternatives"][0]["witnesses"]]:
        event["arguments"][0] = {"kind": "agent", "role": "Alice"}

    formula = compile_evidence(evidence)

    assert formula["body"]["left"]["fact"]["arguments"] == ["'Alice'", "self", "session", "transcript"]
