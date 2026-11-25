from copy import deepcopy
import pytest
from unit.test_protocol_dsl import challenge_response
from sylph_tr.generation.protocol_dsl import compile_protocol_dsl, validate_protocol_dsl
from sylph_tr.generation.tamarin_ast import render_formula


def chain_evidence():
    events = deepcopy(challenge_response()["security_properties"][0]["events"])
    for event, name in zip(events, ["challenge", "response", "commit"]):
        event["id"] = name
    return {"schema_version": "sylph-tr.authentication-evidence/1.0", "mode": "noninjective",
        "trigger": events[-1], "bindings": {"shared": ["Na", "Nb"], "correlation": ["Na"]},
        "compromise_exceptions": [], "alternatives": [{"id": "normal", "witnesses": events[:2], "locals": [],
            "constraints": [], "order": [{"left": "challenge", "operator": "<", "right": "response"},
                                         {"left": "response", "operator": "<", "right": "commit"}]}]}


def evidence_dsl(evidence=None):
    dsl = challenge_response()
    dsl["security_properties"][1] = {"id": "CompleteEvidence", "kind": "authentication_evidence", "evidence": evidence or chain_evidence()}
    return dsl


def test_chain_preserves_all_observations_and_compiles_deterministically():
    dsl = evidence_dsl()
    assert validate_protocol_dsl(dsl)["passed"]
    result = compile_protocol_dsl(dsl)
    assert result == compile_protocol_dsl(dsl)
    formula = render_formula(result["property_ast"]["properties"][1]["formula_ast"])
    for name in ("SendChallenge", "SendResponse", "Complete"):
        assert "Event_" + name in formula


@pytest.mark.parametrize("mutation", ["version", "mode", "compromise", "empty", "duplicate", "unbound", "capture", "cycle", "equal_cycle", "missing_correlation", "unknown"])
def test_invalid_evidence_is_rejected_before_compilation(mutation):
    value = chain_evidence()
    branch = value["alternatives"][0]
    if mutation == "version": value["schema_version"] = "future"
    if mutation == "mode": value["mode"] = "injective"
    if mutation == "compromise": value["compromise_exceptions"] = ["any_reveal"]
    if mutation == "empty": branch["witnesses"] = []
    if mutation == "duplicate": branch["witnesses"][1]["id"] = "challenge"
    if mutation == "unbound": branch["constraints"] = [{"left": {"kind": "variable", "name": "free", "type": "nonce"}, "operator": "=", "right": branch["witnesses"][0]["arguments"][-1]}]
    if mutation == "capture": branch["locals"] = ["Na"]
    if mutation == "cycle": branch["order"].append({"left": "commit", "operator": "<", "right": "challenge"})
    if mutation == "equal_cycle": branch["order"].append({"left": "commit", "operator": "=", "right": "challenge"})
    if mutation == "missing_correlation": branch["witnesses"][0]["arguments"][-1]["name"] = "other_session"; branch["locals"] = ["other_session"]
    if mutation == "unknown": value["auto_accept"] = True
    assert not validate_protocol_dsl(evidence_dsl(value))["passed"]


def test_standalone_property_ast_and_dsl_share_formula_core():
    from sylph_tr.generation.property_ast import compile_property_ast
    dsl = evidence_dsl()
    compiled = compile_protocol_dsl(dsl)
    ir = {"action_facts": [{"name": key, "arity": len(types)} for key, types in compiled["property_ast"]["action_signatures"].items()],
          "goal_lemma_map": []}
    document = {"schema_version": "1.0", "properties": [{"kind": "authentication_evidence", "lemma_name": "CompleteEvidence", "goal": None, "evidence": chain_evidence()}]}
    result = compile_property_ast(document, ir, expected_lemmas=["CompleteEvidence"])
    assert result["passed"], result


def semantic_evidence_fixture():
    from unit.test_semantic_action_plan import base_environment, base_plan
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
    raw, plan = base_environment(), base_plan()
    signatures = compile_semantic_action_plan(plan, raw)["compiled_protocol"]["property_ast"]["action_signatures"]
    args = [{"kind": "variable", "name": name, "type": typ} for name, typ in zip(
        ["peer", "self", "session", "transcript"], signatures["BobCommit"])]
    event = lambda name, action: {"id": name, "action": action, "arguments": deepcopy(args)}
    evidence = {"schema_version": "sylph-tr.authentication-evidence/1.0", "mode": "noninjective",
        "trigger": event("commit", "BobCommit"), "bindings": {"shared": [a["name"] for a in args], "correlation": ["session"]},
        "compromise_exceptions": [], "alternatives": [{"id": "normal", "witnesses": [event("running", "AliceRunning")],
        "locals": [], "constraints": [], "order": [{"left": "running", "operator": "<", "right": "commit"}]}]}
    raw["security_goals"] = [{"id": "CompleteEvidence", "kind": "authentication_evidence", "evidence": evidence}]
    return raw, plan


def test_requirement_environment_preserves_evidence_through_main_projection():
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
    raw, plan = semantic_evidence_fixture()
    result = compile_semantic_action_plan(plan, raw)
    prop = result["compiled_protocol"]["property_ast"]["properties"][-1]
    assert prop["evidence"] == raw["security_goals"][0]["evidence"]
    assert prop["kind"] == "authentication_evidence"


def test_long_event_ids_compile_without_time_identifier_overflow():
    from sylph_tr.generation.authentication_evidence import compile_evidence
    value = chain_evidence()
    value["alternatives"][0]["witnesses"][0]["id"] = "A" * 120
    value["alternatives"][0]["order"][0]["left"] = "A" * 120
    render_formula(compile_evidence(value))


def abstract_evidence():
    var = lambda name: {"kind": "variable", "name": name, "type": "message"}
    event = lambda name, action: {"id": name, "action": action, "arguments": [var("sid"), var("data")]}
    return {"schema_version": "sylph-tr.authentication-evidence/1.0", "mode": "noninjective",
        "trigger": event("commit", "Commit"), "bindings": {"shared": ["sid", "data"], "correlation": ["sid"]},
        "compromise_exceptions": [], "alternatives": [{"id": "primary", "witnesses": [event("run", "Running"), event("mid", "Middle")],
        "locals": [], "constraints": [], "order": [{"left": "run", "operator": "<", "right": "mid"},
        {"left": "mid", "operator": "<", "right": "commit"}]}]}


@pytest.mark.parametrize("trace, expected", [
    ([("Running", ("s", "d"), 0), ("Middle", ("s", "d"), 1), ("Commit", ("s", "d"), 2)], True),
    ([("Running", ("s", "d"), 0), ("Commit", ("s", "d"), 2)], False),
    ([("Running", ("s", "d"), 0), ("Middle", ("other", "d"), 1), ("Commit", ("s", "d"), 2)], False),
    ([("Running", ("s", "d"), 0), ("Middle", ("s", "wrong"), 1), ("Commit", ("s", "d"), 2)], False),
    ([("Running", ("s", "d"), 0), ("Middle", ("s", "d"), 3), ("Commit", ("s", "d"), 2)], False),
    ([("Running", ("s", "d"), 0), ("Middle", ("s", "d"), 1), ("Middle", ("s", "d"), 2), ("Commit", ("s", "d"), 3)], True),
])
def test_independent_trace_semantics(trace, expected):
    from unit.test_property_formula_hygiene import holds
    from sylph_tr.generation.authentication_evidence import compile_evidence
    assert holds(compile_evidence(abstract_evidence()), trace) is expected


def test_alternatives_do_not_mix_and_local_names_do_not_capture():
    from unit.test_property_formula_hygiene import holds, bindings, alpha_shape
    from sylph_tr.generation.authentication_evidence import compile_evidence
    evidence = abstract_evidence()
    for branch_index in range(2):
        branch = deepcopy(evidence["alternatives"][0])
        branch["id"] = "branch" + str(branch_index)
        branch["locals"] = ["Nb2"]
        branch["witnesses"][0]["arguments"][1]["name"] = "Nb2"
        for event in branch["witnesses"]:
            event["action"] += str(branch_index)
        if branch_index == 0: evidence["alternatives"] = [branch]
        else: evidence["alternatives"].append(branch)
    # Independent branch 1 must not inherit branch 0's generated action suffix.
    evidence["alternatives"][1]["witnesses"][0]["action"] = "Running1"
    evidence["alternatives"][1]["witnesses"][1]["action"] = "Middle1"
    formula = compile_evidence(evidence)
    assert holds(formula, [("Running1", ("s", "x"), 0), ("Middle1", ("s", "d"), 1), ("Commit", ("s", "d"), 2)])
    assert not holds(formula, [("Running0", ("s", "x"), 0), ("Middle1", ("s", "d"), 1), ("Commit", ("s", "d"), 2)])
    names = [row["name"] for group in bindings(formula) for row in group]
    assert len(names) == len(set(names))
    renamed = deepcopy(evidence)
    renamed["bindings"]["shared"][0] = "auth_commit_time"
    renamed["bindings"]["correlation"] = ["auth_commit_time"]
    for event in [renamed["trigger"], *[e for b in renamed["alternatives"] for e in b["witnesses"]]]:
        event["arguments"][0]["name"] = "auth_commit_time"
    assert alpha_shape(formula) == alpha_shape(compile_evidence(renamed))


def test_explicit_same_time_is_not_implicit_distinctness():
    from unit.test_property_formula_hygiene import holds
    from sylph_tr.generation.authentication_evidence import compile_evidence
    evidence = abstract_evidence()
    evidence["alternatives"][0]["order"][0]["operator"] = "="
    formula = compile_evidence(evidence)
    assert holds(formula, [("Running", ("s", "d"), 0), ("Middle", ("s", "d"), 0), ("Commit", ("s", "d"), 1)])
    assert not holds(formula, [("Running", ("s", "d"), 0), ("Middle", ("s", "d"), 1), ("Commit", ("s", "d"), 2)])


@pytest.mark.parametrize("mutation", [None, "schema", "formula", "events", "evidence", "candidate"])
def test_host_contract_rechecks_complete_new_semantics(tmp_path, mutation):
    from sylph_tr.benchmark.host_contracts import HostContractStore
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
    raw, plan = semantic_evidence_fixture()
    from current_requirements import current_import_fixture
    raw = current_import_fixture(raw, 'Fixed authentication evidence test', agreement_goal=False)
    document = compile_semantic_action_plan(plan, raw)["compiled_protocol"]["property_ast"]
    prop = document["properties"][-1]
    if mutation == "schema": del prop["evidence"]["schema_version"]
    if mutation == "formula": prop["formula_ast"]["body"]["right"] = prop["formula_ast"]["body"]["left"]
    if mutation == "events": prop["events"].pop()
    if mutation == "evidence": prop["evidence"]["alternatives"][0]["order"] = []
    if mutation == "candidate": prop["evidence"]["trigger"]["arguments"][0]["name"] = "different_candidate"
    document["property_ast_sha256"] = canonical_sha256({k: v for k, v in document.items() if k != "property_ast_sha256"})
    task = {"natural_language": "Fixed authentication evidence test", "requirement_environment": raw,
        "threat_model": {"compromise": "none"}, "property_ast": document, "review_scope": ["requirements"], "interpretation_status": "needs_review"}
    store = HostContractStore(tmp_path, {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {"fixed": task}})
    if mutation is None:
        frozen = store.freeze("candidate", "fixed", task)
        assert store.load("candidate") == frozen
        assert frozen["required_lemmas"][-1]["lemma"] == "CompleteEvidence"
    else:
        with pytest.raises((ValueError, KeyError)):
            store.freeze("candidate", "fixed", task)
