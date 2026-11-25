"""Real compiler regressions for structured plaintext; no model calls."""
from copy import deepcopy

import pytest

from sylph_tr.generation.semantic_action_plan import (
    SemanticActionError, compile_semantic_action_plan, elaborate_semantic_action_plan,
    parse_semantic_type, semantic_action_plan_contract, validate_requirement_environment,
)
from unit.test_semantic_asymmetric_encryption import encrypted_secret_fixture
from unit.test_semantic_asymmetric_encryption import requirement_encryption_fixture
from sylph_tr.generation.requirement_semantic_plan import elaborate_requirement_semantic_plan, requirement_semantic_plan_contract


def requirement_pair_fixture():
    requirement, plan = requirement_encryption_fixture("encrypt_then_sign")
    requirement["pairs"] = [{"output_ref": "envelope", "left_ref": "auth_transcript", "right_ref": "challenge"}]
    requirement["pair_projections"] = [{"output_ref": "recovered_transcript", "pair_ref": "decrypted", "index": 0}]
    requirement["encryptions"][0]["message_ref"] = "envelope"
    sender, receiver = plan["steps"][1]["operations"], plan["steps"][2]["operations"]
    encryption = next(op for op in sender if op["kind"] == "encrypt_registered")
    sender.insert(sender.index(encryption), {"kind": "build_pair", "left_ref": "auth_transcript", "right_ref": "challenge", "output_ref": "envelope"})
    encryption["message_ref"] = "envelope"
    compare = next(op for op in receiver if op["kind"] == "compare_bound_field")
    receiver.insert(receiver.index(compare), {"kind": "project_pair", "pair_ref": "decrypted", "index": 0, "output_ref": "recovered_transcript"})
    compare["left_ref"] = "recovered_transcript"
    declaration=next(c for c in requirement['behavior_constraints'] if c['kind']=='compare')
    declaration['left_ref']='recovered_transcript'
    from current_requirements import source_atomic_groups
    requirement['atomic_groups']=source_atomic_groups(plan,[declaration])
    return requirement, plan


def test_requirement_pair_relations_survive_elaboration_and_compilation():
    requirement, plan = requirement_pair_fixture()
    env = elaborate_requirement_semantic_plan(requirement, source_text="Encrypt the exact ordered pair of transcript and challenge; recover its first field.")["requirement_environment"]
    result = compile_semantic_action_plan(plan, env)
    assert result["compiled_protocol"]["local_derivability"]["passed"] is True
    types = {r["id"]: r["type"] for r in env["values"]}
    assert types["envelope"] == {"kind": "Pair", "items": [{"kind": "Transcript"}, {"kind": "Challenge"}]}
    assert types["decrypted"] == types["envelope"]
    assert types["recovered_transcript"] == {"kind": "Transcript"}
    contract = requirement_semantic_plan_contract(requirement["protocol_id"])
    assert {"pairs", "pair_projections"} <= contract["properties"].keys()
    assert contract["properties"]["pair_projections"]["items"]["properties"]["index"]["enum"] == [0, 1]


def test_pair_relation_preserves_repeated_fields_without_deduplication():
    requirement, plan = requirement_pair_fixture()
    requirement["pairs"][0].update(left_ref="challenge", right_ref="challenge")
    for c in requirement['behavior_constraints']:
        if c['kind'] == 'compare': c['right_ref'] = 'challenge'
    for step in plan['steps']:
        for op in step['operations']:
            if op['kind'] == 'build_pair': op.update(left_ref='challenge', right_ref='challenge')
            if op['kind'] == 'compare_bound_field': op['right_ref'] = 'challenge'
    from current_requirements import source_atomic_groups
    requirement['atomic_groups'] = source_atomic_groups(plan, [c for c in requirement['behavior_constraints'] if c['kind'] == 'compare'])
    env = elaborate_requirement_semantic_plan(requirement, source_text="This tuple repeats the same challenge twice.")["requirement_environment"]
    assert env["semantic_relations"]["pairs"]["envelope"] == ["challenge", "challenge"]


def test_same_typed_pair_fields_cannot_silently_swap_requirement_positions():
    requirement, plan = requirement_pair_fixture()
    requirement["pairs"][0]["left_ref"] = "challenge"
    # Both required fields now have Challenge type, yet their references differ.
    requirement["base_values"].append({"value_id": "other_challenge", "kind": "challenge", "source": "public", "source_role": None})
    requirement["pairs"][0]["right_ref"] = "other_challenge"
    for c in requirement['behavior_constraints']:
        if c['kind'] == 'compare': c['right_ref'] = 'challenge'
    for step in plan['steps']:
        for op in step['operations']:
            if op['kind'] == 'build_pair': op.update(left_ref='challenge', right_ref='other_challenge')
            if op['kind'] == 'compare_bound_field': op['right_ref'] = 'challenge'
    from current_requirements import source_atomic_groups
    requirement['atomic_groups'] = source_atomic_groups(plan, [c for c in requirement['behavior_constraints'] if c['kind'] == 'compare'])
    env = elaborate_requirement_semantic_plan(requirement, source_text="Keep challenge before other_challenge.")["requirement_environment"]
    for op in plan["steps"][1]["operations"]:
        if op["kind"] == "build_pair":
            op.update(left_ref="other_challenge", right_ref="challenge")
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, env)
    assert caught.value.code == "requirement.pair_relation_mismatch"


def encrypted_pair_fixture():
    env, plan = encrypted_secret_fixture()
    pair = {"kind": "Pair", "items": [{"kind": "Payload"}, {"kind": "Nonce"}]}
    env["values"].extend([
        {"id": "context", "type": {"kind": "Payload"}, "creator": None, "public": True},
        {"id": "plaintext", "type": pair, "creator": None, "public": False},
        {"id": "recovered_pair", "type": deepcopy(pair), "creator": None, "public": False},
        {"id": "recovered_context", "type": {"kind": "Payload"}, "creator": None, "public": False},
    ])
    env["values"][2]["type"]["message_type"] = deepcopy(pair)
    sender, receiver = (s["operations"] for s in plan["steps"])
    sender.insert(1, {"kind": "build_pair", "left_ref": "context", "right_ref": "secret", "output_ref": "plaintext"})
    sender[2]["message_ref"] = "plaintext"
    receiver[1]["output_ref"] = "recovered_pair"
    receiver[2:2] = [
        {"kind": "project_pair", "pair_ref": "recovered_pair", "index": 0, "output_ref": "recovered_context"},
        {"kind": "project_pair", "pair_ref": "recovered_pair", "index": 1, "output_ref": "recovered"},
        {"kind": "compare_bound_field", "left_ref": "recovered_context", "right_ref": "context"},
    ]
    return env, plan


def test_decrypted_pair_compiles_to_real_destructors_and_shape_guard():
    env, plan = encrypted_pair_fixture()
    result = compile_semantic_action_plan(plan, env)
    assert result["compiled_protocol"]["local_derivability"]["passed"] is True
    rows = result["protocol_dsl"]["transitions"][1]["let_bindings"]
    bindings = {r["name"]: r["term"] for r in rows}
    assert bindings["recovered"]["kind"] == "checked_pair_projection"
    assert bindings["recovered"]["term"] == {"kind": "variable", "name": "recovered_pair", "type": "tuple"}
    assert bindings["recovered"]["index"] == 1
    assert bindings["recovered"]["item_types"] == ["message", "nonce"]
    # The lower compiler, not a model-provided action, must supply the guard.
    source = result["compiled_protocol"]["model_spthy"]
    assert "fst(recovered_pair)" in source and "snd(recovered_pair)" in source
    assert "Eq(recovered_pair, <fst(recovered_pair), snd(recovered_pair)>)" in source


def test_pair_model_interface_and_recursive_type_roundtrip():
    env, _ = encrypted_pair_fixture()
    raw = env["values"][2]["type"]
    assert parse_semantic_type(raw).to_data() == raw
    variants = semantic_action_plan_contract(env)["properties"]["steps"]["items"]["properties"]["operations"]["items"]["oneOf"]
    assert {"build_pair", "project_pair"} <= {r["properties"]["kind"]["enum"][0] for r in variants}


@pytest.mark.parametrize("index", [-1, 2, True, "1"])
def test_pair_index_requires_exact_binary_integer(index):
    env, plan = encrypted_pair_fixture()
    plan["steps"][1]["operations"][2]["index"] = index
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, env)
    assert caught.value.code == "type.pair_index"


def test_pair_field_type_cannot_be_relabelled():
    env, plan = encrypted_pair_fixture()
    plan["steps"][1]["operations"][2]["output_ref"] = "recovered"
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, env)
    assert caught.value.code == "type.mismatch"


def test_ciphertext_does_not_grant_its_pair_fields():
    env, plan = encrypted_pair_fixture()
    del plan["steps"][1]["operations"][1]
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, env)
    assert caught.value.code in {"scope.unbound_value", "requirement.message_field_missing"}


def test_projection_is_not_a_signature_recovery_operation():
    env, plan = encrypted_pair_fixture()
    plan["steps"][1]["operations"][2]["pair_ref"] = "encrypted"
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, env)
    assert caught.value.code == "type.pair_operand"


def test_nested_pair_cannot_transport_local_verified_capability():
    env, _ = encrypted_pair_fixture()
    env["values"][-2]["type"]["items"][1] = {"kind": "Verified", "message_type": {"kind": "Nonce"}}
    with pytest.raises(SemanticActionError) as caught:
        validate_requirement_environment(env)
    assert caught.value.code == "requirement.local_evidence_in_pair"


def test_pair_constructor_checks_ordered_component_types():
    env, plan = encrypted_pair_fixture()
    op = plan["steps"][0]["operations"][1]
    op["left_ref"], op["right_ref"] = op["right_ref"], op["left_ref"]
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, env)
    assert caught.value.code == "type.mismatch"


def test_pair_extension_remains_explicitly_uncertified(tmp_path):
    from sylph_tr.benchmark.semantic_action_pipeline import run_semantic_action_pipeline, SemanticActionPipelineConfig
    from integration.test_semantic_action_pipeline import adapter
    env, plan = encrypted_pair_fixture()
    result = run_semantic_action_pipeline(run_id="pair-gate", requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path / "runs"))
    assert "typed_pair_fields.concrete_refinement_unproved" in result["certification_blockers"]
    assert result["accepted"] is False


@pytest.mark.parametrize("change,code", [
    ("non_tuple", "dsl.checked_pair.operand"),
    ("index", "dsl.checked_pair.index"),
    ("types", "dsl.checked_pair.types"),
    ("send", "dsl.checked_pair.placement"),
])
def test_direct_dsl_cannot_bypass_projection_guards(change, code):
    from sylph_tr.generation.protocol_dsl import validate_protocol_dsl
    env, plan = encrypted_pair_fixture()
    dsl = compile_semantic_action_plan(plan, env)["protocol_dsl"]
    transition = dsl["transitions"][1]
    term = next(row["term"] for row in transition["let_bindings"] if row["name"] == "recovered")
    if change == "non_tuple":
        term["term"] = {"kind": "public_constant", "value": "not_a_pair", "type": "message"}
    elif change == "index":
        term["index"] = True
    elif change == "types":
        term["item_types"] = ["nonce"]
    else:
        transition["send"] = deepcopy(term)
    assert code in {row["code"] for row in validate_protocol_dsl(dsl)["violations"]}


def test_legacy_direct_dsl_cannot_silently_certify_experimental_projection():
    from sylph_tr.generation.protocol_dsl import compile_protocol_dsl
    env, plan = encrypted_pair_fixture()
    dsl = compile_semantic_action_plan(plan, env)["protocol_dsl"]
    with pytest.raises(ValueError, match="experimental_pair_fields"):
        compile_protocol_dsl(dsl)
