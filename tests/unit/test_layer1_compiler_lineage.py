"""A source citation must lead to the compiled artifact it actually names."""
from copy import deepcopy

import pytest

from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_alignment import check_layer2_alignment
from sylph_tr.requirements.layer1_compiler_lineage import trace_layer1_compilation
from sylph_tr.verification.tamarin_surface_parser import crosscheck_codegen_surface
from unit.test_layer1_alignment import inputs, source_logic_bundle


def compiled_case():
    bundle, env, plan = inputs()
    alignment = check_layer2_alignment(bundle, requirement_environment=env, semantic_action_plan=plan)
    projection = compile_semantic_action_plan(plan, env)
    return bundle, env, plan, alignment, projection


def checked_surface(projection):
    return crosscheck_codegen_surface(projection["compiled_protocol"])


def test_source_fact_reaches_actual_compiled_rule_event_and_property():
    bundle, env, plan, alignment, projection = compiled_case()
    report = trace_layer1_compilation(bundle, alignment=alignment,
                                      requirement_environment=env, semantic_action_plan=plan, projection=projection,
                                      surface_check=checked_surface(projection))
    facts = {row["id"]: row for row in report["facts"]}
    statements = {row["id"]: row for row in report["statements"]}
    assert "Step_AliceResponse" in facts["sign_auth"]["compiled_rule_ids"]
    assert facts["accept"]["emitted_event_ids"] == ["BobCommit"]
    assert facts["agreement"]["property_ids"] == ["PeerAgreement"]
    assert "Step_AliceResponse" in statements["statement_cryptography"]["compiled_rule_ids"]
    assert statements["statement_cryptography"]["source_status"] == alignment["coverage"]["statements"][1]["source_status"]
    assert statements["statement_cryptography"]["output_locations"]
    assert report["binding"]["model_sha256"] == projection["compiled_protocol"]["model_sha256"]
    model = projection["compiled_protocol"]["model_spthy"]
    rule_span = report["compiled_locations"]["rules"]["Step_AliceResponse"]
    assert model[rule_span["start_offset"]:rule_span["end_offset"]].lstrip().startswith("rule Step_AliceResponse:")
    event_span = report["compiled_locations"]["events"]["BobCommit"][0]["source_span"]
    assert model[event_span["start_offset"]:event_span["end_offset"]].startswith("Event_BobCommit(")
    lemma_span = report["compiled_locations"]["properties"]["PeerAgreement"]
    assert model[lemma_span["start_offset"]:lemma_span["end_offset"]].startswith("lemma PeerAgreement:")
    assert report["semantic_fidelity_passed"] is False
    assert report["security_verified"] is False
    assert report["lineage_sha256"]


def test_uncompiled_source_alternatives_have_no_false_compiler_lineage():
    bundle, env, plan = inputs()
    bundle = source_logic_bundle(bundle)
    alignment = check_layer2_alignment(bundle, requirement_environment=env, semantic_action_plan=plan)
    projection = compile_semantic_action_plan(plan, env)
    report = trace_layer1_compilation(bundle, alignment=alignment,
                                      requirement_environment=env, semantic_action_plan=plan,
                                      projection=projection, surface_check=checked_surface(projection))
    logic = report["logic_groups"][0]
    statement = next(row for row in report["statements"] if row["id"] == "statement_logic")
    assert logic["id"] == "alternative_signer"
    assert logic["compiled_rule_ids"] == []
    assert logic["emitted_event_ids"] == []
    assert logic["property_ids"] == []
    assert statement["logic_group_ids"] == ["alternative_signer"]
    assert statement["output_status"] == "pending"


def test_pending_security_property_is_not_upgraded_by_other_matching_goal_fields():
    bundle, env, plan, alignment, projection = compiled_case()
    pending = deepcopy(alignment)
    agreement = next(row for row in pending["facts"] if row["id"] == "agreement")
    agreement["fields"]["property"]["status"] = "pending"
    pending["alignment_sha256"] = canonical_sha256({k: v for k, v in pending.items() if k != "alignment_sha256"})
    report = trace_layer1_compilation(bundle, alignment=pending,
                                      requirement_environment=env, semantic_action_plan=plan, projection=projection,
                                      surface_check=checked_surface(projection))
    fact = next(row for row in report["facts"] if row["id"] == "agreement")
    assert fact["property_ids"] == []


def test_host_presend_rule_is_not_attributed_to_unrelated_source_statements():
    bundle, env, plan = inputs()
    env["messages"].insert(0, {"id": "HelloMessage", "sender": "Alice", "receiver": "Bob", "fields": ["alice_id"]})
    plan["steps"][1]["operations"].insert(0, {"kind": "send_message", "message_id": "HelloMessage"})
    plan["steps"][0]["operations"].insert(0, {"kind": "receive_message", "message_id": "HelloMessage"})
    plan["steps"] = [plan["steps"][1], plan["steps"][0], plan["steps"][2]]
    alignment = check_layer2_alignment(bundle, requirement_environment=env, semantic_action_plan=plan)
    projection = compile_semantic_action_plan(plan, env)
    report = trace_layer1_compilation(bundle, alignment=alignment,
                                      requirement_environment=env, semantic_action_plan=plan, projection=projection,
                                      surface_check=checked_surface(projection))
    compiled_names = {row["name"] for row in projection["compiled_protocol"]["tamarin_plan"]["rules"]}
    assert "Step_AliceResponse__host_presend" in compiled_names
    assert all("Step_AliceResponse__host_presend" not in row["compiled_rule_ids"]
               for row in report["statements"])


def test_stale_alignment_or_tampered_compiler_artifact_is_rejected():
    bundle, env, plan, alignment, projection = compiled_case()
    changed = deepcopy(plan)
    changed["steps"][1]["operations"][2]["key_ref"] = "other_key"
    with pytest.raises(ValueError, match="plan"):
        trace_layer1_compilation(bundle, alignment=alignment,
                                  requirement_environment=env, semantic_action_plan=changed, projection=projection,
                                  surface_check=checked_surface(projection))

    altered = deepcopy(projection)
    altered["compiled_protocol"]["rule_ast"]["units"][0]["name"] = "WrongRule"
    with pytest.raises(ValueError, match="rule AST"):
        trace_layer1_compilation(bundle, alignment=alignment,
                                  requirement_environment=env, semantic_action_plan=plan, projection=altered,
                                  surface_check=checked_surface(projection))

    altered_property = deepcopy(projection)
    altered_property["compiled_protocol"]["property_ast"]["properties"][0]["id"] = "WrongProperty"
    with pytest.raises(ValueError, match="property AST"):
        trace_layer1_compilation(bundle, alignment=alignment,
                                  requirement_environment=env, semantic_action_plan=plan, projection=altered_property,
                                  surface_check=checked_surface(projection))

    wrong_surface = deepcopy(checked_surface(projection))
    wrong_surface["rules"][0]["source_span"]["start_offset"] += 1
    with pytest.raises(ValueError, match="surface"):
        trace_layer1_compilation(bundle, alignment=alignment,
                                  requirement_environment=env, semantic_action_plan=plan, projection=projection,
                                  surface_check=wrong_surface)
