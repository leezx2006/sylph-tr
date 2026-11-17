"""Source-to-output preservation, independently mutated after source review."""
from copy import deepcopy
import importlib
import importlib.util
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan

ROOT = Path(__file__).resolve().parents[2]


def inputs():
    spec = importlib.util.spec_from_file_location("alignment_examples", ROOT / "examples/layer1-structured-handoff/build_examples.py")
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    env = json.loads((ROOT / "examples/bounded-signature-v1/normal/requirement.json").read_text(encoding="utf-8"))
    plan = json.loads((ROOT / "examples/bounded-signature-v1/normal/plan.json").read_text(encoding="utf-8"))
    return module.make_bundle(), env, plan


def check(bundle, env, plan):
    name = "sylph_tr.requirements.layer1_alignment"
    assert importlib.util.find_spec(name), "source-to-output alignment is missing"
    return importlib.import_module(name).check_layer2_alignment(bundle, requirement_environment=env, semantic_action_plan=plan)


def field(report, fact_id, name):
    return next(f for f in report["facts"] if f["id"] == fact_id)["fields"][name]


def reseal(bundle):
    from sylph_tr.requirements.layer1_bundle import check_structure, unresolved_items
    bundle["consistency"] = check_structure(bundle["structure"])
    section_items = [item for item in bundle["unresolved_items"] if item["id"].startswith("section/")]
    bundle["unresolved_items"] = unresolved_items(bundle["structure"]) + section_items
    bundle["content_sha256"] = canonical_sha256({k: v for k, v in bundle.items() if k != "content_sha256"})


def equality_check_bundle(bundle):
    """Add a synthetic source-backed equality condition without changing old fixtures."""
    from sylph_tr.hashing import text_sha256
    from sylph_tr.requirements.layer1_bundle import _statement_coverage, _unclassified_spans

    source = bundle["source_documents"][0]["text"]
    clause = "\nBob accepts only if the two declared identity values compare equal."
    quote = clause[1:]
    span = {"start": len(source) + 1, "end": len(source) + len(clause), "quote": quote}
    citation = {"document_id": "original", "kind": "original_explicit", "spans": [span]}
    bundle["source_documents"][0]["text"] = source + clause
    bundle["binding"]["source_sha256"] = text_sha256(source + clause)
    bundle["structure"]["source_versions"]["original"] = text_sha256(source + clause)
    fact = {"id": "identity_equal", "kind": "local_check", "source": citation,
            "fields": {name: {"status": "not_stated", "value": None, "question": ""}
                       for name in ("actor", "inputs", "predicate", "on_success", "on_failure", "scope")}}
    for name, value in {"actor": "Bob", "inputs": ["alice_id", "bob_id"],
                        "predicate": "equal inputs", "on_success": "emit BobCommit",
                        "on_failure": "do not accept", "scope": "protocol"}.items():
        fact["fields"][name] = {"status": "specified", "value": value, "question": ""}
    bundle["structure"]["modules"]["interaction"]["facts"].append(fact)
    bundle["structure"]["statements"].append({"id": "statement_identity_equal", "source": citation,
        "fact_ids": ["identity_equal"], "status": "mapped", "note": "Synthetic test assertion only."})
    message = next(row for row in bundle["structure"]["modules"]["interaction"]["facts"]
                   if row["id"] == "auth_message")
    message["fields"]["checks"]["value"].append("identity_equal")
    bundle["coverage"]["statements"] = _statement_coverage(bundle["structure"])
    bundle["coverage"]["unclassified_spans"] = _unclassified_spans(bundle["structure"], bundle["source_documents"])
    reseal(bundle)
    return bundle


def test_canonical_local_equality_check_tracks_action_and_acceptance_order():
    bundle, env, plan = inputs()
    bundle = equality_check_bundle(bundle)
    env.pop("translation_profile")
    accept = next(step for step in plan["steps"] if step["step_id"] == "BobAccept")
    accept["operations"].insert(-2, {"kind": "compare_bound_field", "left_ref": "alice_id", "right_ref": "bob_id"})
    report = check(bundle, env, plan)
    assert report["schema_version"] == "sylph-tr.layer1-output-alignment/1.1"
    assert field(report, "identity_equal", "predicate")["status"] == "matched"
    assert field(report, "identity_equal", "actor")["status"] == "matched"
    assert field(report, "identity_equal", "inputs")["status"] == "matched"
    assert field(report, "identity_equal", "on_success")["status"] == "matched"
    assert field(report, "identity_equal", "on_failure")["status"] == "pending"
    assert field(report, "auth_message", "checks")["status"] == "matched"
    assert report["security_verified"] is False


def test_acceptance_before_canonical_local_equality_is_a_mismatch():
    bundle, env, plan = inputs()
    bundle = equality_check_bundle(bundle)
    env.pop("translation_profile")
    accept = next(step for step in plan["steps"] if step["step_id"] == "BobAccept")
    accept["operations"].insert(-1, {"kind": "compare_bound_field", "left_ref": "alice_id", "right_ref": "bob_id"})
    report = check(bundle, env, plan)
    assert field(report, "identity_equal", "predicate")["status"] == "matched"
    assert field(report, "identity_equal", "on_success")["status"] == "mismatch"


def test_duplicate_equalities_do_not_claim_a_unique_local_check_mapping():
    bundle, env, plan = inputs()
    bundle = equality_check_bundle(bundle)
    env.pop("translation_profile")
    accept = next(step for step in plan["steps"] if step["step_id"] == "BobAccept")
    comparison = {"kind": "compare_bound_field", "left_ref": "alice_id", "right_ref": "bob_id"}
    accept["operations"][-2:-2] = [comparison, {**comparison, "left_ref": "bob_id", "right_ref": "alice_id"}]
    report = check(bundle, env, plan)
    assert field(report, "identity_equal", "predicate")["status"] == "pending"
    assert field(report, "auth_message", "checks")["status"] == "pending"


def test_prose_local_check_is_not_inferred_from_a_similar_equality_action():
    bundle, env, plan = inputs()
    bundle = equality_check_bundle(bundle)
    fact = next(row for row in bundle["structure"]["modules"]["interaction"]["facts"]
                if row["id"] == "identity_equal")
    fact["fields"]["predicate"]["value"] = "The identity values appear to match."
    reseal(bundle)
    env.pop("translation_profile")
    accept = next(step for step in plan["steps"] if step["step_id"] == "BobAccept")
    accept["operations"].insert(-2, {"kind": "compare_bound_field", "left_ref": "alice_id", "right_ref": "bob_id"})
    report = check(bundle, env, plan)
    assert field(report, "identity_equal", "predicate")["status"] == "pending"
    assert field(report, "auth_message", "checks")["status"] == "pending"


def test_local_acceptance_stays_pending_when_the_candidate_cannot_elaborate():
    bundle, env, plan = inputs()
    bundle = equality_check_bundle(bundle)
    accept = next(step for step in plan["steps"] if step["step_id"] == "BobAccept")
    accept["operations"].insert(-2, {"kind": "compare_bound_field", "left_ref": "alice_id", "right_ref": "bob_id"})
    report = check(bundle, env, plan)
    assert report["elaboration_status"] == "not_wellformed_order_unchecked"
    assert field(report, "identity_equal", "predicate")["status"] == "matched"
    assert field(report, "identity_equal", "on_success")["status"] == "pending"


def test_canonical_equality_and_acceptance_project_into_one_rule():
    from sylph_tr.generation.planning.semantic_action_plan import project_semantic_action_plan_to_protocol_dsl

    _, env, plan = inputs()
    env.pop("translation_profile")
    accept = next(step for step in plan["steps"] if step["step_id"] == "BobAccept")
    accept["operations"].insert(-2, {"kind": "compare_bound_field", "left_ref": "alice_id", "right_ref": "bob_id"})
    projection = project_semantic_action_plan_to_protocol_dsl(plan, env)
    transition = next(row for row in projection["protocol_dsl"]["transitions"]
                      if row["id"] == "BobAccept")
    names = [row["name"] for row in transition["emitted_actions"]]
    assert names.index("Eq") < names.index("BobCommit")


def test_missing_canonical_local_equality_is_a_located_mismatch():
    bundle, env, plan = inputs()
    bundle = equality_check_bundle(bundle)
    report = check(bundle, env, plan)
    assert field(report, "identity_equal", "predicate")["status"] == "mismatch"
    assert field(report, "auth_message", "checks")["status"] == "mismatch"
    assert any(row["fact_ids"] == ["identity_equal"] and row["field"] == "predicate"
               for row in report["diagnostics"])


def test_matching_fields_produce_locations_without_certifying_unknowns_or_fidelity():
    bundle, env, plan = inputs()
    report = check(bundle, env, plan)
    assert not report["has_definite_conflicts"], report["diagnostics"]
    assert report["status"] == "needs_review"
    assert field(report, "sign_auth", "key")["status"] == "matched"
    assert field(report, "sign_auth", "key")["output_locations"] == [
        {"artifact": "semantic_action_plan", "pointer": "/steps/1/operations/2/key_ref"}]
    assert field(report, "verification_key", "knowers")["status"] == "pending"
    assert report["semantic_fidelity_passed"] is False and report["security_verified"] is False
    assert report["binding"]["layer1_output_sha256"] == bundle["content_sha256"]
    assert all(row["output_locations"] for row in report["coverage"]["statements"])
    assert report["coverage"]["semantic_coverage_certified"] is False
    assert bundle == inputs()[0]


def source_logic_bundle(bundle):
    from sylph_tr.hashing import text_sha256
    from sylph_tr.requirements.layer1_bundle import _statement_coverage, _unclassified_spans

    source = bundle["source_documents"][0]["text"]
    clause = "\nEither Alice signs or Bob signs."
    start = len(source) + 1
    quote = clause[1:]
    bundle["source_documents"][0]["text"] = source + clause
    span = {"start": start, "end": start + len(quote), "quote": quote}
    cited = {"document_id": "original", "kind": "original_explicit", "spans": [span]}
    structure = bundle["structure"]
    structure["schema_version"] = "sylph-tr.layer1-structure/1.2"
    structure["source_versions"]["original"] = text_sha256(source + clause)
    structure["statements"].append({"id": "statement_logic", "source": cited,
                                    "fact_ids": ["sign_auth"], "status": "mapped", "note": ""})
    structure["logic_groups"] = [{"id": "alternative_signer", "operator": "at_least_one",
        "alternatives": [{"id": "alice_signs", "text": "Alice signs", "object_ids": ["Alice"]},
                         {"id": "bob_signs", "text": "Bob signs", "object_ids": ["Bob"]}],
        "statement_ids": ["statement_logic"], "source": cited}]
    bundle["binding"]["source_sha256"] = text_sha256(source + clause)
    bundle["coverage"]["statements"] = _statement_coverage(structure)
    bundle["coverage"]["unclassified_spans"] = _unclassified_spans(structure, bundle["source_documents"])
    reseal(bundle)
    return bundle


def test_uncompiled_source_alternative_stays_pending_even_if_linked_fact_matches():
    bundle, env, plan = inputs()
    bundle = source_logic_bundle(bundle)
    report = check(bundle, env, plan)
    row = next(item for item in report["coverage"]["statements"]
               if item["statement_id"] == "statement_logic")
    assert row["logic_group_ids"] == ["alternative_signer"]
    assert report["logic_groups"][0]["id"] == "alternative_signer"
    assert report["logic_groups"][0]["output_status"] == "pending"
    assert report["logic_groups"][0]["output_locations"] == []
    assert row["output_status"] == "pending"


@pytest.mark.parametrize("status", ["not_stated", "ambiguous", "unsupported"])
def test_receiver_checks_remain_pending_when_source_receiver_is_unresolved(status):
    bundle, env, plan = inputs()
    message = next(f for f in bundle["structure"]["modules"]["interaction"]["facts"] if f["id"] == "auth_message")
    message["fields"]["receiver"] = {"status": status, "value": None, "question": "Who receives this message?"}
    reseal(bundle)
    report = check(bundle, env, plan)
    assert field(report, "auth_message", "checks")["status"] == "pending"
    assert not report["has_definite_conflicts"], report["diagnostics"]


def test_declared_receiver_check_on_a_different_known_role_remains_a_conflict():
    bundle, env, plan = inputs()
    message = next(f for f in bundle["structure"]["modules"]["interaction"]["facts"] if f["id"] == "auth_message")
    message["fields"]["receiver"]["value"] = "Alice"
    reseal(bundle)
    report = check(bundle, env, plan)
    assert field(report, "auth_message", "checks")["status"] == "mismatch"
    assert any(d.get("field") == "checks" and d["fact_ids"] == ["auth_message"] for d in report["diagnostics"])


@pytest.mark.parametrize("mutation,fact_id,name", [
    ("message", "auth_message", "contents"),
    ("owner", "signing_key", "owners"),
    ("transcript", "tuple_Alice", "inputs"),
    ("state", "pending", "lifecycle"),
    ("goal", "agreement", "property"),
])
def test_explicit_output_drift_is_located_even_when_changed_environment_and_plan_agree(mutation, fact_id, name):
    bundle, env, plan = inputs()
    if mutation == "message": env["messages"][1]["fields"].append("challenge")
    elif mutation == "owner": env["keys"][0]["owner"] = "Bob"
    elif mutation == "transcript":
        env["semantic_relations"]["transcripts"]["auth_transcript"] = ["alice_id", "challenge"]
        for step in plan["steps"]:
            for op in step["operations"]:
                if op["kind"] == "build_transcript": op["components"] = ["alice_id", "challenge"]
    elif mutation == "state": env["states"][0]["persistent"] = True
    elif mutation == "goal": env["security_goals"] = []
    report = check(bundle, env, plan)
    assert report["has_definite_conflicts"]
    assert field(report, fact_id, name)["status"] == "mismatch", report["diagnostics"]
    assert any(fact_id in d["fact_ids"] and d["source"]["spans"] for d in report["diagnostics"])


def test_renamed_ids_and_unsupported_primitives_are_unmapped_not_guessed():
    bundle, env, plan = inputs()
    # Same spelling as an alias cannot authorize object identity merging.
    item = next(o for o in bundle["structure"]["objects"] if o["id"] == "alice_sk")
    item["aliases"] = ["other_key"]
    env["keys"][0]["id"] = "other_key"
    op = next(f for f in bundle["structure"]["modules"]["cryptography"]["facts"] if f["id"] == "sign_auth")
    op["fields"]["primitive"]["value"] = "unrepresented scheme"
    reseal(bundle)
    report = check(bundle, env, plan)
    assert next(o for o in report["objects"] if o["id"] == "alice_sk")["status"] == "unmapped"
    assert field(report, "sign_auth", "primitive")["status"] == "pending"


def test_explicitly_referenced_source_key_id_missing_from_output_is_a_conflict():
    bundle, env, plan = inputs()
    env["keys"][0]["id"] = "other_signing_key"
    report = check(bundle, env, plan)
    object_row = next(row for row in report["objects"] if row["id"] == "alice_sk")
    assert object_row["status"] == "unmapped"
    assert report["has_definite_conflicts"]
    assert any(d["code"] == "layer1.output_object_unmapped" and d["expected"] == "alice_sk"
               for d in report["diagnostics"])


def test_environment_identity_can_be_checked_before_an_action_plan_exists():
    bundle, env, _ = inputs()
    from sylph_tr.requirements.layer1_alignment import check_layer1_environment_identity

    report = check_layer1_environment_identity(bundle, requirement_environment=env)
    assert report["binding"]["layer1_output_sha256"] == bundle["content_sha256"]
    assert not report["has_definite_conflicts"]
    assert next(row for row in report["objects"] if row["id"] == "alice_sk")["status"] == "exact_id"
    assert "semantic_action_plan_sha256" not in report["binding"]

    renamed = deepcopy(env)
    renamed["keys"][0]["id"] = "other_signing_key"
    conflict = check_layer1_environment_identity(bundle, requirement_environment=renamed)
    assert conflict["has_definite_conflicts"]
    assert any(row["code"] == "layer1.output_object_unmapped" and row["expected"] == "alice_sk"
               and "signing_key" in row["fact_ids"] for row in conflict["diagnostics"])


@pytest.mark.parametrize("mutation,fact_id,name", [
    ("message", "auth_message", "contents"),
    ("owner", "signing_key", "owners"),
    ("state", "pending", "lifecycle"),
    ("goal", "agreement", "property"),
])
def test_environment_field_drift_is_rejected_before_an_action_plan_exists(mutation, fact_id, name):
    bundle, env, _ = inputs()
    if mutation == "message": env["messages"][1]["fields"].append("challenge")
    elif mutation == "owner": env["keys"][0]["owner"] = "Bob"
    elif mutation == "state": env["states"][0]["persistent"] = True
    elif mutation == "goal": env["security_goals"] = []
    from sylph_tr.requirements.layer1_alignment import check_layer1_environment_facts

    report = check_layer1_environment_facts(bundle, requirement_environment=env)
    assert report["has_definite_conflicts"]
    assert field(report, fact_id, name)["status"] == "mismatch"
    assert any(row.get("field") == name and fact_id in row["fact_ids"]
               and row["source"]["spans"] for row in report["diagnostics"])
    assert "semantic_action_plan_sha256" not in report["binding"]
    assert report["semantic_fidelity_passed"] is False


def test_explicit_commit_event_selects_one_of_multiple_same_kind_goals():
    from sylph_tr.requirements.layer1_alignment import check_layer1_environment_facts

    bundle, env, _ = inputs()
    env["security_goals"].append({"id": "OtherAgreement", "kind": "noninjective_agreement",
                                  "running_event": "OtherRunning", "commit_event": "OtherCommit",
                                  "secret_ref": None})
    report = check_layer1_environment_facts(bundle, requirement_environment=env)
    assert field(report, "agreement", "property")["status"] == "matched"
    assert field(report, "agreement", "when")["status"] == "matched"
    assert field(report, "agreement", "data")["status"] == "matched"

    env["events"][1]["arguments"].remove("challenge")
    drift = check_layer1_environment_facts(bundle, requirement_environment=env)
    assert field(drift, "agreement", "data")["status"] == "mismatch"
    assert any(row["fact_ids"] == ["agreement"] and row.get("field") == "data"
               and {"artifact": "requirement_environment", "pointer": "/events/1/arguments"}
               in row["output_locations"] for row in drift["diagnostics"])

    env["events"][1]["arguments"].insert(2, "challenge")
    env["security_goals"][1]["commit_event"] = "BobCommit"
    ambiguous = check_layer1_environment_facts(bundle, requirement_environment=env)
    assert field(ambiguous, "agreement", "property")["status"] == "pending"
    assert not ambiguous["has_definite_conflicts"]


def test_single_goal_cannot_move_an_explicit_commit_to_another_event():
    from sylph_tr.requirements.layer1_alignment import check_layer1_environment_facts

    bundle, env, plan = inputs()
    other = deepcopy(next(event for event in env["events"] if event["id"] == "BobCommit"))
    other["id"] = "OtherCommit"
    env["events"].append(other)
    env["security_goals"][0]["commit_event"] = "OtherCommit"
    env.pop("translation_profile")
    from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment
    validate_requirement_environment(env)
    early = check_layer1_environment_facts(bundle, requirement_environment=env)
    assert field(early, "agreement", "when")["status"] == "mismatch"
    assert any(d.get("fact_ids") == ["agreement"] and d.get("field") == "when"
               for d in early["diagnostics"])
    full = check(bundle, env, plan)
    assert field(full, "agreement", "when")["status"] == "mismatch"


@pytest.mark.parametrize("event_id,field_name,wrong_role", [
    ("BobCommit", "subject", "Alice"),
    ("AliceRunning", "peer", "Bob"),
])
def test_goal_actor_drift_is_detected_from_a_single_declared_event_emitter(event_id, field_name, wrong_role):
    from sylph_tr.requirements.layer1_alignment import check_layer1_environment_facts
    from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment

    bundle, env, _ = inputs()
    env.pop("translation_profile")
    event = next(event for event in env["events"] if event["id"] == event_id)
    event["emitter_roles"] = [wrong_role]
    validate_requirement_environment(env)
    report = check_layer1_environment_facts(bundle, requirement_environment=env)
    assert field(report, "agreement", field_name)["status"] == "mismatch"
    assert any(d.get("fact_ids") == ["agreement"] and d.get("field") == field_name
               for d in report["diagnostics"])
    if event_id == "BobCommit":
        assert field(report, "accept", "subject")["status"] == "mismatch"


def test_multiple_allowed_emitters_do_not_claim_a_unique_source_role():
    from sylph_tr.requirements.layer1_alignment import check_layer1_environment_facts

    bundle, env, _ = inputs()
    env.pop("translation_profile")
    next(event for event in env["events"] if event["id"] == "BobCommit")["emitter_roles"] = ["Alice", "Bob"]
    report = check_layer1_environment_facts(bundle, requirement_environment=env)
    assert field(report, "agreement", "subject")["status"] == "pending"
    assert field(report, "accept", "subject")["status"] == "pending"
    assert not report["has_definite_conflicts"]


def test_environment_only_gate_keeps_action_checks_and_unknown_scope_pending():
    bundle, env, _ = inputs()
    from sylph_tr.requirements.layer1_alignment import check_layer1_environment_facts

    report = check_layer1_environment_facts(bundle, requirement_environment=env)
    assert not report["has_definite_conflicts"], report["diagnostics"]
    assert field(report, "auth_message", "contents")["status"] == "matched"
    assert field(report, "sign_auth", "primitive")["status"] == "pending"
    assert field(report, "auth_message", "checks")["status"] == "pending"

    message = next(fact for fact in bundle["structure"]["modules"]["interaction"]["facts"]
                   if fact["id"] == "auth_message")
    message["fields"]["receiver"] = {"status": "not_stated", "value": None,
                                    "question": "Who receives this message?"}
    reseal(bundle)
    unresolved = check_layer1_environment_facts(bundle, requirement_environment=env)
    assert field(unresolved, "auth_message", "receiver")["status"] == "pending"
    assert not unresolved["has_definite_conflicts"]


def test_environment_identity_keeps_session_without_host_collection_pending():
    bundle, env, _ = inputs()
    from sylph_tr.requirements.layer1_alignment import (
        check_layer1_environment_facts, check_layer1_environment_identity,
    )

    session = deepcopy(next(obj for obj in bundle["structure"]["objects"] if obj["id"] == "challenge"))
    session.update(id="session_scope", kind="session", name="session_scope")
    bundle["structure"]["objects"].append(session)
    message = next(fact for fact in bundle["structure"]["modules"]["interaction"]["facts"]
                   if fact["id"] == "auth_message")
    message["fields"]["contents"]["value"].append("session_scope")
    reseal(bundle)
    report = check_layer1_environment_identity(bundle, requirement_environment=env)
    assert next(row for row in report["objects"] if row["id"] == "session_scope")["status"] == "unmapped"
    assert not report["has_definite_conflicts"]
    field_report = check_layer1_environment_facts(bundle, requirement_environment=env)
    assert field(field_report, "auth_message", "contents")["status"] == "pending"
    assert not field_report["has_definite_conflicts"]


def test_session_object_without_host_collection_stays_unmapped_not_definite_missing():
    bundle, env, plan = inputs()
    session = deepcopy(next(obj for obj in bundle["structure"]["objects"] if obj["id"] == "challenge"))
    session.update(id="session_scope", kind="session", name="session_scope")
    bundle["structure"]["objects"].append(session)
    message = next(fact for fact in bundle["structure"]["modules"]["interaction"]["facts"]
                   if fact["id"] == "auth_message")
    message["fields"]["contents"]["value"].append("session_scope")
    reseal(bundle)
    report = check(bundle, env, plan)
    assert next(row for row in report["objects"] if row["id"] == "session_scope")["status"] == "unmapped"
    assert not any(d["code"] == "layer1.output_object_unmapped" and d["expected"] == "session_scope"
                   for d in report["diagnostics"])


def test_host_scheduling_not_source_array_order_drives_message_order():
    bundle, env, plan = inputs()
    plan["steps"] = [plan["steps"][1], plan["steps"][0], plan["steps"][2]]
    report = check(bundle, env, plan)
    order = next(r for r in report["relations"] if r["id"] == "message_order")
    assert order["status"] == "matched", order
    before = next(r for r in bundle["structure"]["relations"] if r["id"] == "message_order")
    before["from_id"], before["to_id"] = before["to_id"], before["from_id"]
    reseal(bundle)
    changed = check(bundle, env, plan)
    assert next(r for r in changed["relations"] if r["id"] == "message_order")["status"] == "mismatch"


def test_acceptance_guard_and_message_check_cannot_disappear_silently():
    bundle, env, plan = inputs()
    env["events"][1]["guard_verified"] = []
    plan["steps"][2]["operations"] = [o for o in plan["steps"][2]["operations"] if o["kind"] != "verify_registered_signature"]
    report = check(bundle, env, plan)
    assert field(report, "auth_message", "checks")["status"] == "mismatch"
    assert field(report, "accept", "when")["status"] == "mismatch"


def test_verification_before_commit_does_not_substitute_for_a_commit_guard():
    bundle, env, plan = inputs()
    from sylph_tr.requirements.layer1_alignment import check_layer1_environment_facts
    baseline = check_layer1_environment_facts(bundle, requirement_environment=env)
    assert field(baseline, "accept", "when")["status"] == "matched"
    env["events"][1]["guard_verified"] = []
    report = check(bundle, env, plan)
    assert field(report, "accept", "when")["status"] == "mismatch"
    assert any(d.get("fact_ids") == ["accept"] and d.get("field") == "when"
               for d in report["diagnostics"])
    early = check_layer1_environment_facts(bundle, requirement_environment=env)
    assert field(early, "accept", "when")["status"] == "mismatch"
    assert early["has_definite_conflicts"]


def test_declared_receiver_check_requires_the_message_to_be_received():
    bundle, env, plan = inputs()
    plan["steps"][2]["operations"] = [op for op in plan["steps"][2]["operations"]
                                       if not (op["kind"] == "receive_message"
                                               and op["message_id"] == "AuthenticationMessage")]
    report = check(bundle, env, plan)
    assert field(report, "auth_message", "checks")["status"] == "mismatch"
    assert any(row.get("field") == "checks" and row["fact_ids"] == ["auth_message"]
               for row in report["diagnostics"])


def test_unelaborated_text_order_does_not_falsely_reject_a_receiver_check():
    bundle, env, plan = inputs()
    operations = plan["steps"][2]["operations"]
    verify = next(op for op in operations if op["kind"] == "verify_registered_signature")
    operations.remove(verify)
    operations.insert(0, verify)
    report = check(bundle, env, plan)
    assert report["elaboration_status"] == "not_wellformed_order_unchecked"
    assert field(report, "auth_message", "checks")["status"] == "pending"


def test_coverage_keeps_missing_statement_mappings_and_unclassified_text():
    bundle, env, plan = inputs()
    # An unmapped sentence belongs in the source structure, from which the
    # host derives coverage; changing only the coverage ledger is invalid.
    bundle["structure"]["statements"][0]["fact_ids"] = []
    bundle["structure"]["statements"][0]["status"] = "unmapped"
    bundle["coverage"]["statements"][0]["fact_ids"] = []
    bundle["coverage"]["statements"][0]["modules"] = []
    bundle["coverage"]["statements"][0]["relation_ids"] = []
    bundle["coverage"]["statements"][0]["source_status"] = "unmapped"
    reseal(bundle)
    report = check(bundle, env, plan)
    assert report["coverage"]["statements"][0]["output_status"] == "unmapped"
    assert report["coverage"]["unclassified_spans"] == bundle["coverage"]["unclassified_spans"]


def test_unrecognized_key_class_is_not_compared_to_a_host_key_kind_enum():
    bundle, env, plan = inputs()
    fact = next(f for f in bundle["structure"]["modules"]["initial_trust"]["facts"] if f["id"] == "signing_key")
    fact["fields"]["key_kind"]["value"] = "deployment-specific hardware key"
    reseal(bundle)
    report = check(bundle, env, plan)
    assert field(report, "signing_key", "key_kind")["status"] == "pending"


def test_explicit_tuple_binding_is_compared_at_its_declared_structure_level():
    bundle, env, plan = inputs()
    fact = next(f for f in bundle["structure"]["modules"]["cryptography"]["facts"] if f["id"] == "sign_auth")
    fact["fields"]["binds"]["value"] = ["alice_id", "bob_id", "challenge"]
    fact["fields"]["composition"] = {"status": "specified", "value": "ordered tuple", "question": ""}
    reseal(bundle)
    assert field(check(bundle, env, plan), "sign_auth", "binds")["status"] == "matched"
    fact["fields"]["binds"]["value"].reverse(); reseal(bundle)
    assert field(check(bundle, env, plan), "sign_auth", "binds")["status"] == "mismatch"


def test_requested_agreement_data_can_be_preserved_with_additional_identity_arguments():
    bundle, env, plan = inputs()
    bundle["structure"]["modules"]["goals"]["security_facts"][0]["fields"]["data"]["value"] = ["challenge"]
    reseal(bundle)
    assert field(check(bundle, env, plan), "agreement", "data")["status"] == "matched"


def test_agreement_data_must_be_related_by_the_actual_property_correspondence():
    bundle, env, plan = inputs()
    bundle["structure"]["modules"]["goals"]["security_facts"][0]["fields"]["data"]["value"] = ["alice_id", "bob_id"]
    reseal(bundle)
    goal = next(g for g in env["security_goals"] if g["kind"] == "noninjective_agreement")
    goal["argument_correspondence"] = [{"running_ref": "alice_id", "commit_ref": "bob_id"},
        {"running_ref": "bob_id", "commit_ref": "alice_id"}, {"running_ref": "challenge", "commit_ref": "challenge"}]
    report = check(bundle, env, plan)
    assert field(report, "agreement", "data")["status"] == "mismatch"


def test_unresolved_local_observation_mapping_does_not_claim_agreement_data_preserved():
    bundle, env, plan = inputs()
    bundle["structure"]["modules"]["goals"]["security_facts"][0]["fields"]["data"]["value"] = ["alice_id"]
    reseal(bundle)
    goal = next(g for g in env["security_goals"] if g["kind"] == "noninjective_agreement")
    running = next(e for e in env["events"] if e["id"] == goal["running_event"])
    running["arguments"] = ["bob_id", "challenge"]
    assert field(check(bundle, env, plan), "agreement", "data")["status"] == "pending"


def received_key_alignment_inputs():
    bundle, env, plan = inputs()
    key = next(f for f in bundle["structure"]["modules"]["initial_trust"]["facts"]
               if f["id"] == "verification_key")
    key["fields"]["acquisition"]["value"] = "network"
    env["keys"][1]["trust_source"] = "network"
    next(v for v in env["values"] if v["id"] == "verified_auth")["type"]["kind"] = "SignatureValid"
    env["values"].append({"id": "advertised_key", "type": {"kind": "VerificationKey", "owner": "Alice", "key_ref": "alice_sk"},
                          "creator": None, "public": False})
    env["messages"][1]["fields"].append("advertised_key")
    env["events"] = env["events"][:1]
    env["security_goals"] = []
    env["semantic_relations"]["authentications"] = {}
    env.pop("translation_profile")
    sender = plan["steps"][1]["operations"]
    sender.insert(-1, {"kind": "derive_public_key", "key_ref": "alice_sk", "output_ref": "advertised_key"})
    receiver = plan["steps"][2]["operations"]
    receiver[:] = [op for op in receiver if op["kind"] != "emit_commit"]
    verification = next(op for op in receiver if op["kind"] == "verify_registered_signature")
    verification.update(kind="verify_received_signature", public_key_ref="advertised_key")
    reseal(bundle)
    return bundle, env, plan


def test_network_key_source_aligns_only_with_received_key_integrity_check():
    bundle, env, plan = received_key_alignment_inputs()
    report = check(bundle, env, plan)
    assert report["elaboration_status"] == "elaborated"
    assert field(report, "verification_key", "acquisition")["status"] == "matched"
    assert field(report, "verify_auth", "primitive")["status"] == "matched"
    relation = next(r for r in report["relations"] if r["id"] == "signature_binding")
    assert relation["status"] == "matched"
    assert relation["reason"] == "explicit_received_key_signature_integrity_only"
    # The old source still claims identity acceptance. This narrower candidate
    # must therefore retain a source-to-output conflict overall.
    assert report["has_definite_conflicts"]


def test_registered_key_action_does_not_align_with_network_key_source():
    bundle, env, plan = received_key_alignment_inputs()
    verification = next(op for op in plan["steps"][2]["operations"] if op["kind"] == "verify_received_signature")
    verification["kind"] = "verify_registered_signature"
    verification.pop("public_key_ref")
    report = check(bundle, env, plan)
    assert field(report, "verify_auth", "primitive")["status"] == "mismatch"


def test_unspecified_verification_key_source_cannot_certify_received_key_action():
    bundle, env, plan = received_key_alignment_inputs()
    key = next(f for f in bundle["structure"]["modules"]["initial_trust"]["facts"]
               if f["id"] == "verification_key")
    key["fields"]["acquisition"] = {"status": "not_stated", "value": None, "question": "How is this key obtained?"}
    reseal(bundle)
    report = check(bundle, env, plan)
    assert field(report, "verify_auth", "primitive")["status"] == "pending"
    assert field(report, "auth_message", "checks")["status"] == "pending"
    assert next(r for r in report["relations"] if r["id"] == "signature_binding")["status"] == "pending"


def test_registered_key_source_conflicts_with_received_key_integrity_action():
    bundle, env, plan = received_key_alignment_inputs()
    key = next(f for f in bundle["structure"]["modules"]["initial_trust"]["facts"]
               if f["id"] == "verification_key")
    key["fields"]["acquisition"]["value"] = "registered"
    reseal(bundle)
    report = check(bundle, env, plan)
    assert field(report, "verification_key", "acquisition")["status"] == "mismatch"
    assert field(report, "verify_auth", "primitive")["status"] == "mismatch"


def test_reviewed_key_ids_survive_high_level_plan_into_source_alignment():
    bundle, _, action = received_key_alignment_inputs()
    semantic_plan = {
        "schema_version": "sylph-tr.requirement-semantic-plan/1.0", "protocol_id": "SignedChallenge",
        "roles": [{"role_id": "Alice"}, {"role_id": "Bob"}],
        "base_values": [
            {"value_id": "alice_id", "kind": "agent", "source": "public", "source_role": None},
            {"value_id": "bob_id", "kind": "agent", "source": "public", "source_role": None},
            {"value_id": "challenge", "kind": "challenge", "source": "fresh", "source_role": "Bob"},
        ],
        "transcripts": [{"transcript_id": "auth_transcript", "components": ["alice_id", "bob_id", "challenge"]}],
        "authentications": [],
        "signature_checks": [{
            "check_id": "ProofCheck", "key_pair_id": "ProofKey", "signing_key_id": "alice_sk",
            "verification_key_id": "alice_pk", "signer_role": "Alice", "verifier_role": "Bob",
            "message_ref": "auth_transcript", "signature_ref": "alice_signature",
            "public_key_ref": "advertised_key", "validity_ref": "verified_auth",
        }],
        "dh_exchanges": [], "hash_bindings": [],
        "messages": [
            {"message_id": "ChallengeMessage", "sender": "Bob", "receiver": "Alice", "fields": ["challenge"]},
            {"message_id": "AuthenticationMessage", "sender": "Alice", "receiver": "Bob",
             "fields": ["alice_signature", "advertised_key"]},
        ],
        "states": [{"state_id": "PendingChallenge", "owner": "Bob", "access_roles": ["Bob"],
                    "lifecycle": "linear", "initial": False, "fields": ["challenge"]}],
        "security_intents": [{"goal_id": "ProofReachable", "kind": "exists_trace"}],
        "threat_assumptions": [], "modeling_abstractions": [],
    }
    environment = elaborate_requirement_semantic_plan(
        semantic_plan, source_text="Alice sends a signed proof and advertised public key to Bob."
    )["requirement_environment"]
    action["steps"][1]["operations"] = [op for op in action["steps"][1]["operations"]
                                         if op["kind"] != "emit_running"]
    next(op for op in action["steps"][2]["operations"]
         if op["kind"] == "verify_received_signature")["output_ref"] = "verified_auth"
    report = check(bundle, environment, action)
    assert report["elaboration_status"] == "elaborated"
    assert field(report, "verification_key", "key")["status"] == "matched"
    assert field(report, "verification_key", "acquisition")["status"] == "matched"
    assert field(report, "verify_auth", "primitive")["status"] == "matched"
    assert field(report, "verify_auth", "outputs")["status"] == "matched"
    # This older synthetic source still asserts identity acceptance and a
    # registered trust basis; it is deliberately not a fidelity-pass fixture.
    assert report["status"] != "explicit_fields_match"


def test_reviewed_synthetic_source_reaches_high_level_plan_and_action_without_id_drift():
    bundle, _, action = inputs()
    semantic_plan = json.loads((ROOT / "examples/layer1-structured-handoff/registered-requirement-plan.json").read_text(encoding="utf-8"))
    environment = elaborate_requirement_semantic_plan(
        semantic_plan, source_text=bundle["source_documents"][0]["text"]
    )["requirement_environment"]
    report = check(bundle, environment, action)
    assert report["elaboration_status"] == "elaborated"
    assert not report["has_definite_conflicts"], report["diagnostics"]
    for fact_id in ("signing_key", "verification_key"):
        assert field(report, fact_id, "key")["status"] == "matched"
    assert field(report, "verify_auth", "primitive")["status"] == "matched"
    assert field(report, "accept", "behavior")["status"] == "matched"
    assert field(report, "agreement", "property")["status"] == "matched"
    assert report["semantic_fidelity_passed"] is False
