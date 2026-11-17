"""Contract tests name observable failures in provenance and dependency handling."""
from copy import deepcopy
import importlib
import importlib.util

import pytest

from layer1_cases import SOURCE, structure, documents, known, unknown, fact, replace_field


def api():
    name = "sylph_tr.requirements.layer1_bundle"
    assert importlib.util.find_spec(name) is not None, "structured Layer 1 contract is not implemented"
    return importlib.import_module(name)


def check(value):
    return api().check_structure(api().validate_structure(value, documents()))


def test_preserves_six_modules_unknowns_and_independent_source_versions():
    normalized = api().validate_structure(structure(), documents())
    assert list(normalized["modules"]) == ["participants", "cryptography", "initial_trust", "interaction", "state_and_threat", "goals"]
    assert normalized["modules"]["initial_trust"]["facts"][0]["fields"]["trust_basis"]["status"] == "not_stated"
    assert normalized["modules"]["state_and_threat"] == {"state_facts": [], "threat_facts": []}
    assert normalized["source_versions"]["original"] != ""
    assert normalized["modules"]["cryptography"]["facts"][0]["source"]["spans"][0]["quote"] == SOURCE
    assert not check(structure())["semantic_fidelity_passed"]


def test_new_structure_version_keeps_network_observed_key_out_of_initial_trust():
    value = structure()
    key = value["modules"]["initial_trust"]["facts"].pop(0)
    key["fields"]["acquisition"] = known("network")
    key["fields"]["trust_basis"] = {"status": "not_applicable", "value": None, "question": ""}
    value["modules"]["interaction"]["facts"].append(key)
    with pytest.raises(ValueError, match="layer1.schema"):
        api().validate_structure(value, documents())
    value["schema_version"] = "sylph-tr.layer1-structure/1.1"
    normalized = api().validate_structure(value, documents())
    assert normalized["modules"]["interaction"]["facts"][0]["id"] == "key_a"
    value["modules"]["interaction"]["facts"].clear()
    value["modules"]["initial_trust"]["facts"].insert(0, key)
    with pytest.raises(ValueError, match="trust_boundary") as caught:
        api().validate_structure(value, documents())
    assert caught.value.diagnostic['path'] == \
        '/modules/initial_trust/facts/0/fields/acquisition/value'


@pytest.mark.parametrize("change", ["span", "duplicate", "hidden", "invented_field", "false_known"])
def test_rejects_forged_source_duplicate_ids_hidden_fields_and_false_known_values(change):
    value = structure()
    if change == "span": value["objects"][0]["source"]["spans"][0]["start"] = 1
    if change == "duplicate": value["objects"][1]["id"] = "s1"
    if change == "hidden": value["reference_answer"] = {"secret": "label"}
    if change == "invented_field": value["modules"]["cryptography"]["facts"][0]["fields"]["acceptance"] = known(True)
    if change == "false_known": value["objects"][0]["scope"] = known(None)
    with pytest.raises(ValueError): api().validate_structure(value, documents())


def test_source_span_mismatch_reports_its_exact_path():
    value = structure()
    value['objects'][0]['source']['spans'][0]['start'] = 1
    with pytest.raises(ValueError, match='layer1.source') as caught:
        api().validate_structure(value, documents())
    assert caught.value.diagnostic['path'] == '/objects/0/source/spans/0'
    assert caught.value.diagnostic['code'] == 'layer1.source.position'


def test_structure_schema_failure_reports_machine_path_and_source():
    value = structure()
    value['objects'][0]['scope'] = None
    with pytest.raises(ValueError, match='layer1.schema') as caught:
        api().validate_structure(value, documents())
    diagnostic = caught.value.diagnostic
    assert diagnostic['schema_version'] == 'sylph-tr.layer1-structure-diagnostic/1.0'
    assert diagnostic['code'] == 'schema.type'
    assert diagnostic['path'] == '/objects/0/scope'
    assert diagnostic['actual'] is None
    assert diagnostic['source_positions'] == value['objects'][0]['source']['spans']
    assert diagnostic['repairable'] is False


def test_structure_schema_missing_field_reports_source_bound_path():
    value = structure()
    del value['objects'][0]['scope']
    with pytest.raises(ValueError, match='layer1.schema') as caught:
        api().validate_structure(value, documents())
    assert caught.value.diagnostic['code'] == 'schema.required'
    assert caught.value.diagnostic['path'] == '/objects/0/scope'
    assert caught.value.diagnostic['source_positions'] == value['objects'][0]['source']['spans']


def test_structure_schema_unknown_version_reports_version_field():
    value = structure()
    value['schema_version'] = 'unknown'
    with pytest.raises(ValueError, match='layer1.schema') as caught:
        api().validate_structure(value, documents())
    assert caught.value.diagnostic['path'] == '/schema_version'
    assert caught.value.diagnostic['code'] == 'layer1.schema.unsupported_version'


@pytest.mark.parametrize('invalid', [None, [], 'broken', 7])
def test_structure_compiler_rejects_wrong_root_without_uncaught_exception(invalid):
    with pytest.raises(ValueError, match='layer1.schema') as caught:
        api().validate_structure(invalid, documents())
    assert caught.value.diagnostic['path'] == '$'
    assert caught.value.diagnostic['repairable'] is False


def test_source_version_mismatch_reports_binding_field():
    value = structure()
    value['source_versions'] = {'original': '0' * 64}
    with pytest.raises(ValueError, match='source_version') as caught:
        api().validate_structure(value, documents())
    assert caught.value.diagnostic['path'] == '/source_versions'
    assert caught.value.diagnostic['code'] == 'layer1.source_version.changed'


def test_duplicate_top_level_identity_reports_second_occurrence():
    value = structure()
    value['objects'][1]['id'] = value['objects'][0]['id']
    with pytest.raises(ValueError, match='layer1.id') as caught:
        api().validate_structure(value, documents())
    assert caught.value.diagnostic['path'] == '/objects/1/id'
    assert caught.value.diagnostic['code'] == 'layer1.id.duplicate'


def test_same_named_objects_in_distinct_sessions_are_not_merged():
    value = structure()
    session = deepcopy(value["objects"][0]); session["id"] = "s2"; session["name"] = "s2"
    other = deepcopy(value["objects"][4]); other["id"] = "m2"; other["scope"] = known("s2")
    value["objects"].extend([session, other])
    normalized = api().validate_structure(value, documents())
    assert [(row["id"], row["scope"]["value"]) for row in normalized["objects"] if row["name"] == "m"] == [("m", "s1"), ("m2", "s2")]


def test_cross_module_key_actor_conflict_is_localized():
    report = check(replace_field(structure(), "sign_m", "actor", known("bob")))
    diagnostic = next(d for d in report["diagnostics"] if d["code"] == "key.actor_unavailable")
    assert diagnostic["fact_ids"] == ["sign_m", "key_a"]
    assert diagnostic["status"] == "conflict"
    assert not report["consistent"]


def test_missing_key_knowledge_is_unknown_not_a_conflict_or_proof():
    value = replace_field(structure(), "key_a", "knowers", unknown())
    value = replace_field(value, "sign_m", "actor", known("bob"))
    report = check(value)
    assert any(d["code"] == "key.availability_unknown" and d["status"] == "unknown" for d in report["diagnostics"])
    assert not any(d["code"] == "key.actor_unavailable" for d in report["diagnostics"])
    assert report["status"] == "needs_review"


def test_secret_key_executor_outside_declared_owners_needs_review_even_when_key_is_known():
    value = replace_field(structure(), "key_a", "knowers", known(["alice", "bob"]))
    value = replace_field(value, "sign_m", "actor", known("bob"))
    report = check(value)
    owner = next(d for d in report["diagnostics"] if d["code"] == "key.owner_requires_review")
    assert owner["fact_ids"] == ["sign_m", "key_a"]
    assert owner["status"] == "unknown"
    assert report["consistent"]


def test_noninitial_key_acquisition_does_not_silently_prove_actor_knowledge():
    value = replace_field(structure(), "key_a", "acquisition", known("registered"))
    value = replace_field(value, "sign_m", "actor", known("bob"))
    report = check(value)
    assert any(d["code"] == "key.availability_unknown" and d["fact_ids"] == ["sign_m", "key_a"]
               and d["status"] == "unknown" for d in report["diagnostics"])
    assert not any(d["code"] == "key.actor_unavailable" for d in report["diagnostics"])


def test_explicit_initial_knowledge_grounds_registered_key_availability():
    value = replace_field(structure(), "key_a", "acquisition", known("registered"))
    value = replace_field(value, "sign_m", "actor", known("bob"))
    value["modules"]["initial_trust"]["facts"].append(fact("bob_has_registered_key", "knowledge", {
        "holder": known("bob"), "values": known(["sk"]),
        "when": known("initial"), "acquisition": known("registered")}))
    report = check(value)
    assert not any(d["code"] == "key.availability_unknown" and d["fact_ids"] == ["sign_m", "key_a"]
                   for d in report["diagnostics"])


def test_complete_initial_knower_list_conflicts_with_another_initial_knowledge_fact():
    value = structure()
    extra = fact("know_sk_bob", "knowledge", {
        "holder": known("bob"), "values": known(["sk"]),
        "when": known("initial"), "acquisition": known("initial")})
    value["modules"]["initial_trust"]["facts"].append(extra)
    report = check(value)
    assert any(d["code"] == "key.initial_knower_conflict"
               and d["fact_ids"] == ["know_sk_bob", "key_a"]
               and d["status"] == "conflict" for d in report["diagnostics"])

    incomplete = replace_field(value, "key_a", "knowers_complete", unknown())
    assert not any(d["code"] == "key.initial_knower_conflict" for d in check(incomplete)["diagnostics"])
    later = replace_field(value, "know_sk_bob", "when", known("after_registration"))
    assert not any(d["code"] == "key.initial_knower_conflict" for d in check(later)["diagnostics"])


def test_dangling_and_wrong_kind_references_are_located_without_claiming_entailment():
    value = replace_field(structure(), "sign_m", "key", known("m"))
    value = replace_field(value, "sign_m", "actor", known("nobody"))
    report = check(value)
    assert {d["code"] for d in report["diagnostics"]} >= {"reference.missing", "reference.kind"}
    assert all("path" in d for d in report["diagnostics"])


def test_later_producer_can_supply_input_but_cycles_are_not_accepted():
    value = structure()
    sign = value["modules"]["cryptography"]["facts"][0]
    sign["fields"]["inputs"] = known(["sig"])
    sign["fields"]["outputs"] = known([])
    producer = deepcopy(sign); producer["id"] = "producer"
    producer["fields"].update(primitive=known("hash"), inputs=known(["m"]), outputs=known(["sig"]), key=unknown(status="not_applicable"))
    value["modules"]["cryptography"]["facts"].append(producer)
    report = check(value)
    assert report["input_availability"]["sign_m"] == "available"
    producer["fields"]["inputs"] = known(["sig"])
    report = check(value)
    assert report["input_availability"]["sign_m"] == "unknown"
    assert any(d["code"] == "input.no_grounded_producer" for d in report["diagnostics"])


def test_message_transfer_can_ground_a_receiver_input_but_not_from_the_future():
    value = structure()
    value["modules"]["interaction"]["facts"].append(fact("send_m", "message", {
        "message": known("msg"), "sender": known("alice"), "receiver": known("bob"),
        "contents": known(["m"]), "checks": known([]), "on_success": unknown(status="not_applicable"),
        "on_failure": unknown(status="not_applicable"), "repeat_condition": unknown(), "scope": known("s1")}))
    value["modules"]["cryptography"]["facts"].append(fact("bob_hash", "operation", {
        "primitive": known("hash"), "actor": known("bob"), "inputs": known(["m"]),
        "key": unknown(status="not_applicable"), "outputs": known(["sig"]),
        "binds": unknown(status="not_applicable"), "composition": unknown(status="not_applicable"),
        "scope": known("s1")}))
    first = check(value)
    assert first["schema_version"] == "sylph-tr.layer1-consistency/1.1"
    assert first["input_availability"]["bob_hash"] == "available"

    value["relations"].append({"id": "hash_before_message", "kind": "before", "from_id": "bob_hash",
                               "to_id": "send_m", "source": value["modules"]["interaction"]["facts"][0]["source"]})
    assert check(value)["input_availability"]["bob_hash"] == "unknown"


def test_ungrounded_messages_cannot_circulate_a_value_into_existence():
    value = replace_field(structure(), "know_m", "values", known(["sk"]))
    for identity, sender, receiver in (("alice_to_bob", "alice", "bob"),
                                       ("bob_to_alice", "bob", "alice")):
        value["modules"]["interaction"]["facts"].append(fact(identity, "message", {
            "message": known("msg"), "sender": known(sender), "receiver": known(receiver),
            "contents": known(["m"]), "checks": known([]), "on_success": unknown(status="not_applicable"),
            "on_failure": unknown(status="not_applicable"), "repeat_condition": unknown(), "scope": known("s1")}))
    value = replace_field(value, "sign_m", "actor", known("bob"))
    assert check(value)["input_availability"]["sign_m"] == "unknown"


def test_message_cannot_use_a_transitively_future_producer():
    value = structure()
    intermediate = deepcopy(value["objects"][4]); intermediate["id"] = "x"; intermediate["name"] = "x"
    extra = deepcopy(value["objects"][4]); extra["id"] = "y"; extra["name"] = "y"
    value["objects"].extend([intermediate, extra])
    for identity, actor, source, output in (("make_sig", "alice", "m", "x"),
                                            ("make_y", "alice", "x", "y"),
                                            ("use_y", "bob", "y", "m")):
        value["modules"]["cryptography"]["facts"].append(fact(identity, "operation", {
            "primitive": known("hash"), "actor": known(actor), "inputs": known([source]),
            "key": unknown(status="not_applicable"), "outputs": known([output]),
            "binds": unknown(status="not_applicable"), "composition": unknown(status="not_applicable"),
            "scope": known("s1")}))
    value["modules"]["interaction"]["facts"].append(fact("send_y", "message", {
        "message": known("msg"), "sender": known("alice"), "receiver": known("bob"),
        "contents": known(["y"]), "checks": known([]), "on_success": unknown(status="not_applicable"),
        "on_failure": unknown(status="not_applicable"), "repeat_condition": unknown(), "scope": known("s1")}))
    value["relations"].append({"id": "send_before_produce", "kind": "before", "from_id": "send_y",
                               "to_id": "make_sig", "source": value["modules"]["interaction"]["facts"][0]["source"]})
    assert check(value)["input_availability"]["use_y"] == "unknown"


def test_known_keyless_operation_can_produce_without_an_explicit_key_cell():
    value = structure()
    producer = fact("fresh_sig", "operation", {
        "primitive": known("fresh"), "actor": known("bob"), "inputs": known([]),
        "key": unknown(), "outputs": known(["sig"]), "binds": unknown(status="not_applicable"),
        "composition": unknown(status="not_applicable"), "scope": known("s1")})
    consumer = fact("use_sig", "operation", {
        "primitive": known("hash"), "actor": known("bob"), "inputs": known(["sig"]),
        "key": unknown(status="not_applicable"), "outputs": known(["m"]),
        "binds": unknown(status="not_applicable"), "composition": unknown(status="not_applicable"),
        "scope": known("s1")})
    value["modules"]["cryptography"]["facts"].extend([producer, consumer])
    assert check(value)["input_availability"]["use_sig"] == "available"
    producer["fields"]["primitive"] = known("unknown_algorithm")
    assert check(value)["input_availability"]["use_sig"] == "unknown"


def test_explicit_order_prevents_illegal_future_dependency():
    value = structure()
    sign = value["modules"]["cryptography"]["facts"][0]
    producer = deepcopy(sign); producer["id"] = "producer"
    producer["fields"].update(primitive=known("hash"), inputs=known(["m"]), outputs=known(["sig"]), key=unknown(status="not_applicable"))
    sign["fields"].update(inputs=known(["sig"]), outputs=known([]))
    value["modules"]["cryptography"]["facts"].append(producer)
    value["relations"] = [{"id": "order_1", "kind": "before", "from_id": "sign_m", "to_id": "producer", "source": deepcopy(sign["source"])}]
    report = check(value)
    assert report["input_availability"]["sign_m"] != "available"


def test_signature_and_verification_binding_difference_is_reported():
    value = structure()
    verify = deepcopy(value["modules"]["cryptography"]["facts"][0]); verify["id"] = "verify_m"
    verify["fields"].update(primitive=known("verify_signature"), actor=known("bob"), inputs=known(["sig"]), outputs=known([]), binds=known(["sig"]))
    value["modules"]["cryptography"]["facts"].append(verify)
    value["relations"] = [{"id": "verifies_1", "kind": "verifies", "from_id": "verify_m", "to_id": "sign_m", "source": deepcopy(verify["source"])}]
    assert any(d["code"] == "binding.mismatch" for d in check(value)["diagnostics"])


def test_review_preserves_field_unknown_until_explicit_evidenced_answer():
    normalized = api().validate_structure(structure(), documents())
    reviewed = api().review_structure(normalized, documents(), decisions=[], supplements=[])
    assert any(u["fact_id"] == "key_a" and u["field"] == "trust_basis" for u in reviewed["unresolved_items"])
    with pytest.raises(ValueError, match="answer"):
        api().review_structure(normalized, documents(), decisions=[{"fact_id": "key_a", "field": "trust_basis", "decision": "answer", "value": "registered", "source": {"document_id": "original", "kind": "original_explicit", "spans": []}}], supplements=[])


def test_supplement_is_not_mislabeled_as_original_and_does_not_certify_fidelity():
    normalized = api().validate_structure(structure(), documents())
    supplement = {"id": "answer_1", "kind": "user_supplement", "text": "Bob pins Alice's public key out of band."}
    answer = {"fact_id": "key_a", "field": "trust_basis", "decision": "answer", "value": supplement["text"],
              "source": {"document_id": "answer_1", "kind": "user_supplement", "spans": [{"start": 0, "end": len(supplement["text"]), "quote": supplement["text"]}]}}
    reviewed = api().review_structure(normalized, documents(), decisions=[answer], supplements=[supplement])
    cell = reviewed["structure"]["modules"]["initial_trust"]["facts"][0]["fields"]["trust_basis"]
    assert cell["value"] == supplement["text"]
    assert not any(u["fact_id"] == "key_a" and u["field"] == "trust_basis" for u in reviewed["unresolved_items"])
    assert reviewed["field_sources"]["key_a/trust_basis"]["kind"] == "user_supplement"
    assert not reviewed["semantic_fidelity_passed"]


def test_unknown_shared_object_scope_can_be_answered_with_separate_source():
    value = structure()
    value["objects"][1]["scope"] = unknown("Which session contains Alice?")
    normalized = api().validate_structure(value, documents())
    retained = api().review_structure(normalized, documents(), decisions=[], supplements=[])
    assert any(row["id"] == "alice/scope" for row in retained["unresolved_items"])

    supplement = {"id": "answer_scope", "kind": "user_supplement", "text": "Alice is in session s1."}
    answer = {"fact_id": "alice", "field": "scope", "decision": "answer", "value": "s1",
              "source": {"document_id": "answer_scope", "kind": "user_supplement", "spans": [{
                  "start": 0, "end": len(supplement["text"]), "quote": supplement["text"]}]}}
    reviewed = api().review_structure(normalized, documents(), decisions=[answer], supplements=[supplement])
    assert reviewed["structure"]["objects"][1]["scope"] == known("s1")
    assert reviewed["field_sources"]["alice/scope"]["kind"] == "user_supplement"
    assert not any(row["id"] == "alice/scope" for row in reviewed["unresolved_items"])
    assert retained["review_sha256"] != reviewed["review_sha256"]
    assert reviewed["semantic_fidelity_passed"] is False

    invalid = deepcopy(answer)
    invalid["source"] = deepcopy(value["objects"][1]["source"])
    with pytest.raises(ValueError, match="answer"):
        api().review_structure(normalized, documents(), decisions=[invalid], supplements=[supplement])


def state_example():
    value = structure()
    obj = deepcopy(value["objects"][-1]); obj.update(id="ticket", kind="state", name="ticket")
    value["objects"].append(obj)
    value["modules"]["state_and_threat"]["state_facts"] = [fact("ticket_decl", "state", {
        "state": known("ticket"), "owner": known("bob"), "lifecycle": known("linear"),
        "initial": known(True), "contents": known(["m"]), "initialization": known("at_most_once"), "scope": known("s1")})]
    for identity in ("consume_1", "consume_2"):
        value["modules"]["state_and_threat"]["state_facts"].append(fact(identity, "state_access", {
            "state": known("ticket"), "actor": known("bob"), "access": known("consume"),
            "execution_scope": known("s1"), "branch": known("success"), "repeat_condition": known("once")}))
    value["relations"] = [{"id": "consume_order", "kind": "before", "from_id": "consume_1", "to_id": "consume_2", "source": deepcopy(obj["source"])}]
    return value


def test_linear_state_double_consume_in_explicit_sequence_requires_replenishment():
    report = check(state_example())
    assert any(d["code"] == "state.double_consume" and d["fact_ids"] == ["consume_1", "consume_2", "ticket_decl"] for d in report["diagnostics"])


def test_alternative_branches_are_not_incorrectly_reported_as_double_consume():
    value = replace_field(state_example(), "consume_2", "branch", known("failure"))
    report = check(value)
    assert not any(d["code"] == "state.double_consume" for d in report["diagnostics"])
    assert any(d["code"] == "state.branch_relation_unknown" for d in report["diagnostics"])


def test_cross_role_state_access_needs_policy_review_without_owner_conflict():
    value = state_example()
    value["modules"]["state_and_threat"]["state_facts"] = value["modules"]["state_and_threat"]["state_facts"][:2]
    value["relations"] = []
    value = replace_field(value, "consume_1", "actor", known("alice"))
    report = check(value)
    assert not any(d["code"] == "state.owner_mismatch" for d in report["diagnostics"])
    assert any(d["code"] == "state.access_policy_unknown" and d["fact_ids"] == ["consume_1", "ticket_decl"]
               and d["status"] == "unknown" for d in report["diagnostics"])
    assert report["consistent"] is True


def test_retained_source_hash_detects_changed_document():
    normalized = api().validate_structure(structure(), documents())
    with pytest.raises(ValueError, match="source_version"):
        api().validate_structure(normalized, [{"id": "original", "kind": "original", "text": SOURCE + " Changed."}])


def test_initial_key_knowers_do_not_exclude_a_later_explicit_key_transfer():
    value = replace_field(structure(), "sign_m", "actor", known("bob"))
    value["modules"]["interaction"]["facts"].append(fact("key_transfer", "message", {
        "message": known("msg"), "sender": known("alice"), "receiver": known("bob"), "contents": known(["sk", "m"]),
        "checks": unknown(), "on_success": unknown(), "on_failure": unknown(), "repeat_condition": unknown(), "scope": known("s1")}))
    report = check(value)
    assert not any(d["code"] == "key.actor_unavailable" for d in report["diagnostics"])
    assert any(d["code"] == "key.availability_unknown" for d in report["diagnostics"])


def test_known_key_holder_list_is_not_assumed_exhaustive_without_a_declaration():
    value = replace_field(structure(), "sign_m", "actor", known("bob"))
    value["modules"]["initial_trust"]["facts"][0]["fields"]["knowers_complete"] = unknown()
    report = check(value)
    assert not any(d["code"] == "key.actor_unavailable" for d in report["diagnostics"])


def test_two_operations_must_not_use_a_producer_scheduled_after_its_own_consumer():
    value = structure()
    op = value["modules"]["cryptography"]["facts"][0]
    producer = deepcopy(op); producer["id"] = "producer"
    producer["fields"].update(primitive=known("hash"), inputs=known(["m"]), outputs=known(["sig"]), key=unknown(status="not_applicable"))
    op["fields"].update(inputs=known(["sig"]), outputs=known([]))
    value["modules"]["cryptography"]["facts"].append(producer)
    # Both facts have a cycle in explicit order: no scheduling success allowed.
    value["relations"] = [{"id": "order_a", "kind": "before", "from_id": "sign_m", "to_id": "producer", "source": deepcopy(op["source"])},
                          {"id": "order_b", "kind": "before", "from_id": "producer", "to_id": "sign_m", "source": deepcopy(op["source"])}]
    assert any(d["code"] == "order.cycle" for d in check(value)["diagnostics"])


def test_unmapped_algorithm_name_is_not_mechanically_a_key_use_conflict():
    report = check(replace_field(structure(), "sign_m", "primitive", known("RSA-PSS")))
    assert not any(d["code"] == "key.use_mismatch" for d in report["diagnostics"])
    assert any(d["code"] == "key.use_requires_review" for d in report["diagnostics"])
