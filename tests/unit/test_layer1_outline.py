from copy import deepcopy
import pytest

from layer1_cases import SOURCE, evidence, structure
from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline, outline_schema, SECTIONS


def payload(**extra):
    return {"intent": "extract_protocol_requirements", "natural_language": SOURCE,
            "protocol_id": "SignedChallenge", "task_mode": "synthesize_new", "provider": "codex_app_cli",
            "confirm_model_calls": True, **extra}


def proposal():
    return {"sections": {key: {"text": SOURCE if key == "cryptography" else "", "quotes": [SOURCE] if key == "cryptography" else [],
                              "question": "" if key == "cryptography" else "Please specify this requirement."} for key in SECTIONS},
            "structure": structure()}


def response(draft):
    return {"draft_sha256": draft["draft_sha256"], "confirmed": True,
            "sections": {key: {"text": row["text"], "retain_unknown": bool(row["question"])} for key, row in draft["sections"].items()},
            "structure_review": {"decisions": [], "supplements": []}}


def test_default_extraction_schema_requests_structured_facts():
    assert "structure" in outline_schema()["required"]
    assert "structure" not in outline_schema(legacy=True)["required"]


def test_v21_outline_requires_its_selected_structure_version():
    request = payload(outline_format="structured_v2_1")
    with pytest.raises(ValueError, match="outline.structure_version"):
        build_outline(request, proposal())
    candidate = proposal()
    candidate["structure"]["schema_version"] = "sylph-tr.layer1-structure/1.1"
    assert build_outline(request, candidate)["structure"]["schema_version"] == candidate["structure"]["schema_version"]


def test_structured_confirmation_builds_source_bound_handoff_with_full_modules():
    draft = build_outline(payload(), proposal())
    result = resolve_outline(draft, response(draft))
    bundle = result["generation_input"]["layer1_output"]
    assert bundle["schema_version"] == "sylph-tr.layer1-requirement-bundle/1.0"
    assert bundle["binding"]["protocol_id"] == "SignedChallenge"
    assert bundle["binding"]["task_mode"] == "synthesize_new"
    assert bundle["binding"]["draft_sha256"] == draft["draft_sha256"]
    assert bundle["structure"]["objects"][0]["id"] == "s1"
    assert set(bundle["sections"]) == set(SECTIONS)
    assert any(u["id"] == "key_a/trust_basis" for u in bundle["unresolved_items"])
    assert bundle["coverage"]["semantic_coverage_certified"] is False
    assert bundle["content_sha256"]
    assert result["generation_input"]["natural_language"].startswith(SOURCE)


def test_new_handoff_binds_retained_section_question_and_reads_legacy_pair():
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.layer1_bundle import validate_handoff

    draft = build_outline(payload(), proposal())
    bundle = resolve_outline(draft, response(draft))["generation_input"]["layer1_output"]
    assert bundle["sections"]["participants"]["proposed_question"] == draft["sections"]["participants"]["question"]

    changed = deepcopy(bundle)
    next(item for item in changed["unresolved_items"] if item["id"] == "section/participants")["question"] = "No question remains."
    changed["content_sha256"] = canonical_sha256({key: value for key, value in changed.items() if key != "content_sha256"})
    with pytest.raises(ValueError, match="derived"):
        validate_handoff(changed)

    legacy = deepcopy(bundle)
    for section in legacy["sections"].values():
        del section["proposed_question"]
    legacy["content_sha256"] = canonical_sha256({key: value for key, value in legacy.items() if key != "content_sha256"})
    assert validate_handoff(legacy) == legacy


def test_relation_coverage_only_names_the_statement_whose_source_supports_it():
    request = proposal()
    request["structure"]["statements"] = [
        {"id": "signing_statement", "source": evidence("Alice signs m with sk_A producing sig."),
         "fact_ids": ["sign_m", "key_a"], "status": "mapped", "note": ""},
        {"id": "ownership_statement", "source": evidence("Alice owns signing key sk_A."),
         "fact_ids": ["key_a"], "status": "mapped", "note": ""},
    ]
    request["structure"]["relations"] = [
        {"id": "signing_key_dependency", "kind": "depends_on",
         "from_id": "sign_m", "to_id": "key_a",
         "source": evidence("Alice signs m with sk_A producing sig.")},
    ]
    draft = build_outline(payload(), request)
    bundle = resolve_outline(draft, response(draft))["generation_input"]["layer1_output"]
    coverage = {row["statement_id"]: row["relation_ids"] for row in bundle["coverage"]["statements"]}
    assert coverage["signing_statement"] == ["signing_key_dependency"]
    assert coverage["ownership_statement"] == []


def test_rehashed_handoff_cannot_attribute_a_relation_to_another_source_sentence():
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.layer1_bundle import validate_handoff

    request = proposal()
    request["structure"]["statements"] = [
        {"id": "signing_statement", "source": evidence("Alice signs m with sk_A producing sig."),
         "fact_ids": ["sign_m", "key_a"], "status": "mapped", "note": ""},
        {"id": "ownership_statement", "source": evidence("Alice owns signing key sk_A."),
         "fact_ids": ["key_a"], "status": "mapped", "note": ""},
    ]
    request["structure"]["relations"] = [
        {"id": "signing_key_dependency", "kind": "depends_on",
         "from_id": "sign_m", "to_id": "key_a",
         "source": evidence("Alice signs m with sk_A producing sig.")},
    ]
    draft = build_outline(payload(), request)
    bundle = resolve_outline(draft, response(draft))["generation_input"]["layer1_output"]
    next(row for row in bundle["coverage"]["statements"]
         if row["statement_id"] == "ownership_statement")["relation_ids"] = ["signing_key_dependency"]
    bundle["content_sha256"] = canonical_sha256({key: value for key, value in bundle.items()
                                                  if key != "content_sha256"})
    with pytest.raises(ValueError, match="coverage"):
        validate_handoff(bundle)


@pytest.mark.parametrize("change", ["claim_semantic_certificate", "erase_unclassified_source"])
def test_rehashed_handoff_cannot_promote_or_erase_source_coverage(change):
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.layer1_bundle import validate_handoff

    request = proposal()
    request["structure"]["statements"][0]["source"] = evidence("Alice signs m with sk_A producing sig.")
    draft = build_outline(payload(), request)
    bundle = resolve_outline(draft, response(draft))["generation_input"]["layer1_output"]
    assert bundle["coverage"]["unclassified_spans"]
    if change == "claim_semantic_certificate":
        bundle["coverage"]["semantic_coverage_certified"] = True
    else:
        bundle["coverage"]["unclassified_spans"] = []
    bundle["content_sha256"] = canonical_sha256({key: value for key, value in bundle.items()
                                                  if key != "content_sha256"})
    with pytest.raises(ValueError, match="coverage"):
        validate_handoff(bundle)


@pytest.mark.parametrize("change", ["erase_fact_link", "promote_source_status"])
def test_rehashed_handoff_cannot_change_statement_coverage_status_or_facts(change):
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.layer1_bundle import validate_handoff

    draft = build_outline(payload(), proposal())
    bundle = resolve_outline(draft, response(draft))["generation_input"]["layer1_output"]
    statement = bundle["coverage"]["statements"][0]
    if change == "erase_fact_link":
        statement["fact_ids"] = []
    else:
        statement["source_status"] = "unmapped"
    bundle["content_sha256"] = canonical_sha256({key: value for key, value in bundle.items()
                                                  if key != "content_sha256"})
    with pytest.raises(ValueError, match="coverage"):
        validate_handoff(bundle)


def test_punctuation_edits_cannot_discharge_section_question():
    draft = build_outline(payload(outline_format="legacy_v1"), {"sections": proposal()["sections"]})
    draft_proposal = {"sections": proposal()["sections"]}
    draft_proposal["sections"]["cryptography"]["question"] = "What key is trusted?"
    draft = build_outline(payload(outline_format="legacy_v1"), draft_proposal)
    body = response(draft); body.pop("structure_review")
    body["sections"]["cryptography"] = {"text": SOURCE + "!", "retain_unknown": False}
    result = resolve_outline(draft, body)
    assert result["reviewed_sections"]["cryptography"]["retain_unknown"] is True


def test_review_changes_handoff_digest_even_when_summary_is_unchanged():
    draft = build_outline(payload(), proposal())
    first = resolve_outline(draft, response(draft))
    revised = response(draft)
    revised["structure_review"]["decisions"] = [{"fact_id": "sign_m", "field": "inputs", "decision": "confirm"}]
    second = resolve_outline(draft, revised)
    assert first["generation_input"]["layer1_output"]["content_sha256"] != second["generation_input"]["layer1_output"]["content_sha256"]


def test_answered_object_scope_reaches_full_second_layer_input_and_changes_binding():
    from sylph_tr.requirements.layer2_input import build_layer2_input, validate_layer2_input
    request = proposal()
    request["structure"]["objects"][1]["scope"] = {
        "status": "not_stated", "value": None, "question": "Which session contains Alice?"}
    draft = build_outline(payload(), request)
    retained = resolve_outline(draft, response(draft))["generation_input"]["layer1_output"]
    reply = response(draft)
    supplement = {"id": "answer_scope", "kind": "user_supplement", "text": "Alice is in session s1."}
    reply["structure_review"]["supplements"] = [supplement]
    reply["structure_review"]["decisions"] = [{"fact_id": "alice", "field": "scope", "decision": "answer",
        "value": "s1", "source": {"document_id": "answer_scope", "kind": "user_supplement",
            "spans": [{"start": 0, "end": len(supplement["text"]), "quote": supplement["text"]}]}}]
    resolved = resolve_outline(draft, reply)["generation_input"]["layer1_output"]
    packet = build_layer2_input(resolved, operation_contract={}, retrieval_context={})
    assert packet["layer1_output"]["structure"]["objects"][1]["scope"]["value"] == "s1"
    assert packet["layer1_output"]["field_sources"]["alice/scope"]["kind"] == "user_supplement"
    assert all(item["id"] != "alice/scope" for item in packet["layer1_output"]["unresolved_items"])
    assert validate_layer2_input(packet) == resolved
    assert retained["content_sha256"] != resolved["content_sha256"]


@pytest.mark.parametrize("change", ["quote_position", "unknown_target"])
def test_object_scope_supplement_provenance_is_checked_after_offline_rehash(change):
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.layer1_bundle import validate_handoff
    request = proposal()
    request["structure"]["objects"][1]["scope"] = {
        "status": "not_stated", "value": None, "question": "Which session contains Alice?"}
    draft = build_outline(payload(), request)
    reply = response(draft)
    text = "Alice is in session s1."
    reply["structure_review"]["supplements"] = [{"id": "answer_scope", "kind": "user_supplement", "text": text}]
    reply["structure_review"]["decisions"] = [{"fact_id": "alice", "field": "scope", "decision": "answer",
        "value": "s1", "source": {"document_id": "answer_scope", "kind": "user_supplement",
            "spans": [{"start": 0, "end": len(text), "quote": text}]}}]
    bundle = resolve_outline(draft, reply)["generation_input"]["layer1_output"]
    if change == "quote_position":
        bundle["field_sources"]["alice/scope"]["spans"][0]["start"] = 1
    else:
        bundle["field_sources"]["missing/scope"] = bundle["field_sources"].pop("alice/scope")
    bundle["content_sha256"] = canonical_sha256({key: value for key, value in bundle.items() if key != "content_sha256"})
    with pytest.raises(ValueError, match="source|field_sources"):
        validate_handoff(bundle)


def test_structure_cannot_be_replaced_in_confirmation():
    draft = build_outline(payload(), proposal())
    body = response(draft); body["structure_review"]["structure"] = structure()
    with pytest.raises(ValueError): resolve_outline(draft, body)


def frozen_review_input():
    from sylph_tr.hashing import text_sha256
    from sylph_tr.requirements.protocol_document_contract import DOCUMENT_CONTRACT_VERSION
    from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
    from unit.test_semantic_action_plan import base_environment, base_plan
    env = dict(validate_requirement_environment(base_environment()).normalized)
    plan = base_plan()
    contract = {"schema_version": DOCUMENT_CONTRACT_VERSION, "protocol_id": "SignedChallenge", "task_mode": "model_existing",
        "source": {"id": "test-source", "revision": "1", "sha256": text_sha256(SOURCE)},
        "obligations": [{"id": name, "category": "cryptographic_structure", "source_spans": [{"start": 0, "end": len(SOURCE), "quote": SOURCE}],
            "target": {"artifact": name, "pointer": ""}, "expected": deepcopy(value)}
            for name, value in (("requirement_environment", env), ("semantic_action_plan", plan))],
        "holes": [], "ambiguities": [], "unsupported_requirements": [], "assumptions": []}
    return payload(task_mode="model_existing", requirement_environment=env, fixed_semantic_action_plan=plan, document_contract=contract)


def test_frozen_review_keeps_original_source_and_pinned_artifacts():
    request = frozen_review_input()
    draft = build_outline(request, proposal())
    result = resolve_outline(draft, response(draft))
    for name in ("natural_language", "requirement_environment", "fixed_semantic_action_plan", "document_contract"):
        assert result["generation_input"][name] == request[name]
    assert result["generation_input"]["layer1_output"]["binding"]["task_mode"] == "model_existing"
    assert result["generation_input"]["layer1_output"]["binding"]["source_sha256"] == request["document_contract"]["source"]["sha256"]
    changed = response(draft)
    changed["structure_review"]["decisions"] = [{"fact_id": "sign_m", "field": "inputs", "decision": "confirm"}]
    revised = resolve_outline(draft, changed)
    assert revised["generation_input"]["natural_language"] == request["natural_language"]
    assert revised["generation_input"]["layer1_output"]["content_sha256"] != result["generation_input"]["layer1_output"]["content_sha256"]


@pytest.mark.parametrize("change", ["missing_contract", "changed_plan", "design_mode", "changed_source", "changed_protocol"])
def test_frozen_review_cannot_change_source_or_frozen_roots(change):
    request = frozen_review_input()
    if change == "missing_contract": request.pop("document_contract")
    elif change == "changed_plan": request["fixed_semantic_action_plan"]["steps"][0]["operations"].pop()
    elif change == "design_mode": request["task_mode"] = "synthesize_new"
    elif change == "changed_source": request["natural_language"] += " Extra requirement."
    else: request["protocol_id"] = "Other"
    with pytest.raises(ValueError): build_outline(request, proposal())


def test_section_source_locations_survive_handoff_without_attributing_edits_to_original():
    from sylph_tr.requirements.layer2_input import build_layer2_input, validate_layer2_input
    draft = build_outline(payload(), proposal())
    reply = response(draft)
    reply['sections']['cryptography']['text'] = 'User-edited summary; the original facts still need review.'
    bundle = resolve_outline(draft, reply)['generation_input']['layer1_output']
    section = bundle['sections']['cryptography']
    assert section.get('proposed_source_spans') == [{'start':0,'end':len(SOURCE),'quote':SOURCE}], 'handoff dropped section provenance'
    assert section['proposed_text'] == SOURCE
    assert section['text'] != SOURCE and section['origin'] == 'user_supplement'
    packet = build_layer2_input(bundle,operation_contract={},retrieval_context={})
    assert packet['layer1_output']['sections']['cryptography'] == section
    assert validate_layer2_input(packet) == bundle


def test_section_provenance_is_checked_even_after_offline_rehash():
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.layer1_bundle import validate_handoff
    draft = build_outline(payload(), proposal())
    bundle = resolve_outline(draft, response(draft))['generation_input']['layer1_output']
    row = bundle['sections']['cryptography']
    row['proposed_text'] = SOURCE
    row['proposed_source_spans'] = [{'start':1,'end':len(SOURCE),'quote':SOURCE}]
    bundle['content_sha256'] = canonical_sha256({k:v for k,v in bundle.items() if k!='content_sha256'})
    with pytest.raises(ValueError,match='source'):
        validate_handoff(bundle)


@pytest.mark.parametrize('bad_section', ['summary only', {}, {'text':3,'retain_unknown':True,'origin':'confirmed_proposal'},
    {'text':'','retain_unknown':0,'origin':'confirmed_proposal'}, {'text':'','retain_unknown':True,'origin':'verified'}])
def test_public_handoff_requires_typed_reviewed_sections(bad_section):
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.layer1_bundle import validate_handoff
    draft = build_outline(payload(), proposal())
    bundle = resolve_outline(draft,response(draft))['generation_input']['layer1_output']
    bundle['sections']['participants'] = bad_section
    bundle['content_sha256'] = canonical_sha256({k:v for k,v in bundle.items() if k!='content_sha256'})
    with pytest.raises(ValueError,match='section'):
        validate_handoff(bundle)
