from copy import deepcopy
import json
from pathlib import Path

import pytest
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_layer1_outline import payload, proposal, response
from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
from sylph_tr.requirements.layer2_outcome import (
    RequirementInformationNeeded, require_consistent_input, response_contract,
    validate_information_result, information_schema,
)
from sylph_tr.generation.planning.semantic_action_plan import semantic_action_plan_contract, validate_requirement_environment
from sylph_tr.runtime.providers.structured_plan_transport import requires_structured_plan, compile_structured_plan_schema, validate_structured_plan_response, StructuredPlanResponseError


ROOT = Path(__file__).resolve().parents[2]


def test_versioned_information_contract_matches_the_current_relation_capability():
    contract = json.loads((ROOT / "docs/contracts/layer2-information-result-1.1.schema.json")
                          .read_text(encoding="utf8"))
    historical = json.loads((ROOT / "docs/contracts/layer2-information-result-1.0.schema.json")
                            .read_text(encoding="utf8"))
    assert contract == information_schema()
    old_kinds = historical["properties"]["items"]["items"]["properties"]["target"]["properties"]["kind"]["enum"]
    assert "relation" not in old_kinds


def test_adding_clarification_must_not_downgrade_lossless_plan_transport():
    schema = response_contract(semantic_action_plan_contract(validate_requirement_environment(base_environment())))
    assert requires_structured_plan(schema), "clarification union lost the required plan transport policy"
    wire = compile_structured_plan_schema(schema)
    assert validate_structured_plan_response(schema, wire, {"result": base_plan()}) == base_plan()
    invalid = base_plan(); invalid["accepted"] = True
    with pytest.raises(StructuredPlanResponseError):
        validate_structured_plan_response(schema, wire, {"result": invalid})


def test_information_request_cannot_name_nonexistent_review_fields():
    draft = build_outline(payload(), proposal())
    bundle = resolve_outline(draft, response(draft))["generation_input"]["layer1_output"]
    with pytest.raises(ValueError, match="outside"):
        validate_information_result({"status": "needs_clarification", "items": [
            {"target": {"kind": "field", "id": "key_a", "field": "hidden_property"}, "reason": "invented"}]}, bundle)


def test_unsupported_source_statement_stops_before_layer2_generation():
    candidate = proposal()
    candidate["structure"]["statements"][0]["status"] = "unsupported"
    candidate["structure"]["statements"][0]["note"] = "The required time computation has no supported operation."
    draft = build_outline(payload(), candidate)
    bundle = resolve_outline(draft, response(draft))["generation_input"]["layer1_output"]
    with pytest.raises(RequirementInformationNeeded) as caught:
        require_consistent_input(bundle)
    assert caught.value.status == "unsupported"
    assert any(item["target"] == {"kind": "statement", "id": "statement_1", "field": None}
               and item["source"] == bundle["structure"]["statements"][0]["source"]
               for item in caught.value.items)


def test_relation_conflict_is_located_at_its_own_review_target():
    candidate = proposal()
    relation = {"id": "rel_conflict", "kind": "conflicts_with", "from_id": "sign_m",
                "to_id": "key_a", "source": deepcopy(candidate["structure"]["statements"][0]["source"])}
    candidate["structure"]["relations"].append(relation)
    draft = build_outline(payload(), candidate)
    bundle = resolve_outline(draft, response(draft))["generation_input"]["layer1_output"]
    target = {"kind": "relation", "id": "rel_conflict", "field": None}

    located = validate_information_result({"status": "needs_clarification", "items": [
        {"target": target, "reason": "This declared conflict needs source review."}]}, bundle)
    assert located[0]["source"] == relation["source"]
    for invalid in ({"kind": "relation", "id": "missing_relation", "field": None},
                    {"kind": "relation", "id": "rel_conflict", "field": "when"}):
        with pytest.raises(ValueError, match="outside reviewed requirements"):
            validate_information_result({"status": "needs_clarification", "items": [
                {"target": invalid, "reason": "Invented relation target."}]}, bundle)
    with pytest.raises(RequirementInformationNeeded) as caught:
        require_consistent_input(bundle)
    assert any(item["target"] == target and item["source"] == relation["source"]
               for item in caught.value.items)
