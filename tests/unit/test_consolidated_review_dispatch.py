from types import SimpleNamespace
from unittest.mock import patch

import pytest

from sylph_tr.runtime.api import runtime_clarification as current


def test_explicit_semantic_review_uses_preserved_review_engine():
    request = {"intent": "extract_protocol_requirements", "outline_format": "semantic_plan_review"}
    with patch("sylph_tr.runtime.api.runtime_structured_review.prepare_requirement_clarification", return_value={"review": True}) as handler:
        assert current.prepare_requirement_clarification(SimpleNamespace(), request) == {"review": True}
        assert handler.call_args.args[1] == {"intent": "extract_protocol_requirements"}
    assert request["outline_format"] == "semantic_plan_review"


def test_saved_semantic_review_routes_by_record_version():
    store = SimpleNamespace(load_clarification=lambda identity, stage: {"review_version": "preserved"})
    runtime = SimpleNamespace(_contract_store=store)
    with patch("sylph_tr.runtime.api.runtime_structured_review.get_requirement_clarification", return_value={"review": True}):
        assert current.get_requirement_clarification(runtime, "record") == {"review": True}


def test_explicit_semantic_review_refuses_a_six_section_proposal():
    from sylph_tr.requirements.requirement_outline import build_outline
    from unit.test_structured_requirement_review import review_request
    with pytest.raises(ValueError, match='versioned semantic proposal'):
        build_outline(review_request(), {'sections': {}})
