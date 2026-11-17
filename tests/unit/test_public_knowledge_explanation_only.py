"""Operator-free explanations are valid advice, never executable instructions."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.search.signature_operator_search import (
    SIGNATURE_TYPED_CONTRACT_VERSION, signature_atomic_operator_catalog,
)
from sylph_tr.rag.public_knowledge import knowledge_eligibility

ROOT = Path(__file__).resolve().parents[2]


def explanations():
    cards = json.loads((ROOT/"knowledge_base/rag_cards/development/candidate-53.json").read_text(encoding="utf-8"))["documents"]
    by_id = {c["document_id"]:c for c in cards}
    return [by_id[name] for name in (
        "knowledge-tamarin-restriction-trace-filter",
        "knowledge-tamarin-only-once-rule-restriction",
        "knowledge-tamarin-sources-lemma-precomputation")]


def check(card, phase="initial"):
    ops = signature_atomic_operator_catalog(version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]
    return knowledge_eligibility(card,None,phase=phase,operator_ids=[o["operator_id"] for o in ops])


@pytest.mark.parametrize("index",[0,1,2])
@pytest.mark.parametrize("phase",["initial","retry","repair"])
def test_actual_operator_free_explanation_is_excluded_by_use_without_schema_failure(index,phase):
    result = check(explanations()[index],phase)
    assert result["status"] == "excluded" and result["reason"] == "use_not_permitted"


@pytest.mark.parametrize("uses",[["generation"],["repair"],["generation","explanation"],["repair","explanation"]])
def test_generation_or_repair_advice_still_requires_host_operator_references(uses):
    card = deepcopy(explanations()[0])
    card["knowledge"]["allowed_uses"] = uses
    with pytest.raises(ValueError,match="operator"):
        check(card)


@pytest.mark.parametrize("ops",[None,["nonexistent_operator"],[17]])
def test_explanation_does_not_bypass_validation_of_nonempty_operator_references(ops):
    card = deepcopy(explanations()[0])
    card["knowledge"]["operator_ids"] = ops
    with pytest.raises(ValueError,match="operator"):
        check(card)


def test_synthetic_reviewed_release_can_preserve_explanations_without_fabricated_operators():
    from unit.test_knowledge_claim_review import release_v2
    from sylph_tr.rag.knowledge_claim_review import claim_review_template
    from sylph_tr.rag.knowledge_release import validate_reviewed_public_release
    release = release_v2()
    for card in deepcopy(explanations()):
        card["knowledge"]["provenance"]["interpretation_status"] = "independently_reviewed"
        release["documents"].append(card)
        release["manifest"]["documents"].append({"document_id":card["document_id"],"kind":"protocol_unit",
            "family_ids":[card["family_id"]],"source_ids":card["source_ids"],
            "content_sha256":canonical_sha256(card),"derived_from":[]})
        release["reviews"].append({"document_id":card["document_id"],"content_sha256":canonical_sha256(card),
            "source_ids":card["source_ids"],"author_id":"synthetic-explanation-author",
            "reviewer_id":"synthetic-explanation-reviewer","source_fidelity":"accepted",
            "modeling_applicability":"accepted","review_notes":"Synthetic contract test only; no actual human review."})
        review = claim_review_template(card)
        review["reviewer_id"] = "synthetic-explanation-reviewer"
        for claim in review["claims"]:
            claim.update(decision="accepted",evidence_type="source_direct",support_source_ids=[card["source_ids"][0]],
                review_notes="Synthetic contract test only; does not certify semantic truth.")
        release["claim_reviews"].append(review)
    release["release_sha256"] = canonical_sha256({k:v for k,v in release.items() if k!="release_sha256"})
    checked = validate_reviewed_public_release(release,expected_release_sha256=release["release_sha256"])
    nonexecutable = [c for c in checked.documents if c["knowledge"]["allowed_uses"] == ["explanation"]]
    assert [c["document_id"] for c in nonexecutable] == [
        "knowledge-tamarin-restriction-trace-filter",
        "knowledge-tamarin-only-once-rule-restriction",
        "knowledge-tamarin-sources-lemma-precomputation"]
    assert all(c["knowledge"]["operator_ids"]==[] for c in nonexecutable)

