"""A rehashed Layer 1 packet still needs a valid host handoff contract."""

from copy import deepcopy

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import validate_handoff
from sylph_tr.requirements.layer2_input import validate_layer2_input
from unit.test_layer2_training import sample


def test_rehashed_handoff_missing_review_revision_is_rejected():
    bundle = validate_layer2_input(sample()["input"])
    changed = deepcopy(bundle)
    changed["binding"].pop("review_revision")
    changed["content_sha256"] = canonical_sha256({k: v for k, v in changed.items() if k != "content_sha256"})
    with pytest.raises(ValueError, match="binding"):
        validate_handoff(changed)


@pytest.mark.parametrize("field,value", [
    ("task_mode", "design_new"),
    ("protocol_id", "not a valid id"),
    ("review_revision", True),
    ("review_revision", 0),
    ("review_sha256", "0" * 63),
])
def test_rehashed_handoff_rejects_invalid_identity_fields(field, value):
    bundle = validate_layer2_input(sample()["input"])
    changed = deepcopy(bundle)
    changed["binding"][field] = value
    changed["content_sha256"] = canonical_sha256({k: v for k, v in changed.items() if k != "content_sha256"})
    with pytest.raises(ValueError):
        validate_handoff(changed)


def test_review_revision_can_advance_without_claiming_fidelity():
    bundle = validate_layer2_input(sample()["input"])
    changed = deepcopy(bundle)
    changed["binding"]["review_revision"] = 2
    changed["content_sha256"] = canonical_sha256({k: v for k, v in changed.items() if k != "content_sha256"})
    assert validate_handoff(changed)["binding"]["review_revision"] == 2
    assert changed["authority"] == "reviewed_requirements_not_fidelity_or_security_certificate"


@pytest.mark.parametrize("forgery", ["consistency", "unresolved_items"])
def test_rehashed_derived_review_ledgers_cannot_override_six_module_facts(forgery):
    bundle = validate_layer2_input(sample()["input"])
    changed = deepcopy(bundle)
    if forgery == "consistency":
        changed["consistency"]["diagnostics"] = []
        changed["consistency"]["status"] = "no_structural_conflict_found"
    else:
        changed["unresolved_items"] = []
    changed["content_sha256"] = canonical_sha256({k: v for k, v in changed.items() if k != "content_sha256"})
    with pytest.raises(ValueError, match="derived"):
        validate_handoff(changed)
