"""Regression checks for reuse of the existing windowed index."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.encoding_compatibility import encoding_contract_matches


@pytest.fixture
def contracts():
    path = Path(__file__).resolve().parents[1] / "fixtures/rag/encoding-contract-guard-upgrade.json"
    return json.loads(path.read_text(encoding="utf-8"))


def test_reviewed_upgrade_and_identical_contracts_are_accepted(contracts):
    indexed, runtime = contracts["indexed"], contracts["runtime"]
    assert encoding_contract_matches(indexed, indexed)
    assert encoding_contract_matches(runtime, runtime)
    assert encoding_contract_matches(indexed, runtime)
    assert not encoding_contract_matches(runtime, indexed)


@pytest.mark.parametrize("field", ["model_file_sha256", "pooling", "query_implementation_sha256", "build_implementation_sha256", "dependencies", "tokenizer_sha256"])
def test_unreviewed_changes_remain_rejected_even_when_rehashed(contracts, field):
    indexed, changed = contracts["indexed"], deepcopy(contracts["runtime"])
    if isinstance(changed[field], dict):
        changed[field][next(iter(changed[field]))] = "different"
    else:
        changed[field] = "different"
    changed["contract_sha256"] = canonical_sha256({k: v for k, v in changed.items() if k != "contract_sha256"})
    assert not encoding_contract_matches(indexed, changed)


def test_recorded_digest_cannot_hide_changed_content(contracts):
    changed = deepcopy(contracts["runtime"])
    changed["overlap_tokens"] += 1
    assert not encoding_contract_matches(contracts["indexed"], changed)
    assert not encoding_contract_matches(changed, changed)
