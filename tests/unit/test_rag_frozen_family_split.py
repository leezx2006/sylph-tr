"""Query holdouts must be fixed by source family before independent labeling."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.frozen_family_split import build_frozen_family_split_spec


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "output" / "rag-build-implementation-20260928"
PACKET = OUT / "independent-review-packet-candidate-53-20260929/review-packet.json"
LEDGER = ROOT / "knowledge_base/rag_sources/source_ledger_candidate-53.json"
PRIOR = OUT / "evaluation/development-comparison-candidate-53-132.json"
PLAN = {"schema_version": "sylph-tr.rag-family-split-plan/1.0",
        "status": "prelabel_policy",
        "family_to_split": {"generic-tamarin": "development", "hotp": "development",
                            "tls13": "development", "jws": "confirmation",
                            "totp": "confirmation", "oauth-dpop": "ood"},
        "rationale": "Group all query variants from one pinned source family in one split."}


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_frozen_split_binds_all_queries_without_machine_label_leakage():
    packet, ledger = _load(PACKET), _load(LEDGER)
    prior = _load(PRIOR)
    spec = build_frozen_family_split_spec(packet, ledger, PLAN, prior)
    assert spec["status"] == "frozen_without_gold"
    assert spec["evaluation_scope"] == "retrospective_grouping_not_formal_confirmation"
    assert spec["prior_exposure"]["all_queries_previously_scored"] is True
    assert spec["prior_exposure"]["comparison_sha256"] == canonical_sha256(prior)
    assert spec["packet_sha256"] == canonical_sha256(packet)
    assert spec["source_ledger_sha256"] == canonical_sha256(ledger)
    assert spec["query_count"] == 132
    assert spec["split_counts"] == {"development": 63, "confirmation": 36, "ood": 33}
    assert len({row["query_id"] for row in spec["queries"]}) == 132
    assert not any("answer" in key or "evidence" in key
                   for row in spec["queries"] for key in row)
    families = {}
    for row in spec["queries"]:
        families.setdefault(row["source_family"], set()).add(row["split"])
    assert all(len(splits) == 1 for splits in families.values())
    assert set(families) == set(PLAN["family_to_split"])


def test_frozen_split_rejects_missing_family_policy():
    plan = deepcopy(PLAN)
    del plan["family_to_split"]["totp"]
    with pytest.raises(ValueError, match="family split plan"):
        build_frozen_family_split_spec(_load(PACKET), _load(LEDGER), plan, _load(PRIOR))


def test_frozen_split_rejects_stale_ledger_and_unknown_passage():
    packet, ledger = _load(PACKET), _load(LEDGER)
    changed = deepcopy(ledger)
    changed["sources"][0]["revision"] = "changed"
    with pytest.raises(ValueError, match="source ledger"):
        build_frozen_family_split_spec(packet, changed, PLAN, _load(PRIOR))
    changed_packet = deepcopy(packet)
    changed_packet["queries"][0]["source_passage_id"] = "unknown"
    with pytest.raises(ValueError, match="query source passage"):
        build_frozen_family_split_spec(changed_packet, ledger, PLAN, _load(PRIOR))


def test_frozen_split_rejects_pending_review_packet_masquerading_as_gold():
    packet = deepcopy(_load(PACKET))
    packet["authority"] = "independently_reviewed_gold"
    with pytest.raises(ValueError, match="pending review packet"):
        build_frozen_family_split_spec(packet, _load(LEDGER), PLAN, _load(PRIOR))


def test_frozen_split_refuses_to_hide_prior_query_exposure():
    prior = deepcopy(_load(PRIOR))
    prior["queries"].pop()
    with pytest.raises(ValueError, match="prior comparison"):
        build_frozen_family_split_spec(_load(PACKET), _load(LEDGER), PLAN, prior)
