"""A risk warning must not become a proved security goal or complete check."""
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "tests/fixtures/rfc_v26_totp_source_attribution_candidate_v1"
FIXTURE = ROOT / "tests/fixtures/rfc_v27_totp_delay_window_candidate_v1"


def build(base=BASE):
    from tools.evaluation.prepare_rfc_v27_totp_delay_window_candidate import build_candidate

    return build_candidate(base)


def test_delay_warning_is_not_a_security_goal_and_window_inputs_remain_unresolved():
    old = json.loads((BASE / "proposal.json").read_text(encoding="utf8"))
    request, revised, draft, report = build()
    facts = {row["id"]: row for row in revised["structure"]["modules"]["goals"]["security_facts"]}
    check = next(row for row in revised["structure"]["modules"]["interaction"]["facts"]
                 if row["id"] == "fact_local_check_delay_window")
    warning = next(row for row in revised["structure"]["statements"] if row["id"] == "stmt_023")

    assert "fact_security_delay_window" in {row["id"] for row in old["structure"]["modules"]["goals"]["security_facts"]}
    assert "fact_security_delay_window" not in facts
    assert check["fields"]["inputs"]["status"] == "unsupported"
    assert check["fields"]["inputs"]["cause"] == "representation_unsupported"
    assert warning["status"] == "unresolved"
    assert warning["fact_ids"] == ["fact_threat_delay_window"]
    assert request["natural_language"] == json.loads((BASE / "request.json").read_text(encoding="utf8"))["natural_language"]
    assert report["proposal_sha256"] == canonical_sha256(revised)
    assert report["draft_sha256"] == draft["draft_sha256"]
    assert report["correct_layer1_label_issued"] is False
    assert report["runtime_admission_granted"] is False
    assert draft["consistency"]["consistent"] is True
    assert any(row["code"] == "coverage.unresolved" and row["fact_ids"] == ["stmt_023"]
               for row in draft["consistency"]["diagnostics"])


def test_revision_rejects_modified_frozen_parent(tmp_path):
    for path in BASE.glob("*.json"):
        (tmp_path / path.name).write_bytes(path.read_bytes())
    proposal_path = tmp_path / "proposal.json"
    proposal = json.loads(proposal_path.read_text(encoding="utf8"))
    proposal["structure"]["statements"][0]["note"] += " changed"
    proposal_path.write_text(json.dumps(proposal), encoding="utf8")
    with pytest.raises(ValueError, match="frozen v6 candidate changed"):
        build(tmp_path)


def test_versioned_candidate_rebuilds_exactly_without_replacing_old_review():
    for name, value in zip(("request.json", "proposal.json", "draft.json", "report.json"), build()):
        assert value == json.loads((FIXTURE / name).read_text(encoding="utf8"))
    assert (BASE / "proposal.json").is_file()
