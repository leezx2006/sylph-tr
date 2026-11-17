"""Source-backed TOTP coverage additions must not choose a deployment branch."""
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/evaluation/prepare_rfc_v28_totp_coverage_candidate.py"
BASE = ROOT / "tests/fixtures/rfc_v27_totp_delay_window_candidate_v1"
FIXTURE = ROOT / "tests/fixtures/rfc_v28_totp_coverage_candidate_v1"


def build(base=BASE):
    assert SCRIPT.is_file(), "source-backed v28 revision builder is missing"
    from tools.evaluation.prepare_rfc_v28_totp_coverage_candidate import build_candidate

    return build_candidate(base)


def test_source_backed_uses_and_two_statements_are_structured_without_changing_r2():
    request, revised, draft, report = build()
    structure = revised["structure"]
    keys = {row["id"]: row for row in structure["modules"]["initial_trust"]["facts"]}
    functions = {row["id"]: row for row in structure["modules"]["goals"]["functional_facts"]}
    statements = {row["id"]: row for row in structure["statements"]}
    checks = {row["id"]: row for row in structure["modules"]["interaction"]["facts"]}
    objects = {row["id"]: row for row in structure["objects"]}

    assert keys["fact_key_shared_secret"]["fields"]["uses"]["status"] == "specified"
    assert any("HOTP" in use for use in keys["fact_key_shared_secret"]["fields"]["uses"]["value"])
    assert "source_0003" in keys["fact_key_shared_secret"]["source"]["citation_ids"]
    assert functions["fact_function_same_step_otp"]["fields"]["data"]["value"] == [
        "data_otp", "data_time_value_T"]
    assert functions["fact_function_same_step_otp"]["source"]["citation_ids"] == ["source_0015"]
    assert statements["stmt_015"]["fact_ids"] == ["fact_function_same_step_otp"]
    assert statements["stmt_015"]["status"] == "mapped"
    assert objects["data_delay_window_policy"]["source"]["citation_ids"] == ["source_0021"]
    assert functions["fact_function_delay_window_policy"]["fields"]["subject"]["value"] == "role_verifier"
    assert functions["fact_function_delay_window_policy"]["fields"]["data"]["value"] == [
        "data_delay_window_policy"]
    assert functions["fact_function_delay_window_policy"]["fields"]["behavior"]["value"].startswith(
        "SHOULD")
    assert statements["stmt_021"]["fact_ids"] == ["fact_function_delay_window_policy"]
    assert statements["stmt_021"]["status"] == "mapped"

    r2 = next(row for row in structure["logic_groups"]
              if row["id"] == "logic_r2_secret_acquisition")
    assert r2["operator"] == "at_least_one"
    assert statements["stmt_001"]["status"] == "unresolved"
    assert keys["fact_key_shared_secret"]["fields"]["owners"]["status"] == "not_stated"
    assert keys["fact_key_shared_secret"]["fields"]["knowers"]["status"] == "not_stated"
    assert checks["fact_local_check_delay_window"]["fields"]["inputs"]["status"] == "unsupported"
    assert statements["stmt_023"]["status"] == "unresolved"
    assert request["natural_language"] == json.loads((BASE / "request.json").read_text(
        encoding="utf8"))["natural_language"]
    assert report["proposal_sha256"] == canonical_sha256(revised)
    assert report["draft_sha256"] == draft["draft_sha256"]
    assert report["correct_layer1_label_issued"] is False
    assert report["runtime_admission_granted"] is False
    assert draft["consistency"]["consistent"] is True


def test_v28_rejects_modified_parent(tmp_path):
    for path in BASE.glob("*.json"):
        (tmp_path / path.name).write_bytes(path.read_bytes())
    proposal = json.loads((tmp_path / "proposal.json").read_text(encoding="utf8"))
    proposal["structure"]["statements"][0]["note"] += " changed"
    (tmp_path / "proposal.json").write_text(json.dumps(proposal), encoding="utf8")
    with pytest.raises(ValueError, match="frozen v27 candidate changed"):
        build(tmp_path)


def test_v28_fixture_rebuilds_exactly():
    for name, value in zip(("request.json", "proposal.json", "draft.json", "report.json"), build()):
        assert value == json.loads((FIXTURE / name).read_text(encoding="utf8"))
