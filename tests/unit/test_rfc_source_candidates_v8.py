"""TOTP source context grows without promoting an analyst candidate to review."""
import importlib.util
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256, text_sha256


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "artifacts/layer1-handoff-20260923"
NEW_FACTS = {"current_unix_time_requirement", "validation_delay_window_policy",
             "default_time_step_recommendation"}
NEW_STATEMENTS = {"r1_current_unix_time_requirement", "r3_hotp_building_block",
                  "validation_delay_window_recommendation", "default_time_step_policy_statement"}


def _builder():
    script = ROOT / "tools/evaluation/prepare_rfc_source_candidates_v8.py"
    assert script.exists(), "the source-bound v8 builder is missing"
    spec = importlib.util.spec_from_file_location("rfc_source_candidates_v8", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_v8_adds_exact_totp_context_and_preserves_dpop_and_review_boundaries():
    cases = _builder().prepare_revision(ROOT)
    for case_id, case in cases.items():
        for kind, value in case.items():
            saved = json.loads((BASE / "real-source-review-v8" / f"{case_id}-{kind}.json")
                               .read_text(encoding="utf8"))
            assert value == saved
    for kind in ("request", "proposal", "draft", "audit"):
        assert cases["rfc9449_fragment"][kind] == json.loads(
            (BASE / "real-source-review-v7" / f"rfc9449_fragment-{kind}.json").read_text(encoding="utf8"))
    totp = cases["rfc6238_fragment"]
    old = json.loads((BASE / "real-source-review-v7/rfc6238_fragment-request.json").read_text(encoding="utf8"))
    source = totp["request"]["natural_language"]
    parent = (ROOT / "artifacts/layer1-handoff-20260922/real-source-pilot/rfc6238.txt").read_text(encoding="utf8")
    assert source.startswith(old["natural_language"] + "\n\n")
    assert "R1: The prover" in source and "R3: The algorithm MUST use HOTP" in source
    assert "acceptable OTP transmission delay window" in source
    assert "default time-step size of 30 seconds" in source
    facts = {fact["id"]: fact for buckets in totp["proposal"]["structure"]["modules"].values()
             for members in buckets.values() for fact in members}
    statements = {row["id"]: row for row in totp["proposal"]["structure"]["statements"]}
    assert NEW_FACTS <= set(facts)
    assert NEW_STATEMENTS <= set(statements)
    assert statements["r3_hotp_building_block"]["fact_ids"] == ["totp_computation"]
    assert facts["current_unix_time_requirement"]["fields"]["data"]["value"] == ["UnixTime"]
    assert facts["validation_delay_window_policy"]["fields"]["subject"]["value"] == "Verifier"
    assert all(statements[identity]["status"] == "unsupported" for identity in NEW_STATEMENTS)
    assert "synchronization" in statements["r1_current_unix_time_requirement"]["note"]
    assert "attack window" in statements["validation_delay_window_recommendation"]["note"]
    for identity in NEW_STATEMENTS:
        assert statements[identity]["source"]["kind"] == "original_explicit"
        for span in statements[identity]["source"]["spans"]:
            assert source[span["start"]:span["end"]] == span["quote"]
            assert parent.count(span["quote"]) == 1
    assert totp["audit"]["source_sha256"] == text_sha256(source)
    assert totp["audit"]["proposal_sha256"] == canonical_sha256(totp["proposal"])
    assert NEW_STATEMENTS <= {row["statement_id"] for row in totp["audit"]["new_source_mappings"]}
    assert totp["audit"]["revision"] == 8
    assert totp["draft"]["accepted"] is False
    assert totp["audit"]["independent_semantic_review"] is False
    assert totp["audit"]["runtime_admission_granted"] is False
    assert totp["audit"]["normal_generation_eligible"] is False
