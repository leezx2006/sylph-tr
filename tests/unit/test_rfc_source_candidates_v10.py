"""A new source candidate preserves trust provenance without admitting generation."""

import importlib.util
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_schema import iter_facts


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "artifacts/layer1-handoff-20260923"


def _builder():
    script = ROOT / "tools/evaluation/prepare_rfc_source_candidates_v10.py"
    assert script.exists(), "a distinct v10 source candidate builder is required"
    spec = importlib.util.spec_from_file_location("rfc_source_candidates_v10", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_v10_marks_proof_jwk_network_sourced_and_requires_both_totp_parameter_roles():
    cases = _builder().prepare_revision(ROOT)
    for identity, case in cases.items():
        for kind, value in case.items():
            saved = json.loads((BASE / "real-source-review-v10" / f"{identity}-{kind}.json")
                               .read_text(encoding="utf8"))
            assert value == saved
        audit = case["audit"]
        assert audit["revision"] == 10
        assert audit["proposal_sha256"] == canonical_sha256(case["proposal"])
        assert audit["draft_sha256"] == case["draft"]["draft_sha256"]
        assert audit["independent_semantic_review"] is False
        assert audit["runtime_admission_granted"] is False
        assert audit["normal_generation_eligible"] is False
        assert case["draft"]["accepted"] is False

    dpop = cases["rfc9449_fragment"]
    facts = {fact["id"]: fact for _, _, fact in iter_facts(dpop["proposal"]["structure"])}
    proof_key = facts["proof_public_key"]
    assert proof_key["fields"]["acquisition"]["value"] == "network"
    assert proof_key["fields"]["trust_basis"] == {
        "status": "not_applicable", "value": None, "question": ""}
    assert "not by itself a trusted" in dpop["proposal"]["sections"]["initial_trust"]["text"]
    assert proof_key["source"]["kind"] == "model_interpretation"
    assert "resource_all_checks_required" in dpop["audit"]["source_review_statement_ids"]

    totp = cases["rfc6238_fragment"]
    relations = {row["id"]: row for row in totp["proposal"]["structure"]["relations"]}
    verifier_edge = relations["rel_totp_requires_verifier_parameters"]
    assert (verifier_edge["from_id"], verifier_edge["to_id"]) == (
        "totp_computation", "parameters_Verifier")
    source = totp["request"]["natural_language"]
    assert all(source[span["start"]:span["end"]] == span["quote"]
               for span in verifier_edge["source"]["spans"])
    assert "relation/rel_totp_requires_verifier_parameters" in totp["audit"]["task_sufficiency"]["blocking_targets"]
