"""The unsigned reviewer queue must point to the current v12 candidate."""

import importlib.util
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_schema import iter_facts


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "artifacts/layer1-handoff-20260923"


def _api():
    path = ROOT / "tools/evaluation/build_rfc_v11_review_packet.py"
    spec = importlib.util.spec_from_file_location("build_rfc_v11_review_packet", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_v12_packet_tracks_network_key_module_and_keeps_all_decisions_blank():
    packet = _api().build_packet(ROOT, candidate_revision="v12")
    assert packet["schema_version"] == "sylph-tr.rfc-v12-review-packet/6.0"
    assert packet["candidate_revision"] == "v12"
    assert packet["independent_semantic_review"] is False
    assert packet["task_sufficiency_approved"] is False
    assert packet["runtime_admission_granted"] is False
    assert sum(len(row["statements"]) for row in packet["tasks"].values()) == 36
    assert sum(len(row["relations"]) for row in packet["tasks"].values()) == 9
    assert sum(len(row["objects"]) for row in packet["tasks"].values()) == 19
    assert sum(len(fact["field_reviews"]) for task in packet["tasks"].values()
               for fact in task["facts"]) == 224
    task = packet["tasks"]["dpop_bound_resource_access"]
    key = next(row for row in task["facts"] if row["id"] == "proof_public_key")
    assert key["module"] == "interaction"
    assert key["path"].startswith("/modules/interaction/facts/")
    assert all(row["path"].startswith(key["path"] + "/fields/")
               for row in key["field_reviews"])
    assert key["candidate_fact"]["fields"]["acquisition"]["value"] == "network"
    statement = next(row for row in task["statements"] if row["id"] == "jwt_signature_key")
    assert "interaction" in statement["modules"]
    assert any(row["module"] == "interaction" and row["fact"]["id"] == key["id"]
               for row in statement["candidate_facts"])
    assert all(row["interpretation_review"] == {"verdict": None, "rationale": None}
               for case in packet["tasks"].values() for row in case["statements"])
    assert all(row["semantic_review"] == {"verdict": None, "rationale": None}
               for case in packet["tasks"].values() for row in case["relations"])
    proposal = json.loads((BASE / "real-source-review-v12/rfc9449_fragment-proposal.json")
                          .read_text(encoding="utf8"))
    assert task["proposal_sha256"] == canonical_sha256(proposal)
    assert [(row["module"], row["path"], row["id"]) for row in task["facts"]] == [
        (module, path, fact["id"]) for module, path, fact in iter_facts(proposal["structure"])]
    assert packet == json.loads((BASE / "rfc-v12-review-packet-v6.json").read_text(encoding="utf8"))
