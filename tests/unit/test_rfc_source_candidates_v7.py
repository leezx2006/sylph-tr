"""The full DPoP resource-access source context must remain versioned and unreviewed."""
import importlib.util
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "artifacts/layer1-handoff-20260923"


def _builder():
    script = ROOT / "tools/evaluation/prepare_rfc_source_candidates_v7.py"
    spec = importlib.util.spec_from_file_location("rfc_source_candidates_v7", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fact(proposal, identity):
    return next(fact for buckets in proposal["structure"]["modules"].values()
                for members in buckets.values() for fact in members if fact["id"] == identity)


def test_v7_adds_dpop_authorization_scheme_from_parent_without_promoting_review():
    rebuilt = _builder().prepare_revision(ROOT)
    for case_id, case in rebuilt.items():
        for kind, value in case.items():
            saved = json.loads((BASE / "real-source-review-v7" / f"{case_id}-{kind}.json")
                               .read_text(encoding="utf8"))
            assert value == saved
    for kind in ("request", "proposal", "draft", "audit"):
        assert rebuilt["rfc6238_fragment"][kind] == json.loads(
            (BASE / "real-source-review-v6" / f"rfc6238_fragment-{kind}.json").read_text(encoding="utf8"))
    dpop = rebuilt["rfc9449_fragment"]
    source = dpop["request"]["natural_language"]
    parent = (ROOT / "artifacts/layer1-handoff-20260922/real-source-pilot/rfc9449.txt").read_text(encoding="utf8")
    fact = _fact(dpop["proposal"], "client_dpop_authorization_scheme")
    statement = next(s for s in dpop["proposal"]["structure"]["statements"]
                     if s["id"] == "resource_dpop_authorization_scheme")
    assert fact["kind"] == "function"
    assert fact["fields"]["subject"]["value"] == "Client"
    assert fact["fields"]["behavior"]["status"] == "specified"
    assert statement["fact_ids"] == [fact["id"]]
    assert statement["status"] == "unsupported"
    assert "authentication scheme of DPoP" in " ".join(source.split())
    assert "Authorization" in statement["source"]["spans"][0]["quote"]
    for span in statement["source"]["spans"]:
        assert source[span["start"]:span["end"]] == span["quote"]
        assert span["quote"] in parent
    assert dpop["audit"]["revision"] == 7
    assert len(dpop["audit"]["source_checks"]) == 13
    assert "fact/client_dpop_authorization_scheme" in dpop["audit"]["task_sufficiency"]["blocking_targets"]
    assert dpop["audit"]["proposal_sha256"] == canonical_sha256(dpop["proposal"])
    assert dpop["audit"]["human_confirmation"] is False
    assert dpop["audit"]["independent_semantic_review"] is False
    assert dpop["audit"]["runtime_admission_granted"] is False
