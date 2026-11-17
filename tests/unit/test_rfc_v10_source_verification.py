"""The v10 source report binds candidate bytes, lineage, and RFC quotations."""

import json
from pathlib import Path
import shutil

import pytest

from sylph_tr.hashing import canonical_sha256, text_sha256
from tools.evaluation import verify_rfc_v10_sources as verifier


ROOT = Path(__file__).resolve().parents[2]
BASE = Path("artifacts/layer1-handoff-20260923")


def _isolated_candidates(tmp_path, monkeypatch):
    for revision in ("v9", "v10"):
        shutil.copytree(ROOT / BASE / f"real-source-review-{revision}",
                        tmp_path / BASE / f"real-source-review-{revision}")
    parents = {}
    pinned = {}
    for identity, (number, _) in verifier.RFC_PARENTS.items():
        folder = tmp_path / BASE / "real-source-review-v10"
        audit = json.loads((folder / f"{identity}-audit.json").read_text(encoding="utf8"))
        request = json.loads((folder / f"{identity}-request.json").read_text(encoding="utf8"))
        parent_spans = audit["parent_spans"]
        chars = [" "] * max(row["end"] for row in parent_spans)
        for row in parent_spans:
            chars[row["start"]:row["end"]] = row["text"]
        parent = "".join(chars) + request["natural_language"]
        parents[identity] = parent
        pinned[identity] = (number, text_sha256(parent))
        audit["parent_source_sha256"] = pinned[identity][1]
        (folder / f"{identity}-audit.json").write_text(
            json.dumps(audit, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    monkeypatch.setattr(verifier, "RFC_PARENTS", pinned)
    return parents


def test_v10_report_covers_every_source_object_and_keeps_review_closed(tmp_path, monkeypatch):
    parents = _isolated_candidates(tmp_path, monkeypatch)
    report = verifier.build_report(tmp_path, parents=parents)

    assert report["schema_version"] == "sylph-tr.rfc-v10-source-verification/1.1"
    assert "selected parent context" in report["scope"]
    assert set(report["cases"]) == {"rfc6238_fragment", "rfc9449_fragment"}
    assert sum(case["verified_source_span_count"] for case in report["cases"].values()) == 116
    assert all(case["byte_provenance_verified"] is True for case in report["cases"].values())
    assert report["independent_semantic_review"] is False
    assert report["task_sufficiency_approved"] is False
    assert report["runtime_admission_granted"] is False


def test_v10_verifier_rejects_changed_v9_lineage(tmp_path, monkeypatch):
    parents = _isolated_candidates(tmp_path, monkeypatch)
    path = tmp_path / BASE / "real-source-review-v9" / "rfc6238_fragment-proposal.json"
    path.write_bytes(path.read_bytes() + b" ")

    with pytest.raises(ValueError, match="previous.*hash|lineage"):
        verifier.build_report(tmp_path, parents=parents)


def test_v10_cannot_drop_the_parent_context_of_its_v9_source(tmp_path, monkeypatch):
    parents = _isolated_candidates(tmp_path, monkeypatch)
    path = tmp_path / BASE / "real-source-review-v10" / "rfc9449_fragment-audit.json"
    audit = json.loads(path.read_text(encoding="utf8"))
    audit["parent_spans"] = []
    path.write_text(json.dumps(audit, ensure_ascii=False, indent=2) + "\n", encoding="utf8")

    with pytest.raises(ValueError, match="parent-source lineage"):
        verifier.build_report(tmp_path, parents=parents)


def test_source_quote_must_be_inside_the_selected_parent_context():
    row = {"source": {"document_id": "original", "spans": [
        {"start": 9, "end": 14, "quote": "other"}]}}
    selected = [{"start": 0, "end": 8, "text": "critical"}]

    with pytest.raises(ValueError, match="selected parent context"):
        verifier._check_sources([row], "critical other", "critical other", "case",
                                selected_parent_spans=selected)


def test_v10_verifier_checks_object_spans_not_only_relations(tmp_path, monkeypatch):
    parents = _isolated_candidates(tmp_path, monkeypatch)
    folder = tmp_path / BASE / "real-source-review-v10"
    path = folder / "rfc6238_fragment-proposal.json"
    proposal = json.loads(path.read_text(encoding="utf8"))
    first_module = next(iter(proposal["structure"]["modules"].values()))
    first_bucket = next(iter(first_module.values()))
    first_bucket[0]["source"]["spans"][0]["start"] += 1
    path.write_text(json.dumps(proposal, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    draft = json.loads((folder / "rfc6238_fragment-draft.json").read_text(encoding="utf8"))
    monkeypatch.setattr(verifier, "build_outline", lambda _request, _proposal: draft)
    audit_path = folder / "rfc6238_fragment-audit.json"
    audit = json.loads(audit_path.read_text(encoding="utf8"))
    audit["proposal_sha256"] = canonical_sha256(proposal)
    audit_path.write_text(json.dumps(audit, ensure_ascii=False, indent=2) + "\n", encoding="utf8")

    with pytest.raises(ValueError, match="source span"):
        verifier.build_report(tmp_path, parents=parents)
