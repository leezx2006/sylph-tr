"""A source-bound client jti obligation must stay distinct from optional server tracking."""
import importlib.util
import json
from pathlib import Path
import shutil

import pytest


ROOT = Path(__file__).resolve().parents[2]
V5 = ROOT / "artifacts/layer1-handoff-20260923/real-source-review-v5"
V6 = ROOT / "artifacts/layer1-handoff-20260923/real-source-review-v6"


def build():
    script = ROOT / "tools/evaluation/prepare_rfc_source_candidates_v6.py"
    spec = importlib.util.spec_from_file_location("rfc_source_candidates_v6", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.prepare_revision(ROOT)


def _fact(proposal, fact_id):
    return next(fact for module in proposal["structure"]["modules"].values()
                for rows in module.values() for fact in rows if fact["id"] == fact_id)


def test_jti_generation_is_source_bound_and_stays_unenforced():
    cases = build()
    case = cases["rfc9449_fragment"]
    source = case["request"]["natural_language"]
    proposal, audit = case["proposal"], case["audit"]
    fact = _fact(proposal, "client_jti_generation_uniqueness")
    assert fact["kind"] == "function"
    assert fact["fields"]["subject"]["value"] == "Client"
    assert fact["fields"]["data"]["value"] == ["JTI", "JWT"]
    assert "negligible probability" in fact["fields"]["behavior"]["value"]
    assert "same context" in fact["fields"]["when"]["value"]
    assert all(source[span["start"]:span["end"]] == span["quote"] for span in fact["source"]["spans"])
    assert any("private key chosen by the client" in span["quote"] for span in fact["source"]["spans"])
    assert any("negligible probability" in span["quote"] for span in fact["source"]["spans"])
    statement = next(s for s in proposal["structure"]["statements"]
                     if s["id"] == "client_jti_generation_requirement")
    assert statement["status"] == "unsupported"
    assert statement["fact_ids"] == [fact["id"]]
    assert audit["machine_enforced"] is False
    assert audit["runtime_admission_granted"] is False
    assert audit["normal_generation_eligible"] is False
    assert audit["independent_semantic_review"] is False
    assert "fact/client_jti_generation_uniqueness" in audit["task_sufficiency"]["blocking_targets"]


def test_client_generation_and_optional_server_jti_tracking_are_separate():
    case = build()["rfc9449_fragment"]
    proposal = case["proposal"]
    generated = _fact(proposal, "client_jti_generation_uniqueness")
    tracked = _fact(proposal, "server_jti_tracking")
    assert generated["fields"]["subject"]["value"] == "Client"
    assert tracked["fields"]["subject"]["value"] == "Server"
    assert "MUST" in generated["fields"]["behavior"]["value"]
    assert "May" in tracked["fields"]["behavior"]["value"]
    assert case["audit"]["source_checks"] == json.loads(
        (V5 / "rfc9449_fragment-audit.json").read_text(encoding="utf8"))["source_checks"]


def test_v6_materialization_is_exact_and_v5_remains_unchanged():
    cases = build()
    for case_id, outputs in cases.items():
        for kind, value in outputs.items():
            assert value == json.loads((V6 / f"{case_id}-{kind}.json").read_text(encoding="utf8"))
    old = json.loads((V5 / "rfc9449_fragment-audit.json").read_text(encoding="utf8"))
    new = cases["rfc9449_fragment"]["audit"]
    assert new["revision"] == 6
    assert new["source_sha256"] == old["source_sha256"]
    assert new["proposal_sha256"] != old["proposal_sha256"]


def test_v6_rejects_stale_v5_source_even_if_its_other_files_are_unchanged(tmp_path):
    destination = tmp_path / "artifacts/layer1-handoff-20260923/real-source-review-v5"
    shutil.copytree(V5, destination)
    parent = tmp_path / "artifacts/layer1-handoff-20260922/real-source-pilot"
    parent.mkdir(parents=True)
    shutil.copy2(ROOT / "artifacts/layer1-handoff-20260922/real-source-pilot/rfc9449.txt",
                 parent / "rfc9449.txt")
    request = destination / "rfc9449_fragment-request.json"
    content = json.loads(request.read_text(encoding="utf8"))
    content["natural_language"] += " extra text"
    request.write_text(json.dumps(content, ensure_ascii=False), encoding="utf8")
    script = ROOT / "tools/evaluation/prepare_rfc_source_candidates_v6.py"
    spec = importlib.util.spec_from_file_location("rfc_source_candidates_v6_stale", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with pytest.raises(ValueError, match="exact source-bound v5 candidate"):
        module.prepare_revision(tmp_path)
