import json
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.evaluation import review_signature_operator_search_pilot as cli
from unit.test_signature_common_goal_review import fixture


def setup_run(tmp_path, monkeypatch, *, invalid=False, missing_goal=False):
    source, output = tmp_path / "source", tmp_path / "output"
    case = source / "sample"
    case.mkdir(parents=True)
    goal, candidate = fixture("fixed")
    if invalid:
        goal["max_messages"] = 1
    (source / "REPORT.json").write_text(json.dumps({"cases": [
        {"case_id": "sample", "expected": "synthesis_supported"}]}), encoding="utf-8")
    (case / "synthesis-result.json").write_text(json.dumps(candidate), encoding="utf-8")
    if not missing_goal:
        (case / "public-signature-goal.json").write_text(json.dumps(goal), encoding="utf-8")
    key = tmp_path / "key.pem"
    key.write_bytes(Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    monkeypatch.setattr(sys, "argv", ["review", "--source-dir", str(source),
        "--artifact-dir", str(output), "--review-mode", "goal_common", "--private-key", str(key)])
    monkeypatch.setattr(cli, "resolve_tamarin_binary", lambda value: value)
    return source, output


def test_rejected_common_review_writes_failure_without_signing_or_proving(tmp_path, monkeypatch):
    source, output = setup_run(tmp_path, monkeypatch, invalid=True)
    before = {str(p): p.read_bytes() for p in source.rglob("*") if p.is_file()}
    def forbidden(**kwargs):
        raise AssertionError("rejected candidate must not reach proof pipeline")
    monkeypatch.setattr(cli, "run_semantic_action_pipeline", forbidden)
    assert cli.main() == 1
    report = json.loads((output / "STRICT-REPORT.json").read_text())
    assert report["records"][0]["status"] == "review_rejected"
    assert report["counts"]["strict_three_endpoint"] == 0
    assert not list(output.rglob("signed-fidelity-evidence.json"))
    assert before == {str(p): p.read_bytes() for p in source.rglob("*") if p.is_file()}


def test_common_review_requires_goal_not_candidate_as_reference(tmp_path, monkeypatch):
    _, output = setup_run(tmp_path, monkeypatch, missing_goal=True)
    with pytest.raises((ValueError, SystemExit), match="public.*goal"):
        cli.main()
    assert not output.exists()


def test_common_review_refuses_existing_output(tmp_path, monkeypatch):
    _, output = setup_run(tmp_path, monkeypatch)
    output.mkdir()
    with pytest.raises((ValueError, SystemExit), match="exist"):
        cli.main()


@pytest.mark.parametrize("security,expected", [(True, 1), (False, 0)])
def test_common_review_signed_binding_and_strict_endpoint_intersection(tmp_path, monkeypatch, security, expected):
    source, output = setup_run(tmp_path, monkeypatch)
    # External proof boundary only: this test does not claim a Tamarin proof.
    def pipeline(**kwargs):
        evidence = kwargs["fidelity_evaluator"](None, None)
        assert evidence is not None
        return {"semantic_fidelity_passed": True, "executability_proved": True,
                "security_goal_proved": security, "accepted": True, "status": "verified"}
    monkeypatch.setattr(cli, "run_semantic_action_pipeline", pipeline)
    assert cli.main() == (0 if expected else 1)
    report = json.loads((output / "STRICT-REPORT.json").read_text())
    assert report["review_mode"] == "goal_common"
    assert report["counts"]["strict_three_endpoint"] == expected
    assert (output / "sample/signed-fidelity-evidence.json").exists()
    assert not (source / "sample/signed-fidelity-evidence.json").exists()
