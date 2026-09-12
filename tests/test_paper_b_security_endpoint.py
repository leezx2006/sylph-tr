from __future__ import annotations

from pathlib import Path
import shutil
import stat
import sys
import tempfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sylph_tr.benchmark.paper_b_security_endpoint import (
    SECURITY_INTERFACE_VERSION,
    evaluate_paper_b_security_endpoint,
    inject_paper_b_lemmas,
    make_semantic_fidelity_evidence,
    paper_b_property_bundle,
    paper_b_required_actions_v2,
)


ROOT = Path(__file__).resolve().parents[1]
FAKE_TAMARIN = ROOT / "tests" / "fake_tamarin.py"


def _evaluator_keys() -> tuple[bytes, bytes]:
    private_key = Ed25519PrivateKey.generate()
    return (
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )


def _task(*properties: str) -> dict:
    actions = [
        {"name": "Started", "arity": 1},
        {"name": "Sent", "arity": 2},
        {"name": "Completed", "arity": 1},
    ]
    if "authentication" in properties:
        actions.extend(
            [{"name": "Running", "arity": 2}, {"name": "Commit", "arity": 2}]
        )
    if "secrecy" in properties or "forward_secrecy" in properties:
        actions.append({"name": "Secret", "arity": 1})
    if "forward_secrecy" in properties:
        actions.append({"name": "Reveal", "arity": 1})
    return {
        "task_id": "test-task",
        "security_properties": ["executability", *properties],
        "required_actions": actions,
    }


def _task_v2(*properties: str) -> dict:
    task = {
        "task_id": "test-task-v2",
        "security_interface_version": SECURITY_INTERFACE_VERSION,
        "security_properties": ["executability", *properties],
    }
    task["required_actions"] = paper_b_required_actions_v2(task)
    return task


def _adapter(directory: Path) -> Path:
    if sys.platform == "win32":
        adapter = directory / "fake_tamarin.cmd"
        adapter.write_text(
            f'@echo off\r\n"{sys.executable}" "{FAKE_TAMARIN}" %*\r\n',
            encoding="utf-8",
        )
        return adapter
    adapter = directory / "fake_tamarin"
    shutil.copy2(FAKE_TAMARIN, adapter)
    adapter.chmod(adapter.stat().st_mode | stat.S_IEXEC)
    return adapter


def test_authentication_bundle_is_backend_owned_and_session_bound() -> None:
    bundle = paper_b_property_bundle(_task("authentication"))
    assert bundle["passed"], bundle["violations"]
    names = [row["lemma_name"] for row in bundle["property_ast"]["properties"]]
    assert names == ["SylphTRB_Executable", "SylphTRB_Authentication"]
    authentication = bundle["property_ast"]["properties"][1]
    assert authentication["trigger"]["action"] == "Commit"
    assert authentication["witness"]["action"] == "Running"
    assert authentication["agreement_variables"] == ["session"]


def test_forward_secrecy_bundle_distinguishes_reveal_timing() -> None:
    bundle = paper_b_property_bundle(_task("secrecy", "forward_secrecy"))
    assert bundle["passed"], bundle["violations"]
    rows = {row["lemma_name"]: row for row in bundle["property_ast"]["properties"]}
    assert rows["SylphTRB_Secrecy"]["compromise_exceptions"][0]["timing"] == "any"
    assert rows["SylphTRB_ForwardSecrecy"]["compromise_exceptions"][0]["timing"] == "before_secret"


def test_v2_authentication_binds_roles_session_transcript_and_key_injectively() -> None:
    bundle = paper_b_property_bundle(_task_v2("authentication"))
    assert bundle["passed"], bundle["violations"]
    assert bundle["security_interface_version"] == "2.0"
    authentication = bundle["property_ast"]["properties"][1]
    assert authentication["lemma_name"] == "SylphTRB_InjectiveAgreement"
    assert authentication["trigger"]["arguments"] == [
        "initiator", "responder", "sid", "transcript", "session_key"
    ]
    assert authentication["witness"]["arguments"] == [
        "responder", "initiator", "sid", "transcript", "session_key"
    ]
    assert authentication["agreement_variables"] == [
        "initiator", "responder", "sid", "transcript", "session_key"
    ]
    assert authentication["injective"] is True
    assert authentication["unique_by"] == ["sid"]
    rendered = "\n".join(bundle["compiled"]["rendered_lemmas"])
    assert "Commit(initiator, responder, sid, transcript, session_key)" in rendered
    assert "Running(responder, initiator, sid, transcript, session_key)" in rendered


def test_v2_forward_secrecy_is_session_key_bound_and_actor_specific() -> None:
    bundle = paper_b_property_bundle(_task_v2("secrecy", "forward_secrecy"))
    assert bundle["passed"], bundle["violations"]
    rows = {row["lemma_name"]: row for row in bundle["property_ast"]["properties"]}
    secrecy = rows["SylphTRB_SessionKeySecrecy"]
    forward = rows["SylphTRB_ForwardSecrecy"]
    assert secrecy["secret_variable"] == "session_key"
    assert [
        exception["event"]["arguments"]
        for exception in forward["compromise_exceptions"]
    ] == [["initiator"], ["responder"]]
    assert {
        exception["timing"] for exception in forward["compromise_exceptions"]
    } == {"before_secret"}
    assert "compromise_timing_bound" in bundle["required_fidelity_checks"]


def test_v2_rejects_legacy_event_arities() -> None:
    task = _task("authentication")
    task["security_interface_version"] = SECURITY_INTERFACE_VERSION
    bundle = paper_b_property_bundle(task)
    assert not bundle["passed"]
    assert any(
        row["code"] == "paper_b.v2.event_interface"
        for row in bundle["violations"]
    )


def test_reserved_lemma_namespace_cannot_be_shadowed() -> None:
    source = "theory X\nbegin\nlemma SylphTRB_Executable: \"T\"\nend\n"
    with pytest.raises(ValueError, match="reserved"):
        inject_paper_b_lemmas(source, ["lemma SylphTRB_Executable:\n  exists-trace\n  \"T\""])


def test_endpoint_requires_both_executability_and_security_proofs() -> None:
    source = """theory EndpointDemo
begin
rule AllEvents:
  [ Fr(~s) ]
  --[ Started(~s), Sent('a',~s), Completed(~s), Running('b',~s), Commit('a',~s) ]->
  [ ]
end
"""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        result = evaluate_paper_b_security_endpoint(
            source,
            _task("authentication"),
            output_path=root / "proof-source.spthy",
            tamarin=str(_adapter(root)),
            timeout_seconds=5,
        )
    assert result["executability_proved"] is True
    assert result["security_goal_proved"] is True
    assert result["primary_endpoint_passed"] is True
    assert [row["lemma"] for row in result["proofs"]] == [
        "SylphTRB_Executable",
        "SylphTRB_Authentication",
    ]


def test_v2_endpoint_fails_closed_without_bound_semantic_fidelity() -> None:
    source = """theory EndpointV2
begin
rule Events:
  [ Fr(~sid), Fr(~key) ]
  --[ ProtocolStart('i','r',~sid),
      MessageSent('i','r',~sid,'t'),
      ProtocolComplete('i','r',~sid,'t',~key),
      Running('r','i',~sid,'t',~key),
      Commit('i','r',~sid,'t',~key) ]->
  [ ]
end
"""
    task = _task_v2("authentication")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        result = evaluate_paper_b_security_endpoint(
            source,
            task,
            output_path=root / "proof-source.spthy",
            tamarin=str(_adapter(root)),
            timeout_seconds=5,
        )
    assert result["proof_endpoint_passed"] is True
    assert result["semantic_fidelity_passed"] is False
    assert result["primary_endpoint_passed"] is False
    assert result["status"] == "semantic_fidelity_missing"


def test_v2_endpoint_accepts_only_exact_candidate_bound_fidelity_evidence() -> None:
    source = """theory EndpointV2Bound
begin
rule Events:
  [ Fr(~sid), Fr(~key) ]
  --[ ProtocolStart('i','r',~sid),
      MessageSent('i','r',~sid,'t'),
      ProtocolComplete('i','r',~sid,'t',~key),
      Running('r','i',~sid,'t',~key),
      Commit('i','r',~sid,'t',~key) ]->
  [ ]
end
"""
    task = _task_v2("authentication")
    bundle = paper_b_property_bundle(task)
    private_key, public_key = _evaluator_keys()
    evaluator = "independent-test-oracle/1"
    evidence = make_semantic_fidelity_evidence(
        source,
        bundle,
        checks={name: True for name in bundle["required_fidelity_checks"]},
        evaluator=evaluator,
        signing_private_key=private_key,
        evaluation_report_sha256="1" * 64,
    )
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        result = evaluate_paper_b_security_endpoint(
            source,
            task,
            output_path=root / "proof-source.spthy",
            tamarin=str(_adapter(root)),
            timeout_seconds=5,
            semantic_fidelity_evidence=evidence,
            trusted_semantic_fidelity_evaluators={evaluator: public_key},
        )
    assert result["proof_endpoint_passed"] is True
    assert result["semantic_fidelity_passed"] is True
    assert result["primary_endpoint_passed"] is True

    stale = dict(evidence)
    stale["candidate_sha256"] = "0" * 64
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        rejected = evaluate_paper_b_security_endpoint(
            source,
            task,
            output_path=root / "proof-source.spthy",
            tamarin=str(_adapter(root)),
            timeout_seconds=5,
            semantic_fidelity_evidence=stale,
            trusted_semantic_fidelity_evaluators={evaluator: public_key},
        )
    assert rejected["proof_endpoint_passed"] is True
    assert rejected["semantic_fidelity_passed"] is False
    assert rejected["primary_endpoint_passed"] is False


def test_v2_rejects_self_attested_or_resigned_fidelity_evidence() -> None:
    source = """theory EndpointV2Forgery
begin
rule Events:
  [ Fr(~sid), Fr(~key) ]
  --[ ProtocolStart('i','r',~sid), MessageSent('i','r',~sid,'t'),
      ProtocolComplete('i','r',~sid,'t',~key), Running('r','i',~sid,'t',~key),
      Commit('i','r',~sid,'t',~key) ]->
  [ ]
end
"""
    task = _task_v2("authentication")
    bundle = paper_b_property_bundle(task)
    trusted_private, trusted_public = _evaluator_keys()
    attacker_private, attacker_public = _evaluator_keys()
    evaluator = "independent-test-oracle/1"
    forged = make_semantic_fidelity_evidence(
        source,
        bundle,
        checks={name: True for name in bundle["required_fidelity_checks"]},
        evaluator=evaluator,
        signing_private_key=attacker_private,
        evaluation_report_sha256="2" * 64,
    )
    with tempfile.TemporaryDirectory() as directory:
        result = evaluate_paper_b_security_endpoint(
            source,
            task,
            output_path=Path(directory) / "proof-source.spthy",
            tamarin=str(_adapter(Path(directory))),
            timeout_seconds=5,
            semantic_fidelity_evidence=forged,
            trusted_semantic_fidelity_evaluators={evaluator: trusted_public},
        )
    assert result["proof_endpoint_passed"] is True
    assert result["semantic_fidelity_passed"] is False
    codes = {row["code"] for row in result["semantic_fidelity"]["violations"]}
    assert "semantic_fidelity.evaluator_key_binding" in codes
    assert "semantic_fidelity.signature" in codes

    valid = make_semantic_fidelity_evidence(
        source,
        bundle,
        checks={name: True for name in bundle["required_fidelity_checks"]},
        evaluator=evaluator,
        signing_private_key=trusted_private,
        evaluation_report_sha256="3" * 64,
    )
    assert valid["evaluator_key_id"] != make_semantic_fidelity_evidence(
        source,
        bundle,
        checks={name: True for name in bundle["required_fidelity_checks"]},
        evaluator=evaluator,
        signing_private_key=attacker_private,
        evaluation_report_sha256="3" * 64,
    )["evaluator_key_id"]
    assert attacker_public != trusted_public
