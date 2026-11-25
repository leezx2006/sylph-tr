from __future__ import annotations

from pathlib import Path
import shutil
import stat
import sys
import tempfile

from sylph_tr.generation import (
    SecurityPipelineConfig,
    ScriptedSecurityRepairModel,
    apply_security_repair_patch,
    run_security_repair_loop,
    validate_security_protocol_ast,
    verify_security_chain,
)
from sylph_tr.generation.verifier_conditioned_rag import VerifierConditionedRag
from sylph_tr.verification import extract_attack_trace


ROOT = Path(__file__).resolve().parents[2]
FAKE_TAMARIN = ROOT / "tests" / "fake_tamarin.py"


def protocol_ast() -> dict:
    return {
        "schema_version": "1.0",
        "theory_name": "SecurityPipelineDemo",
        "builtins": [],
        "functions": [],
        "action_facts": [
            {"name": "Reached", "arity": 1, "parameters": ["value"]},
            {"name": "Secret", "arity": 1, "parameters": ["value"]},
        ],
        "state_facts": [],
        "rules": [
            {
                "kind": "rule",
                "name": "Generate",
                "let_bindings": [],
                "premises": [
                    {"name": "Fr", "arguments": ["~value"], "persistent": False}
                ],
                "actions": [
                    {"name": "Reached", "arguments": ["~value"], "persistent": False},
                    {"name": "Secret", "arguments": ["~value"], "persistent": False},
                ],
                "conclusions": [],
            }
        ],
        "required_lemmas": ["executable", "message_secrecy"],
        "goal_lemma_map": [
            {"goal": "the generated value remains secret", "lemma": "message_secrecy"}
        ],
        "threat_model": {
            "attacker": "dolev_yao",
            "compromise_actions": [],
            "assumptions": [],
        },
    }


def property_ast() -> dict:
    return {
        "schema_version": "1.0",
        "properties": [
            {
                "kind": "reachability",
                "lemma_name": "executable",
                "goal": None,
                "events": [{"action": "Reached", "arguments": ["value"]}],
                "ordered": False,
            },
            {
                "kind": "secrecy",
                "lemma_name": "message_secrecy",
                "goal": "the generated value remains secret",
                "secret_event": {"action": "Secret", "arguments": ["value"]},
                "secret_variable": "value",
                "compromise_exceptions": [],
            },
        ],
    }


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


def test_protocol_property_and_per_lemma_chain_is_closed() -> None:
    report = validate_security_protocol_ast(protocol_ast())
    assert report["passed"], report["violations"]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        result = verify_security_chain(
            protocol_ast(),
            property_ast(),
            SecurityPipelineConfig(
                tamarin=str(_adapter(root)),
                artifact_dir=root / "artifacts",
                static_timeout_seconds=5,
                proof_timeout_seconds=5,
            ),
        )
    assert result["accepted"] is True
    assert result["executability_proved"] is True
    assert result["security_goal_proved"] is True
    assert [row["lemma"] for row in result["proofs"]] == [
        "executable",
        "message_secrecy",
    ]


def test_rule_only_patch_is_hash_bound_and_revalidated() -> None:
    protocol = protocol_ast()
    report = validate_security_protocol_ast(protocol)
    replacement = dict(protocol["rules"][0])
    replacement["conclusions"] = [
        {"name": "Out", "arguments": ["~value"], "persistent": False}
    ]
    patch = {
        "schema_version": "1.0",
        "base_protocol_ast_sha256": report["protocol_ast_sha256"],
        "operation": "replace_rule",
        "rule_name": "Generate",
        "replacement_rule": replacement,
        "rationale": "exercise one hash-bound semantic repair",
    }
    applied = apply_security_repair_patch(protocol, patch)
    assert applied["passed"] is True
    assert applied["protocol_ast"]["required_lemmas"] == protocol["required_lemmas"]
    assert applied["property_immutability"].startswith("property AST")
    patch["base_protocol_ast_sha256"] = "0" * 64
    assert apply_security_repair_patch(protocol, patch)["passed"] is False


def test_tamarin_counterexample_text_becomes_structured_attack_evidence() -> None:
    output = """
lemma secret:
/*
guarded formula characterizing all counter-examples:
"Ex secret #i. Secret(secret) @ #i & Ex #j. K(secret) @ #j"
*/
solve( !KU( ~secret ) @ #vk )
  case GenerateAndLeak
  case GenerateAndLeak
  SOLVED // trace found
secret (all-traces): falsified - found trace (3 steps)
"""
    attack = extract_attack_trace("secret", output)
    assert attack is not None
    assert attack["steps"] == 3
    assert attack["rule_sequence"] == ["GenerateAndLeak"]
    assert attack["rule_case_sequence"] == ["GenerateAndLeak", "GenerateAndLeak"]
    assert attack['counterexample_formula'] is None  # comments carry no extraction authority
    assert attack["verdict"] == "falsified"


def test_model_written_lemma_and_unemitted_action_are_rejected() -> None:
    protocol = protocol_ast()
    protocol["rules"][0] = {
        "kind": "lemma",
        "name": "weakened",
        "trace_quantifier": "all-traces",
        "attributes": [],
        "formula": {"kind": "boolean", "value": True},
    }
    report = validate_security_protocol_ast(protocol)
    codes = {row["code"] for row in report["violations"]}
    assert "security.rule.kind" in codes
    assert "security.action.unemitted" in codes


def test_repair_loop_retrieves_from_counterexample_then_reverifies(monkeypatch) -> None:
    initial = {
        "status": "falsified",
        "accepted": False,
        "security_goal_proved": False,
        "proofs": [{
            "lemma": "message_secrecy",
            "status": "falsified",
            "constraints": [{"code": "security.secret_leak"}],
            "attack_trace": {"rule_sequence": ["Generate", "AttackerLearn"]},
        }],
        "attack_traces": [{"rule_sequence": ["Generate", "AttackerLearn"]}],
        "causal_analyses": [{
            "backward_slice": {"rule_names": ["Generate"]},
            "rollback": {"rule_name": "Generate", "action_id": "generation-1"},
        }],
        "static_check": {"constraints": []},
        "result_sha256": "f" * 64,
    }
    verified = {
        "status": "verified",
        "accepted": True,
        "security_goal_proved": True,
        "proofs": [{"lemma": "message_secrecy", "status": "verified"}],
        "attack_traces": [],
        "causal_analyses": [],
        "static_check": {"constraints": []},
        "result_sha256": "e" * 64,
    }
    results = iter([initial, verified])
    monkeypatch.setattr(
        "sylph_tr.generation.security_pipeline.verify_security_chain",
        lambda *args, **kwargs: next(results),
    )

    class Backend:
        def __init__(self):
            self.query = ""

        def retrieve(self, **kwargs):
            self.query = kwargs["query"]
            return {
                "schema_version": "test/1.0",
                "retriever": "fake",
                "corpus_hash": "c" * 64,
                "hits": [{
                    "chunk_id": "repair-template",
                    "source_path": "knowledge/secrecy-repair.spthy",
                    "source_sha256": "a" * 64,
                    "context_type": "code_example",
                    "title": "Do not output secrets",
                    "text": "remove the attacker-visible output while preserving Secret",
                    "governance": {"generation_allowed": True},
                }],
            }

    protocol = protocol_ast()
    report = validate_security_protocol_ast(protocol)
    patch = {
        "schema_version": "1.0",
        "base_protocol_ast_sha256": report["protocol_ast_sha256"],
        "operation": "replace_rule",
        "rule_name": "Generate",
        "replacement_rule": dict(protocol["rules"][0]),
        "rationale": "counterfactual minimal repair",
    }
    backend = Backend()
    model = ScriptedSecurityRepairModel([patch])
    output = run_security_repair_loop(
        protocol,
        property_ast(),
        SecurityPipelineConfig(tamarin="unused", artifact_dir=Path("unused")),
        model=model,
        max_repair_rounds=1,
        retriever=VerifierConditionedRag(backend),
    )
    assert output["status"] == "verified"
    assert output["rag_evidence"]["retrieval_calls"] == 1
    assert output["rounds"][1]["retrieval"]["authority"] == "advisory_only"
    assert "AttackerLearn" in backend.query
    prompt = model.calls[0]["messages"][1]["content"]
    assert "verifier_conditioned_retrieval" in prompt
    assert output["property_ast_sha256"]
