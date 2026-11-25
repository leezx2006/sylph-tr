from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import shutil
import stat
import sys
from unittest.mock import patch
import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sylph_tr.benchmark.semantic_action_pipeline import (
    REQUIRED_SEMANTIC_FIDELITY_CHECKS,
    SEMANTIC_FIDELITY_REPORT_VERSION,
    SemanticActionPipelineConfig,
    make_semantic_action_fidelity_evidence,
    run_semantic_action_pipeline,
    semantic_action_fidelity_binding,
)

from unit.test_semantic_action_plan import base_environment, base_plan
from sylph_tr.generation.protocol_dsl import ScopedDerivabilityError
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.proofs import ProofResult
from sylph_tr.verification.bounded_process import execution_runtime_identity


ROOT = Path(__file__).resolve().parents[2]
FAKE_TAMARIN = ROOT / "tests" / "fake_tamarin.py"


@pytest.fixture(autouse=True)
def _fixture_toolchain_identity(monkeypatch):
    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint",
                        lambda _: {"verified_identity": True, "runtime": {
                            "tamarin_version": "1.12.0", "maude_version": "3.2.1"}})


def adapter(directory: Path) -> Path:
    if sys.platform == "win32":
        result = directory / "fake-tamarin.cmd"
        result.write_text(f'@echo off\r\n"{sys.executable}" "{FAKE_TAMARIN}" %*\r\n', encoding="utf-8")
        return result
    result = directory / "fake-tamarin"
    shutil.copy2(FAKE_TAMARIN, result)
    result.chmod(result.stat().st_mode | stat.S_IEXEC)
    return result


def test_pipeline_proves_but_fails_closed_without_fidelity(tmp_path: Path) -> None:
    result = run_semantic_action_pipeline(
        run_id="no-fidelity",
        requirement_environment=base_environment(),
        semantic_action_plan=base_plan(),
        config=SemanticActionPipelineConfig(
            tamarin=str(adapter(tmp_path)),
            artifact_dir=tmp_path / "artifacts",
        ),
    )
    assert result["executability_proved"] is True
    assert result["security_goal_proved"] is True
    assert result["semantic_fidelity_passed"] is False
    assert result["accepted"] is False
    assert result["status"] == "semantic_fidelity_required"
    assert result["tamarin_surface_check"]["crosschecked"] is True
    assert result["tamarin_surface_check"]["variable_source_audit_passed"] is True
    persisted = __import__("json").loads(
        (tmp_path / "artifacts" / "no-fidelity" / "result.json").read_text(encoding="utf-8")
    )
    assert persisted["result_sha256"] == result["result_sha256"]


def test_pipeline_rejects_jointly_generated_unbound_surface_before_tamarin(
    tmp_path: Path,
) -> None:
    projection = deepcopy(compile_semantic_action_plan(base_plan(), base_environment()))
    compiled = projection["compiled_protocol"]
    old = "[ Out(alice_signature) ]"
    if old not in compiled["model_spthy"]:
        old = "[ Out(signature) ]"
    replacement = old.replace("alice_signature", "unbound_sid").replace(
        "signature", "unbound_sid"
    )
    compiled["model_spthy"] = compiled["model_spthy"].replace(old, replacement, 1)
    changed = False
    for rule in compiled["codegen_units"]:
        if rule.get("kind") != "rule":
            continue
        for fact in rule.get("conclusions", []):
            if fact.get("name") == "Out" and fact.get("arguments") in (["alice_signature"], ["signature"]):
                fact["arguments"] = ["unbound_sid"]
                changed = True
                break
        if changed:
            break
    assert changed
    with patch(
        "sylph_tr.benchmark.semantic_action_pipeline.compile_semantic_action_plan",
        return_value=projection,
    ):
        result = run_semantic_action_pipeline(
            run_id="unbound-surface",
            requirement_environment=base_environment(),
            semantic_action_plan=base_plan(),
            config=SemanticActionPipelineConfig(
                tamarin=str(adapter(tmp_path)),
                artifact_dir=tmp_path / "artifacts",
            ),
        )
    assert result["status"] == "compilation_evidence_rejected"
    assert result["diagnostic"]["code"] == "compiler.tamarin_surface"
    assert "unbound_sid" in result["diagnostic"]["message"]
    assert "rule_seal_report" not in result


def test_pipeline_persists_structured_scoped_derivability_failure(
    tmp_path: Path,
) -> None:
    report = {
        "schema_version": "sylph-tr.local-derivability/1.0",
        "passed": False,
        "checked_rules": 1,
        "violations": [
            {
                "code": "derivability.unbound_use",
                "target": "transitions[0].post_state.arguments[0]",
                "facts": {"variable": "verified_evidence"},
            }
        ],
    }
    with patch(
        "sylph_tr.benchmark.semantic_action_pipeline.compile_semantic_action_plan",
        side_effect=ScopedDerivabilityError(report),
    ):
        result = run_semantic_action_pipeline(
            run_id="structured-derivability-rejection",
            requirement_environment=base_environment(),
            semantic_action_plan=base_plan(),
            config=SemanticActionPipelineConfig(
                tamarin=str(adapter(tmp_path)),
                artifact_dir=tmp_path / "artifacts",
            ),
        )

    assert result["status"] == "deterministic_compilation_rejected"
    assert result["diagnostic"]["code"] == (
        "compiler.scoped_derivability_rejected"
    )
    assert result["diagnostic"]["derivability"] == report


def test_pipeline_resolves_relative_tamarin_before_changing_child_cwd(
    tmp_path: Path,
    monkeypatch,
) -> None:
    tamarin = adapter(tmp_path)
    monkeypatch.chdir(tmp_path)
    result = run_semantic_action_pipeline(
        run_id="relative-tamarin",
        requirement_environment=base_environment(),
        semantic_action_plan=base_plan(),
        config=SemanticActionPipelineConfig(
            tamarin=tamarin.name,
            artifact_dir=Path("artifacts"),
        ),
    )
    assert result["status"] == "semantic_fidelity_required"
    assert result["rule_seal_report"]["passed"] is True
    assert result["static_check"]["status"] == "passed"
    assert result["executability_proved"] is True
    assert result["security_goal_proved"] is True


def test_pipeline_binds_one_bounded_derivation_timeout_to_every_tamarin_layer(
    tmp_path: Path,
) -> None:
    result = run_semantic_action_pipeline(
        run_id="explicit-derivation-timeout",
        requirement_environment=base_environment(),
        semantic_action_plan=base_plan(),
        config=SemanticActionPipelineConfig(
            tamarin=str(adapter(tmp_path)),
            artifact_dir=tmp_path / "artifacts",
            rule_seal_timeout_seconds=80.0,
            static_timeout_seconds=90.0,
            proof_timeout_seconds=100.0,
            derivation_check_timeout_seconds=77,
        ),
    )
    expected = "--derivcheck-timeout=77"
    verifier = result["verifier_configuration"]
    assert verifier["effective_derivation_check_timeout_seconds"] == 77
    assert verifier["extra_args"] == [expected]
    assert all(
        expected in row["check"]["command"]
        for row in result["rule_seal_report"]["checkpoints"]
    )
    assert expected in result["static_check"]["command"]
    assert all(expected in row["command"] for row in result["proofs"])


def test_pipeline_bounds_derivation_timeout_below_smallest_outer_budget(
    tmp_path: Path,
) -> None:
    result = run_semantic_action_pipeline(
        run_id="bounded-derivation-timeout",
        requirement_environment=base_environment(),
        semantic_action_plan=base_plan(),
        config=SemanticActionPipelineConfig(
            tamarin=str(adapter(tmp_path)),
            artifact_dir=tmp_path / "artifacts",
            rule_seal_timeout_seconds=31.0,
            static_timeout_seconds=50.0,
            proof_timeout_seconds=60.0,
            derivation_check_timeout_seconds=120,
        ),
    )
    assert result["verifier_configuration"]["effective_derivation_check_timeout_seconds"] == 30
    assert result["verifier_configuration"]["extra_args"] == ["--derivcheck-timeout=30"]


def test_pipeline_preserves_legacy_fidelity_diagnostics_without_strict_host_context(tmp_path: Path) -> None:
    evaluator_id = "independent-fixture-evaluator/1"
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    def evaluator(environment, projection):
        return make_semantic_action_fidelity_evidence(
            semantic_action_fidelity_binding(projection),
            checks={name: True for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS},
            evaluator=evaluator_id,
            signing_private_key=private_pem,
            evaluation_report_sha256="a" * 64,
        )

    result = run_semantic_action_pipeline(
        run_id="trusted-fidelity",
        requirement_environment=base_environment(),
        semantic_action_plan=base_plan(),
        config=SemanticActionPipelineConfig(
            tamarin=str(adapter(tmp_path)),
            artifact_dir=tmp_path / "artifacts",
            trusted_fidelity_evaluators={evaluator_id: public_pem},
        ),
        fidelity_evaluator=evaluator,
        frozen_properties=compile_semantic_action_plan(base_plan(), base_environment())["compiled_protocol"]["property_ast"]["properties"],
    )
    assert result["accepted"] is False
    assert result["unified_verdict"]["status"] == "needs_revalidation"
    assert result["proof_diagnostics"]["semantic_fidelity_passed"] is True
    assert result["executability_proved"] is True
    assert result["security_goal_proved"] is True
    # This legacy fixture has no explicit attacker/initialization contract.
    # Its old diagnostic proof flags remain available, while the new kernel
    # profile correctly prevents an execution-level verified label.
    assert result["status"] == "experimental_refinement_required"
    assert result["canonical_kernel_check"]["status"] == "unsupported"
    assert "canonical_kernel.unsupported_profile" in result["certification_blockers"]
    assert result["rule_seal_report"]["passed"] is True
    assert len(result["proofs"]) == 2
    assert all(row["status"] == "verified" for row in result["proofs"])


def test_pipeline_rejects_forged_evaluator_id_even_when_all_checks_claim_pass(tmp_path: Path) -> None:
    trusted_private = Ed25519PrivateKey.generate()
    attacker_private = Ed25519PrivateKey.generate()
    trusted_public = trusted_private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    attacker_pem = attacker_private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    def evaluator(environment, projection):
        return make_semantic_action_fidelity_evidence(
            semantic_action_fidelity_binding(projection),
            checks={name: True for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS},
            evaluator="trusted-evaluator",
            signing_private_key=attacker_pem,
            evaluation_report_sha256="c" * 64,
        )

    result = run_semantic_action_pipeline(
        run_id="forged-fidelity",
        requirement_environment=base_environment(),
        semantic_action_plan=base_plan(),
        config=SemanticActionPipelineConfig(
            tamarin=str(adapter(tmp_path)),
            artifact_dir=tmp_path / "artifacts",
            trusted_fidelity_evaluators={"trusted-evaluator": trusted_public},
        ),
        fidelity_evaluator=evaluator,
    )
    assert result["accepted"] is False
    assert result["semantic_fidelity_passed"] is False
    codes = {row["code"] for row in result["semantic_fidelity"]["violations"]}
    assert "fidelity.evaluator_key_binding" in codes
    assert "fidelity.signature" in codes


def test_pipeline_rejects_semantic_error_before_tamarin(tmp_path: Path) -> None:
    plan = base_plan()
    plan["steps"][1]["operations"].pop(1)
    result = run_semantic_action_pipeline(
        run_id="bad-scope",
        requirement_environment=base_environment(),
        semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(
            tamarin=str(tmp_path / "must-not-exist"),
            artifact_dir=tmp_path / "artifacts",
        ),
    )
    assert result["status"] == "semantic_action_rejected"
    assert result["diagnostic"]["code"] == "scope.unbound_value"
    assert result["accepted"] is False


def test_rule_seal_failure_maps_to_a_conservative_step_not_root_cause(tmp_path: Path) -> None:
    seal = {
        "passed": False,
        "status": "rule_rejected",
        "first_rejection": {
            "phase": "tamarin_rule_seal",
            "rule_name": "Step_AliceResponse",
            "diagnostic": "fixture rejection",
        },
    }
    with patch(
        "sylph_tr.benchmark.semantic_action_pipeline.seal_compiled_protocol_rules",
        return_value=seal,
    ):
        result = run_semantic_action_pipeline(
            run_id="rule-seal-scope",
            requirement_environment=base_environment(),
            semantic_action_plan=base_plan(),
            config=SemanticActionPipelineConfig(
                tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path / "artifacts"
            ),
        )
    scope = result["repair_scope"]
    assert result["status"] == "rule_seal_rejected"
    assert scope["claim"] == "conservative_related_range_not_root_cause"
    assert scope["candidate_step_ids"] == ["AliceResponse"]
    assert scope["selected_step_id"] == "AliceResponse"
    assert scope["minimality_claim"] == "none"


def test_falsified_proof_maps_attack_rule_cases_and_property_events(tmp_path: Path) -> None:
    def proof_result(_path, lemma, quantifier, _config):
        status = "verified" if lemma == "HostDerivedExecutability" else "falsified"
        return ProofResult(
            lemma=lemma,
            trace_quantifier=quantifier,
            status=status,
            return_code=0,
            duration_seconds=0.01,
            steps=1,
            command=[_config.tamarin, _path.name, f"--prove={lemma}", "--quit-on-warning", *_config.extra_args],
            diagnostic=f"{lemma}: {status}",
            stdout=f"{lemma} ({quantifier}): {status} (1 steps)\n",
            stderr="",
            output_truncated=False,
            runtime_identity=execution_runtime_identity(_config.tamarin),
            execution_command=[_config.tamarin, _path.name, f"--prove={lemma}", "--quit-on-warning", *_config.extra_args],
            attack_trace=(
                {
                    "schema_version": "sylph-tr.tamarin-attack-evidence/1.0",
                    "lemma": lemma,
                    "verdict": "falsified",
                    "rule_sequence": ["Step_AliceResponse", "Step_BobAccept"],
                    "rule_case_sequence": ["Step_AliceResponse", "Step_BobAccept"],
                }
                if status == "falsified"
                else None
            ),
        )

    with patch(
        "sylph_tr.verification.resumable_proofs.run_proof",
        side_effect=proof_result,
    ):
        result = run_semantic_action_pipeline(
            run_id="proof-scope",
            requirement_environment=base_environment(),
            semantic_action_plan=base_plan(),
            config=SemanticActionPipelineConfig(
                tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path / "artifacts"
            ),
        )
    scope = result["repair_scope"]
    assert result["status"] == "proof_rejected"
    assert scope["failed_lemmas"] == ["InjectiveAgreement"]
    assert scope["candidate_step_ids"] == ["AliceResponse", "BobAccept"]
    assert scope["selected_step_id"] == "BobAccept"
    assert scope["selection_basis"] == "property_obligation_sink_in_attack_trace"
