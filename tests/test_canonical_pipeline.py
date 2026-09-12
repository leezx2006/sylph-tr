from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import stat
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sylph_tr.benchmark.canonical_pipeline import (
    CanonicalPipelineConfig,
    run_canonical_pipeline,
)
from sylph_tr.benchmark.paper_b_security_endpoint import (
    make_semantic_fidelity_evidence,
    paper_b_required_actions_v2,
)
from sylph_tr.generation.direct_tamarin_actions import (
    DIRECT_ACTION_SCHEMA,
    DecisionStatus,
    apply_direct_action,
    contract_covered,
)
from sylph_tr.generation.direct_tamarin_generator import (
    RequiredActionSpec,
    ScriptedDirectModel,
)
from sylph_tr.generation.online_constraint_engine import ProofBackedConstraintEngine
from sylph_tr.generation.producer_consumer_graph import linear_premises_produced
from sylph_tr.generation.stable_certificates import static_good, verify_stable_certificate
from sylph_tr.generation.verifier_conditioned_rag import RetrievalScope, VerifierConditionedRag


ROOT = Path(__file__).resolve().parents[1]
FAKE_TAMARIN = ROOT / "tests" / "fake_tamarin.py"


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


def _action(operation_kind: str, **parameters):
    return {"schema_version": DIRECT_ACTION_SCHEMA, "kind": operation_kind, "parameters": parameters}


class _Kernel:
    def commit_allowed(self, state, fragment):
        return apply_direct_action(state, _action("SealRule")).status is DecisionStatus.ACCEPT

    def ready_to_finish(self, state):
        return state.draft_rule is None and not state.open_obligations and static_good(state) and linear_premises_produced(state)

    def contract_covered(self, state):
        return contract_covered(state)

    def verify_certificate(self, state, certificate):
        return verify_stable_certificate(state, certificate)


class _RagBackend:
    def retrieve(self, **kwargs):
        return {
            "schema_version": "test/1.0",
            "retriever": "fake",
            "corpus_hash": "c" * 64,
            "hits": [{
                "chunk_id": "safe",
                "source_path": "knowledge/safe.json",
                "source_sha256": "a" * 64,
                "context_type": "code_example",
                "title": "safe",
                "text": "typed event construction",
                "governance": {"generation_allowed": True},
            }],
        }


def test_canonical_pipeline_accepts_only_the_three_proof_endpoint() -> None:
    task = {
        "task_id": "canonical-test",
        "security_interface_version": "2.0",
        "security_properties": ["executability", "authentication"],
    }
    task["required_actions"] = paper_b_required_actions_v2(task)
    required = [RequiredActionSpec(row["name"], row["arity"]) for row in task["required_actions"]]
    script = []
    for fact_id, row in enumerate(task["required_actions"], 1):
        script.append(_action("DeclareFact", fact_id=fact_id, name=row["name"], arity=row["arity"], persistent=False, kind="ordinary"))
    script.append(_action("OpenRule", rule_id=1, name="HonestTrace"))
    for fact_id, row in enumerate(task["required_actions"], 1):
        script.append(_action("AddAction", fact_id=fact_id, arguments=[{"kind": "public_constant", "constant_id": index} for index in range(row["arity"])]))
    script.extend([_action("SealRule"), _action("Finish")])
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public_pem = private_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    evaluator = "canonical-test-oracle/1"

    def evidence(source, bundle):
        checks = {name: True for name in bundle["required_fidelity_checks"]}
        return make_semantic_fidelity_evidence(
            source,
            bundle,
            checks=checks,
            evaluator=evaluator,
            signing_private_key=private_pem,
            evaluation_report_sha256=hashlib.sha256(b"independent-report").hexdigest(),
        )

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        result = run_canonical_pipeline(
            run_id="canonical-test",
            theory_name="CanonicalTest",
            natural_language_requirement="Authenticate both peers.",
            task=task,
            required_actions=required,
            model=ScriptedDirectModel(script),
            engine=ProofBackedConstraintEngine(_Kernel()),
            retriever=VerifierConditionedRag(_RagBackend()),
            retrieval_scope=RetrievalScope(
                evaluation_case_id="canonical-test",
                excluded_source_sha256=("f" * 64,),
                benchmark_isolation_required=True,
            ),
            config=CanonicalPipelineConfig(
                tamarin=str(_adapter(root)),
                artifact_dir=root / "artifacts",
                benchmark_mode=True,
            ),
            fidelity_evidence_provider=evidence,
            trusted_semantic_fidelity_evaluators={evaluator: public_pem},
        )
    assert result["accepted"] is False, result
    assert result["unified_verdict"]["status"] == "needs_revalidation"
    assert result["strict_acceptance"]["passed"] is False
    assert result["status"] == "verified"
    assert result["executability_proved"] is True
    assert result["security_goal_proved"] is True
    assert result["semantic_fidelity_passed"] is True
    assert result["rag_isolation"]["isolation_ready"] is True


def test_canonical_pipeline_fails_closed_without_signed_fidelity() -> None:
    task = {
        "task_id": "canonical-test",
        "security_interface_version": "2.0",
        "security_properties": ["executability", "authentication"],
    }
    task["required_actions"] = paper_b_required_actions_v2(task)
    required = [RequiredActionSpec(row["name"], row["arity"]) for row in task["required_actions"]]
    script = []
    for fact_id, row in enumerate(task["required_actions"], 1):
        script.append(_action("DeclareFact", fact_id=fact_id, name=row["name"], arity=row["arity"], persistent=False, kind="ordinary"))
    script.append(_action("OpenRule", rule_id=1, name="HonestTrace"))
    for fact_id, row in enumerate(task["required_actions"], 1):
        script.append(_action("AddAction", fact_id=fact_id, arguments=[{"kind": "public_constant", "constant_id": index} for index in range(row["arity"])]))
    script.extend([_action("SealRule"), _action("Finish")])
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        result = run_canonical_pipeline(
            run_id="canonical-test",
            theory_name="CanonicalTest",
            natural_language_requirement="Authenticate both peers.",
            task=task,
            required_actions=required,
            model=ScriptedDirectModel(script),
            engine=ProofBackedConstraintEngine(_Kernel()),
            retriever=VerifierConditionedRag(_RagBackend()),
            retrieval_scope=RetrievalScope(
                evaluation_case_id="canonical-test",
                excluded_source_sha256=("f" * 64,),
                benchmark_isolation_required=True,
            ),
            config=CanonicalPipelineConfig(tamarin=str(_adapter(root)), artifact_dir=root / "artifacts", benchmark_mode=True),
        )
    assert result["executability_proved"] is True
    assert result["security_goal_proved"] is True
    assert result["semantic_fidelity_passed"] is False
    assert result["accepted"] is False
    assert result["status"] == "semantic_fidelity_required"
