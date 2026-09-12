"""Development-only, fresh Tamarin-to-workflow-evidence acceptance regression.

The ephemeral test reviewer exercises signature/binding mechanics. It is not an
independent expert judgment, production certification, or a generator endpoint.
No existing experiments, proof caches, certificates or allowlists are changed.
"""

from __future__ import annotations

import argparse
from copy import deepcopy
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from sylph_tr.benchmark import workflow_evidence as evidence_module  # noqa: E402
from sylph_tr.benchmark.call_evidence import model_call_evidence_root  # noqa: E402
from sylph_tr.benchmark.paper_b_security_endpoint import make_semantic_fidelity_evidence  # noqa: E402
from sylph_tr.benchmark.workflow_projection import workflow_acceptance  # noqa: E402
from sylph_tr.generation import property_ast as compiler  # noqa: E402
from sylph_tr.hashing import canonical_sha256, text_sha256  # noqa: E402
from sylph_tr.obligations import GATE_ORDER, layered_constraint_summary  # noqa: E402
from sylph_tr.verification.checker import CheckConfig, check_file  # noqa: E402
from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint  # noqa: E402
from sylph_tr.verification.proofs import ProofConfig, run_proof  # noqa: E402


def write_json(path: Path, value) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")


def write_text(path: Path, value: str) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(value)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inputs() -> tuple[dict, dict, dict]:
    packet = {
        "natural_language": "Alice generates a fresh nonce, records completion, and never sends the nonce to the network.",
        "security_goals": ["nonce remains secret"],
        "threat_model": "Active Dolev-Yao network; no compromise rules; nonce remains local.",
    }
    ir = {
        "messages": [],
        "action_facts": [{"name": name, "arity": 1, "parameters": ["n"]} for name in ("Target", "Secret")],
        "goal_lemma_map": [{"goal": "nonce remains secret", "lemma": "Secrecy"}],
    }
    document = {"schema_version": "1.0", "properties": [
        {"kind": "reachability", "lemma_name": "Executable", "goal": None,
         "events": [{"action": "Target", "arguments": ["n"]}], "ordered": False},
        {"kind": "secrecy", "lemma_name": "Secrecy", "goal": "nonce remains secret",
         "secret_event": {"action": "Secret", "arguments": ["n"]}, "secret_variable": "n",
         "compromise_exceptions": []},
    ]}
    return packet, ir, document


def build_result(packet: dict, ir: dict, document: dict, source: str, proofs: list[dict],
                 toolchain: dict, private_key: bytes, reviewer: str) -> tuple[dict, dict]:
    """Assemble new development evidence; no production issuance authority."""
    model_hash = text_sha256(source)
    bound = {"source_packet": packet, "source_packet_sha256": canonical_sha256(packet), "interpretation": ir}
    graph_hash = canonical_sha256({"development_graph": "three-endpoint-evidence-test", "input": packet})
    contract = {
        "schema_version": evidence_module.WORKFLOW_CONTRACT_SCHEMA,
        "input_sha256": canonical_sha256(packet), "property_ast_sha256": canonical_sha256(document),
        "required_lemmas": [
            {"lemma": "Executable", "trace_quantifier": "exists-trace", "kind": "executability"},
            {"lemma": "Secrecy", "trace_quantifier": "all-traces", "kind": "security_goal"}],
        "required_fidelity_checks": ["role_binding", "threat_model_alignment"],
    }
    checks = {"real_tamarin_success": all(row["status"] == "verified" for row in proofs),
              "certificate_source_bound": all(row["model_sha256"] == model_hash for row in proofs)}
    result = {
        "acceptance_evidence_schema_version": evidence_module.WORKFLOW_ACCEPTANCE_SCHEMA,
        "workflow_id": uuid4().hex[:24], "round_index": 1, "model_calls": 0,
        "model_call_evidence_schema_version": "2.0", "model_call_records": [],
        "model_call_evidence_root_sha256": model_call_evidence_root([]),
        "semantic_fidelity_passed": True, "executability_proved": proofs[0]["status"] == "verified",
        "security_goal_proved": proofs[1]["status"] == "verified",
        "confirmed_ir": ir, "bound_ir": bound, "property_ast": document,
        "model_spthy": source, "graph_hash": graph_hash,
        "requirement_analysis": {"development_only": True, "input_sha256": canonical_sha256(packet)},
        "protocol_intent": {"local_secret": True}, "protocol_dsl": {"protocol_id": "WorkflowEvidenceDevelopment"},
        "tamarin_plan": {"rules": ["Start"]}, "rule_ast": {"rules": [{"name": "Start"}]},
        "retrieval": {"corpus_hash": None}, "rag_evidence": {},
        "strict_acceptance": {"schema_version": "sylph-tr.strict-acceptance/1.0", "passed": all(checks.values()),
                              "checks": checks, "report_sha256": canonical_sha256(checks)},
        "verification": {"schema_version": evidence_module.BOUND_PROOF_REPORT_SCHEMA, "model_sha256": model_hash,
                         "return_code": 0 if all(row["return_code"] == 0 for row in proofs) else 1,
                         "proofs": proofs, "toolchain_sha256": canonical_sha256(toolchain)},
        "attempt": {"attempt_id": uuid4().hex[:24], "graph_hash": graph_hash, "accepted": True,
                    "missing_leaf_obligations": [], "certification": {"accepted": True, "development_only": True},
                    "artifacts": {"source_sha256": text_sha256(packet["natural_language"]),
                                  "ir_sha256": canonical_sha256(bound), "model_sha256": model_hash}},
    }
    result["constraint_gates"] = [
        {"schema_version": "sylph-tr.constraint-gate/1.0", "gate_id": gate, "passed": True,
         "constraints_checked": [gate], "violations": [], "candidate_hash": model_hash,
         "evidence": [{"kind": "development_fixture_not_production_gate_certification"}]}
        for gate in GATE_ORDER]
    result["layered_constraint_report"] = layered_constraint_summary(result["constraint_gates"])
    result["compiler_report"] = {"dsl_sha256": canonical_sha256(result["protocol_dsl"]),
        "plan_sha256": canonical_sha256(result["tamarin_plan"]), "rule_ast_sha256": canonical_sha256(result["rule_ast"]),
        "property_ast_sha256": canonical_sha256(document), "model_sha256": model_hash}
    bindings = {
        "input_sha256": canonical_sha256(packet), "source_sha256": text_sha256(packet["natural_language"]),
        "requirement_analysis_sha256": canonical_sha256(result["requirement_analysis"]),
        "protocol_intent_sha256": canonical_sha256(result["protocol_intent"]),
        "protocol_dsl_sha256": canonical_sha256(result["protocol_dsl"]),
        "tamarin_plan_sha256": canonical_sha256(result["tamarin_plan"]), "rule_ast_sha256": canonical_sha256(result["rule_ast"]),
        "property_ast_sha256": canonical_sha256(document), "model_sha256": model_hash,
        "verification_report_sha256": canonical_sha256(result["verification"]), "rag_corpus_hash": None,
        "knowledge_graph_hash": None, "protocol_semantic_graph_hash": None, "obligation_graph_hash": graph_hash,
        "model_call_evidence_root_sha256": result["model_call_evidence_root_sha256"],
    }
    result["artifact_bindings"] = bindings
    result["artifact_bindings_sha256"] = canonical_sha256(bindings)
    chain = {"schema_version": "sylph-tr.certificate-evidence-chain/1.0", "workflow_id": result["workflow_id"],
             "round": 1, "attempt_id": result["attempt"]["attempt_id"], "graph_hash": graph_hash,
             "artifact_bindings_sha256": result["artifact_bindings_sha256"],
             "model_call_evidence_root_sha256": result["model_call_evidence_root_sha256"],
             "verification_report_sha256": canonical_sha256(result["verification"])}
    result["certificate_evidence_chain"] = chain
    result["certificate_evidence_chain_sha256"] = canonical_sha256(chain)
    review = {"schema_version": evidence_module.FIDELITY_REVIEW_SCHEMA, "input_sha256": canonical_sha256(packet),
              "property_ast_sha256": canonical_sha256(document), "model_sha256": model_hash,
              "verification_report_sha256": canonical_sha256(result["verification"]),
              "security_contract_sha256": canonical_sha256(contract),
              "review": "TEST REVIEWER ONLY: signature and binding integration, not independent expert semantic review."}
    result["semantic_fidelity_report"] = review
    result["semantic_fidelity_evidence"] = make_semantic_fidelity_evidence(
        source, evidence_module.workflow_fidelity_bundle(contract),
        checks={name: True for name in contract["required_fidelity_checks"]}, evaluator=reviewer,
        signing_private_key=private_key, evaluation_report_sha256=canonical_sha256(review))
    return result, contract


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tamarin", default=str(ROOT / "tools/environment/tamarin-wsl.cmd"))
    args = parser.parse_args()
    for module in (compiler, evidence_module):
        if not Path(module.__file__).resolve().is_relative_to(ROOT / "src"):
            raise RuntimeError("imports must originate from workspace/src, not an installed checkout")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder = ROOT / "artifacts/security-verdict-hardening-20260905" / f"real-workflow-{stamp}-{uuid4().hex[:8]}"
    folder.mkdir(parents=True, exist_ok=False)
    paths = [Path(__file__).resolve(), *[ROOT / "src/sylph_tr" / path for path in (
        "benchmark/workflow_evidence.py", "benchmark/workflow_projection.py", "benchmark/paper_b_security_endpoint.py",
        "generation/property_ast.py", "generation/tamarin_ast.py", "verification/proofs.py",
        "verification/checker.py", "verification/environment.py")]]
    before = {str(path.relative_to(ROOT)): sha256(path) for path in paths}
    toolchain = collect_proof_toolchain_fingerprint(args.tamarin)
    write_json(folder / "toolchain.json", toolchain)
    runtime = toolchain.get("runtime", {})
    if (toolchain.get("verified_identity") is not True or runtime.get("tamarin_version") != "1.12.0"
            or runtime.get("maude_version") != "3.2.1"):
        write_json(folder / "report.json", {"passed": False, "reason": "supported existing toolchain unavailable",
                                           "fresh_proof_calls": 0, "toolchain": toolchain})
        print(json.dumps({"passed": False, "output": str(folder), "reason": "toolchain"}, ensure_ascii=False))
        return 2
    packet, ir, document = inputs()
    compiled = compiler.compile_property_ast(document, ir, expected_lemmas=["Executable", "Secrecy"])
    if not compiled["passed"]:
        raise RuntimeError(f"Compilation rejected: {compiled['violations']}")
    source = ('theory WorkflowEvidenceDevelopment\nbegin\n\n'
              'rule Start:\n  [ Fr(~n) ] --[ Target(~n), Secret(~n) ]-> []\n\n'
              + "\n\n".join(compiled["rendered_lemmas"]) + "\n\nend\n")
    model = folder / "model.spthy"
    write_text(model, source)
    model_hash = sha256(model)
    write_json(folder / "input-packet.json", packet)
    write_json(folder / "property-ast.json", document)
    write_json(folder / "protocol-ir-declarations.json", ir)
    write_json(folder / "compilation.json", compiled)
    static = asdict(check_file(model, CheckConfig(tamarin=args.tamarin, timeout_seconds=60,
                    extra_args=("--derivcheck-timeout=59",), max_output_chars=0)))
    write_json(folder / "static.json", static)
    static_passed = static["status"] == "passed" and static["return_code"] == 0 and static["output_truncated"] is False
    proofs = []
    for lemma, quantifier in (("Executable", "exists-trace"), ("Secrecy", "all-traces")):
        raw = asdict(run_proof(model, lemma, quantifier, ProofConfig(tamarin=args.tamarin,
                     timeout_seconds=60, extra_args=("--derivcheck-timeout=59",), max_output_chars=0)))
        row = {**raw, "model_sha256": model_hash, "toolchain_sha256": canonical_sha256(toolchain),
               "stdout_sha256": text_sha256(raw["stdout"]), "stderr_sha256": text_sha256(raw["stderr"]),
               "execution_kind": "fresh_process_no_cache", "working_directory": str(folder), "timeout_seconds": 60}
        write_json(folder / f"{lemma}.json", row)
        write_text(folder / f"{lemma}.stdout.txt", raw["stdout"])
        write_text(folder / f"{lemma}.stderr.txt", raw["stderr"])
        proofs.append(row)
        print(f"{lemma}: {raw['status']} exit={raw['return_code']}", flush=True)
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption())
    reviewer = "ephemeral-development-reviewer-" + uuid4().hex[:8]
    public_pem = private.public_key().public_bytes(serialization.Encoding.PEM,
                                                serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    trust = {reviewer: public_pem}
    result, contract = build_result(packet, ir, document, source, proofs, toolchain, private_pem, reviewer)
    # Private key is never persisted or added to a configured trust store.
    del private, private_pem
    write_json(folder / "test-reviewer-public-allowlist.json", trust)
    write_json(folder / "frozen-security-contract.json", contract)
    write_json(folder / "current-evidence.json", result)
    cases = [("valid_current_evidence", result, packet, trust, True)]
    changed = deepcopy(result); changed.pop("artifact_bindings")
    cases.append(("deleted_bindings", changed, packet, trust, False))
    changed = deepcopy(result); changed["model_spthy"] += "// different candidate\n"
    cases.append(("cross_candidate", changed, packet, trust, False))
    cases.append(("untrusted_reviewer", result, packet, {}, False))
    cases.append(("cross_task", result, {**packet, "security_goals": ["different task"]}, trust, False))
    for endpoint in ("semantic_fidelity_passed", "executability_proved", "security_goal_proved"):
        changed = deepcopy(result); changed[endpoint] = False
        cases.append(("false_" + endpoint, changed, packet, trust, False))
    evaluations = []
    # Counting wrapper forwards every call to the real parser unchanged.
    with patch.object(evidence_module, "classify_proof_output", wraps=evidence_module.classify_proof_output) as counter:
        for name, candidate, task_packet, allowlist, expected in cases:
            observed = workflow_acceptance(candidate, task_packet,
                trusted_fidelity_evaluators=allowlist, frozen_security_contract=contract)
            evaluations.append({"case": name, "expected": expected, "observed": observed, "matched": observed is expected,
                                "candidate_packet_sha256": canonical_sha256(candidate)})
        reclassifications = counter.call_count
    after = {str(path.relative_to(ROOT)): sha256(path) for path in paths}
    toolchain_after = collect_proof_toolchain_fingerprint(args.tamarin)
    passed = (static_passed and all(row["status"] == "verified" and row["return_code"] == 0 for row in proofs)
              and all(row["matched"] for row in evaluations) and sha256(model) == model_hash
              and before == after and toolchain == toolchain_after)
    report = {"schema_version": "sylph-tr.workflow-evidence-real-regression/1.0", "passed": passed,
              "output": str(folder), "fresh_static_calls": 1, "fresh_proof_calls": 2, "cached_proof_reuse": 0,
              "acceptance_evaluation_calls": len(evaluations), "output_reclassification_calls": reclassifications,
              "toolchain_fingerprint_collections": 2, "llm_calls": 0, "evaluations": evaluations,
              "static_passed": static_passed, "model_sha256": model_hash, "source_stable": before == after,
              "toolchain_stable": toolchain == toolchain_after, "source_sha256_before": before,
              "source_sha256_after": after, "toolchain_sha256": canonical_sha256(toolchain),
              "compiler_import_path": str(Path(compiler.__file__).resolve()),
              "verdict_import_path": str(Path(evidence_module.__file__).resolve()),
              "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "boundary": "Real Tamarin proof output and test-key signature/binding integration only. Gate/closure and reviewer fixtures are development-only, not production certification or independent expert fidelity review."}
    write_json(folder / "report.json", report)
    print(json.dumps({"passed": passed, "output": str(folder), "fresh_proof_calls": 2,
                      "output_reclassification_calls": reclassifications, "cases": evaluations}, ensure_ascii=False), flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
