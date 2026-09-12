"""Fail-closed evidence validation for the legacy workflow's strict endpoint.

Contracts and evaluator keys are host-owned inputs, never loaded from candidate
result dictionaries. Hashes detect drift, not provenance: an allowlisted
independent evaluator signs the review binding the exact task, Property AST,
model, and raw proof report. That evaluator and the host proof runner remain in
the trusted computing base. This is not a cryptographic proof checker.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.generation.property_ast import compile_property_ast
from sylph_tr.verification.proofs import ProofStatus, classify_proof_output
from sylph_tr.benchmark.paper_b_security_endpoint import _validate_semantic_fidelity_evidence

WORKFLOW_ACCEPTANCE_SCHEMA = "sylph-tr.workflow-acceptance-evidence/1.0"
WORKFLOW_CONTRACT_SCHEMA = "sylph-tr.workflow-security-contract/1.0"
BOUND_PROOF_REPORT_SCHEMA = "sylph-tr.bound-proof-report/1.0"
FIDELITY_REVIEW_SCHEMA = "sylph-tr.workflow-fidelity-review/1.0"


def _frozen_formulas_present(model: str, property_ast: Mapping[str, Any],
                             protocol_ir: Any, targets: Mapping[str, Any]) -> bool:
    """Check this compiler's canonical lemma surface, not arbitrary Tamarin.

    This deliberately accepts exact compiler-emitted formulas, not purported
    equivalent rewrites. Commented copies cannot substitute for declarations.
    It is a drift check, not full parser/semantics refinement.
    """
    if not isinstance(protocol_ir, Mapping):
        return False
    try:
        compiled = compile_property_ast(property_ast, protocol_ir, expected_lemmas=list(targets))
    except (TypeError, ValueError):
        # Persisted external JSON may have invalid shapes even before the
        # compiler's own schema diagnostics can be constructed.
        return False
    if not compiled["passed"]:
        return False
    literal_or_comment = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|//[^\r\n]*|/\*[\s\S]*?\*/")
    uncommented = literal_or_comment.sub(
        lambda match: " " if match.group().startswith(("//", "/*")) else match.group(), model)
    for unit, rendered in zip(compiled["lemma_units"], compiled["rendered_lemmas"], strict=True):
        name = unit["name"]
        if targets[name]["trace_quantifier"] != unit["trace_quantifier"]:
            return False
        declarations = list(re.finditer(rf"(?m)^[ \t]*lemma[ \t]+{re.escape(name)}\b", uncommented))
        if len(declarations) != 1 or not uncommented[declarations[0].start():].lstrip().startswith(rendered):
            return False
    return True


def workflow_fidelity_bundle(contract: Mapping[str, Any]) -> dict[str, Any]:
    """Bundle for the existing independent-evaluator Ed25519 signing API.

    This helper does not approve a contract or confer authority on its caller.
    Validation always receives the frozen contract separately from evidence.
    """
    return {"security_contract_sha256": canonical_sha256(contract),
            "required_fidelity_checks": list(contract.get("required_fidelity_checks", []))}


def _targets(contract: Mapping[str, Any]) -> dict[str, dict[str, str]] | None:
    rows = contract.get("required_lemmas")
    if not isinstance(rows, list) or not rows:
        return None
    targets: dict[str, dict[str, str]] = {}
    for row in rows:
        if not isinstance(row, Mapping) or set(row) != {"lemma", "trace_quantifier", "kind"}:
            return None
        name = row.get("lemma")
        kind = row.get("kind")
        if not isinstance(kind, str):
            return None
        expected_quantifier = {"executability": "exists-trace", "security_goal": "all-traces"}.get(kind)
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name)
                or name in targets or expected_quantifier is None
                or row.get("trace_quantifier") != expected_quantifier):
            return None
        targets[name] = dict(row)
    if {row["kind"] for row in targets.values()} != {"executability", "security_goal"}:
        return None
    return targets


def validate_workflow_endpoint_evidence(
    result: Mapping[str, Any], input_packet: Mapping[str, Any], *,
    frozen_security_contract: Mapping[str, Any] | None,
    trusted_fidelity_evaluators: Mapping[str, str | bytes] | None,
) -> bool:
    """Re-derive the three endpoints from frozen obligations and bound evidence."""
    contract = frozen_security_contract
    if not isinstance(contract, Mapping) or contract.get("schema_version") != WORKFLOW_CONTRACT_SCHEMA:
        return False
    if result.get("acceptance_evidence_schema_version") != WORKFLOW_ACCEPTANCE_SCHEMA:
        return False
    if not all(result.get(name) is True for name in
               ("semantic_fidelity_passed", "executability_proved", "security_goal_proved")):
        return False
    strict = result.get("strict_acceptance")
    if (not isinstance(strict, Mapping) or strict.get("schema_version") != "sylph-tr.strict-acceptance/1.0"
            or strict.get("passed") is not True):
        return False
    checks = strict.get("checks")
    if (not isinstance(checks, Mapping) or not checks or not all(value is True for value in checks.values())
            or strict.get("report_sha256") != canonical_sha256(checks)):
        return False
    required_checks = contract.get("required_fidelity_checks")
    if (not isinstance(required_checks, list) or not required_checks
            or any(not isinstance(name, str) or not name for name in required_checks)
            or len(set(required_checks)) != len(required_checks)):
        return False
    targets = _targets(contract)
    model = result.get("model_spthy")
    property_ast = result.get("property_ast")
    if not targets or not isinstance(model, str) or not model or not isinstance(property_ast, Mapping):
        return False
    property_payload = {key: value for key, value in property_ast.items() if key != "property_ast_sha256"}
    property_hash = canonical_sha256(property_payload)
    input_hash = canonical_sha256(input_packet)
    model_hash = text_sha256(model)
    if (contract.get("input_sha256") != input_hash or contract.get("property_ast_sha256") != property_hash
            or property_ast.get("property_ast_sha256", property_hash) != property_hash):
        return False
    if not _frozen_formulas_present(model, property_payload, result.get("confirmed_ir"), targets):
        return False
    properties = property_ast.get("properties")
    if not isinstance(properties, list) or len(properties) != len(targets):
        return False
    property_names: set[str] = set()
    for row in properties:
        if not isinstance(row, Mapping):
            return False
        name = row.get("lemma_name")
        if not isinstance(name, str) or name in property_names or name not in targets:
            return False
        property_names.add(name)
        kind = "executability" if row.get("kind") in {"reachability", "executability"} else "security_goal"
        if targets[name]["kind"] != kind:
            return False
    report = result.get("verification")
    if (not isinstance(report, Mapping) or report.get("schema_version") != BOUND_PROOF_REPORT_SCHEMA
            or type(report.get("return_code")) is not int or report.get("return_code") != 0
            or report.get("status", "verified") != "verified"
            or report.get("model_sha256") != model_hash):
        return False
    rows = report.get("proofs")
    if not isinstance(rows, list) or len(rows) != len(targets):
        return False
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, Mapping):
            return False
        name = row.get("lemma")
        if not isinstance(name, str) or name in seen or name not in targets:
            return False
        seen.add(name)
        quantifier = targets[name]["trace_quantifier"]
        if (row.get("model_sha256") != model_hash or row.get("trace_quantifier") != quantifier
                or row.get("status") != "verified" or type(row.get("return_code")) is not int
                or row.get("return_code") != 0 or row.get("output_truncated") is not False
                or not isinstance(row.get("stdout"), str) or not isinstance(row.get("stderr"), str)):
            return False
        parsed, _, _ = classify_proof_output(name, quantifier, row["return_code"], row["stdout"], row["stderr"])
        if parsed != ProofStatus.VERIFIED:
            return False
    review = result.get("semantic_fidelity_report")
    if not isinstance(review, Mapping) or review.get("schema_version") != FIDELITY_REVIEW_SCHEMA:
        return False
    bindings = {"input_sha256": input_hash, "property_ast_sha256": property_hash,
                "model_sha256": model_hash, "verification_report_sha256": canonical_sha256(report),
                "security_contract_sha256": canonical_sha256(contract)}
    if any(review.get(key) != value for key, value in bindings.items()):
        return False
    evidence = result.get("semantic_fidelity_evidence")
    if not isinstance(evidence, Mapping) or evidence.get("evaluation_report_sha256") != canonical_sha256(review):
        return False
    fidelity = _validate_semantic_fidelity_evidence(
        evidence, source_sha256=model_hash, bundle=workflow_fidelity_bundle(contract),
        trusted_evaluator_public_keys=trusted_fidelity_evaluators)
    return fidelity["passed"] is True
