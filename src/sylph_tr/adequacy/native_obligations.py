"""Generic, fail-closed obligations over ``NativeFragment-v1`` observations."""

from __future__ import annotations

from copy import deepcopy
import hashlib
from typing import Any, Mapping

from .binding_graph import action_producer_coverage
from .contracts import contract_sha256, validate_requirement_contract
from .native_frontend import observe_native_fragment
from .native_ir import canonical_hash, diagnostic, term_identity_fingerprint
from .tamarin_attestation import validate_tamarin_frontend_attestation


NATIVE_OBLIGATION_CERTIFICATE_VERSION = "sylph-tr.native-fragment-certificate/1.0"
SUPPORTED_OBLIGATIONS = frozenset(
    {
        "tamarin_action_producer_coverage",
        "tamarin_positive_trace",
        "action_signature",
        "property_present",
        "state_linearity",
        "compromise_scope",
        "contract_component_policy",
        "native_action_argument",
        "native_formula_action",
        "native_formula_action_absent",
    }
)


def _verdicts(raw: Mapping[str, Any] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in (raw or {}).items():
        if isinstance(value, str):
            result[str(name)] = value.lower()
        elif isinstance(value, Mapping) and isinstance(value.get("verdict"), str):
            result[str(name)] = str(value["verdict"]).lower()
    return result


def _result(obligation: Mapping[str, Any], passed: bool, verdict: str, evidence: Any, diagnostics: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "id": str(obligation.get("id")),
        "kind": str(obligation.get("kind")),
        "passed": bool(passed),
        "verdict": verdict,
        "evidence": deepcopy(evidence),
        "diagnostics": diagnostics,
    }


def _unknown(obligation: Mapping[str, Any], code: str, actual: Any, expected: Any, impact: str) -> dict[str, Any]:
    row = diagnostic(code, f"obligations.{obligation.get('id')}", actual, expected, impact)
    return _result(obligation, False, "unknown", {"actual": actual}, [row])


def evaluate_native_obligation(
    observation: Mapping[str, Any],
    obligation: Mapping[str, Any],
    *,
    verifier_results: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    kind = str(obligation.get("kind"))
    syntax = observation.get("syntax", {})
    graph = observation.get("binding_graph", {})
    verdicts = _verdicts(verifier_results)
    if kind not in SUPPORTED_OBLIGATIONS:
        return _unknown(
            obligation,
            "native.unsupported_obligation",
            kind,
            sorted(SUPPORTED_OBLIGATIONS),
            "No contract-relative claim exists for this evaluator kind.",
        )

    if kind == "tamarin_action_producer_coverage":
        declared = obligation.get("actions")
        if isinstance(declared, list):
            actions = [str(item) for item in declared]
        else:
            actions = sorted(
                {
                    str(ref.get("name"))
                    for lemma in syntax.get("lemmas", [])
                    for ref in lemma.get("action_references", [])
                }
            )
        rows = [action_producer_coverage(graph, action) for action in actions]
        passed = bool(rows) and all(row["passed"] for row in rows)
        diagnostics = [] if passed else [
            diagnostic(
                "native.action_producer_missing",
                f"obligations.{obligation.get('id')}",
                rows,
                "every required action has at least one enumerated rule producer",
                "A universal lemma may verify vacuously when its action guard is never produced.",
                category="fail",
            )
        ]
        return _result(obligation, passed, "pass" if passed else "fail", {"actions": rows}, diagnostics)

    if kind == "tamarin_positive_trace":
        action = obligation.get("required_action")
        eligible = [
            lemma for lemma in syntax.get("lemmas", [])
            if lemma.get("trace_quantifier") == "exists-trace"
            and (not isinstance(action, str) or any(ref.get("name") == action for ref in lemma.get("action_references", [])))
        ]
        require_verified = obligation.get("require_verified", True) is not False
        verified = [str(lemma.get("name")) for lemma in eligible if verdicts.get(str(lemma.get("name"))) == "verified"]
        passed = bool(eligible) and (bool(verified) if require_verified else True)
        if passed:
            verdict = "pass"
        elif require_verified and eligible and not verdicts:
            verdict = "unknown"
        else:
            verdict = "fail"
        evidence = {"eligible": [row.get("name") for row in eligible], "verified": verified, "required_action": action}
        diagnostics = [] if passed else [
            diagnostic(
                "native.positive_trace_unavailable",
                f"obligations.{obligation.get('id')}",
                evidence,
                "a source-bound verified exists-trace lemma",
                "Universal properties alone do not establish a non-vacuous protocol execution.",
                category=verdict,
            )
        ]
        return _result(obligation, passed, verdict, evidence, diagnostics)

    if kind == "action_signature":
        expected = [row for row in obligation.get("expected", []) if isinstance(row, Mapping)]
        evidence_rows = []
        for row in expected:
            action = str(row.get("action", ""))
            arguments = row.get("arguments")
            arity = int(row.get("arity")) if isinstance(row.get("arity"), int) else len(arguments) if isinstance(arguments, list) else None
            evidence_rows.append(action_producer_coverage(graph, action, arity))
        passed = bool(evidence_rows) and all(row["passed"] for row in evidence_rows)
        diagnostics = [] if passed else [
            diagnostic(
                "native.action_signature",
                f"obligations.{obligation.get('id')}",
                evidence_rows,
                "all producers match every required action arity",
                "Checking one producer is insufficient when another acceptance path binds different fields.",
                category="fail",
            )
        ]
        return _result(obligation, passed, "pass" if passed else "fail", {"signatures": evidence_rows}, diagnostics)

    if kind == "property_present":
        requested = str(obligation.get("lemma", obligation.get("property_id", "")))
        lemmas = [row for row in syntax.get("lemmas", []) if row.get("name") == requested]
        if not requested:
            return _unknown(obligation, "native.property_selector_missing", None, "lemma", "A DSL property id has no sound implicit mapping to a native Tamarin lemma.")
        passed = len(lemmas) == 1
        return _result(obligation, passed, "pass" if passed else "fail", {"lemma": requested, "matches": len(lemmas)}, [] if passed else [diagnostic("native.property_missing", f"obligations.{obligation.get('id')}", len(lemmas), 1, "The independently named security property is absent or ambiguous.", category="fail")])

    if kind == "state_linearity":
        state = str(obligation.get("fact", obligation.get("state_id", "")))
        nodes = [node for node in observation.get("state_graph", {}).get("nodes", []) if node.get("name") == state]
        if not state:
            return _unknown(obligation, "native.state_selector_missing", None, "fact", "A DSL state id has no sound implicit mapping to a native fact name.")
        passed = bool(nodes) and all(not node.get("persistent") for node in nodes)
        evidence = {"fact": state, "nodes": nodes}
        return _result(obligation, passed, "pass" if passed else "fail", evidence, [] if passed else [diagnostic("native.state_not_linear", f"obligations.{obligation.get('id')}", evidence, "only linear state facts", "Persistent or missing state does not enforce one-use consumption.", category="fail")])

    if kind == "compromise_scope":
        allowed = {str(item) for item in obligation.get("allowed_exceptions", [])}
        lemma_name = obligation.get("lemma")
        lemmas = [row for row in syntax.get("lemmas", []) if lemma_name is None or row.get("name") == lemma_name]
        if len(lemmas) != 1:
            return _unknown(obligation, "native.compromise_lemma_ambiguous", [row.get("name") for row in lemmas], "one explicitly selected lemma", "The exception boundary cannot be attributed to a unique property.")
        observed = {
            str(ref.get("name"))
            for ref in lemmas[0].get("action_references", [])
            if any(token in str(ref.get("name", "")).lower() for token in ("reveal", "compromise", "corrupt"))
        }
        passed = observed.issubset(allowed)
        evidence = {"allowed": sorted(allowed), "observed": sorted(observed), "lemma": lemmas[0].get("name")}
        return _result(obligation, passed, "pass" if passed else "fail", evidence, [] if passed else [diagnostic("native.compromise_scope_widened", f"obligations.{obligation.get('id')}", sorted(observed), sorted(allowed), "A candidate exception not authorized by the external contract weakens the property.", category="fail")])

    if kind == "contract_component_policy":
        passed = obligation.get("predicate") == "true"
        return _result(obligation, passed, "pass" if passed else "fail", {"predicate": obligation.get("predicate"), "component": obligation.get("component")}, [] if passed else [diagnostic("native.contract_component", f"obligations.{obligation.get('id')}", obligation.get("predicate"), "true", "The required independent contract component is not discharged.", category="fail")])

    if kind == "native_formula_action":
        lemma_name = str(obligation.get("lemma", ""))
        action = str(obligation.get("action", ""))
        arity = obligation.get("arity")
        lemmas = [row for row in syntax.get("lemmas", []) if row.get("name") == lemma_name]
        refs = [] if len(lemmas) != 1 else [ref for ref in lemmas[0].get("action_references", []) if ref.get("name") == action]
        passed = bool(refs) and all(not isinstance(arity, int) or len(ref.get("arguments", [])) == arity for ref in refs)
        evidence = {"lemma": lemma_name, "action": action, "references": refs}
        return _result(obligation, passed, "pass" if passed else "fail", evidence, [] if passed else [diagnostic("native.formula_action", f"obligations.{obligation.get('id')}", evidence, "the required action occurrence and arity", "The property omits or changes a required semantic event.", category="fail")])

    if kind == "native_formula_action_absent":
        lemma_name = str(obligation.get("lemma", ""))
        action = str(obligation.get("action", ""))
        lemmas = [row for row in syntax.get("lemmas", []) if row.get("name") == lemma_name]
        if len(lemmas) != 1:
            return _unknown(
                obligation,
                "native.formula_selector_ambiguous",
                [row.get("name") for row in lemmas],
                "one explicitly selected lemma",
                "A forbidden semantic exception cannot be excluded from an absent or ambiguous property.",
            )
        refs = [
            ref
            for ref in lemmas[0].get("action_references", [])
            if ref.get("name") == action
        ]
        passed = not refs
        evidence = {"lemma": lemma_name, "forbidden_action": action, "references": refs}
        return _result(
            obligation,
            passed,
            "pass" if passed else "fail",
            evidence,
            []
            if passed
            else [
                diagnostic(
                    "native.formula_forbidden_action",
                    f"obligations.{obligation.get('id')}",
                    refs,
                    [],
                    "The property introduces an externally unauthorized acceptance alternative.",
                    category="fail",
                )
            ],
        )

    # native_action_argument: every producer must bind argument[index] to the
    # required structural term.  This is deliberately syntactic; equation-aware
    # matching needs a registered normalizer profile.
    action = str(obligation.get("action", ""))
    index = obligation.get("index")
    expected = obligation.get("term")
    if not isinstance(index, int) or not isinstance(expected, Mapping):
        return _unknown(obligation, "native.binding_selector", {"index": index, "term": expected}, "integer index and typed term AST", "The binding predicate is not mechanically defined.")
    producers = graph.get("action_producers", {}).get(action, [])
    actual = [row.get("arguments", [])[index] if len(row.get("arguments", [])) > index else None for row in producers]
    target = term_identity_fingerprint(expected)
    passed = bool(actual) and all(row is not None and row.get("fingerprint") == target for row in actual)
    evidence = {"action": action, "index": index, "expected_fingerprint": target, "producer_arguments": actual}
    return _result(obligation, passed, "pass" if passed else "fail", evidence, [] if passed else [diagnostic("native.action_argument_binding", f"obligations.{obligation.get('id')}", actual, expected, "At least one acceptance producer binds the semantic slot to a different term.", category="fail")])


def assess_native_fragment_adequacy(
    source: str,
    requirement_contract: Mapping[str, Any],
    *,
    source_path: str | None = None,
    allowed_root: str | None = None,
    verifier_results: Mapping[str, Any] | None = None,
    expected_source_sha256: str | None = None,
    tamarin_attestation: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    observation = observe_native_fragment(source, source_path=source_path, allowed_root=allowed_root)
    validation = validate_requirement_contract(requirement_contract)
    results: list[dict[str, Any]] = []
    diagnostics = list(observation.get("diagnostics", []))
    attestation_validation = validate_tamarin_frontend_attestation(source, tamarin_attestation)
    diagnostics.extend(attestation_validation["diagnostics"])
    actual_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    if expected_source_sha256 is not None and actual_hash != expected_source_sha256:
        diagnostics.append(diagnostic("native.frozen_source_hash_mismatch", "candidate_source_sha256", actual_hash, expected_source_sha256, "The evaluated bytes are not the frozen candidate.", category="provenance_error"))
    if validation["passed"] and observation["supported"] and attestation_validation["passed"]:
        results = [evaluate_native_obligation(observation, item, verifier_results=verifier_results) for item in requirement_contract.get("obligations", [])]
        diagnostics.extend(row for result in results for row in result["diagnostics"])
    elif not validation["passed"]:
        diagnostics.append(diagnostic("native.contract_invalid", "contract", validation["violations"], "a valid independent requirement contract", "No adequacy claim can be made against an invalid oracle.", category="provenance_error"))
    categories = {str(row.get("category")) for row in diagnostics}
    if "provenance_error" in categories:
        verdict = "provenance_error"
    elif not observation["supported"] or categories & {"unknown", "missing"} or any(row.get("verdict") == "unknown" for row in results):
        verdict = "unknown"
    elif "fail" in categories or not results or any(not row["passed"] for row in results):
        verdict = "fail"
    else:
        verdict = "pass"
    report = {
        "schema_version": NATIVE_OBLIGATION_CERTIFICATE_VERSION,
        "verdict": verdict,
        "accepted": verdict == "pass",
        "candidate_source_sha256": actual_hash,
        "expected_source_sha256": expected_source_sha256,
        "contract_sha256": contract_sha256(requirement_contract),
        "contract_validation_passed": bool(validation["passed"]),
        "observation_sha256": observation["observation_sha256"],
        "component_status": observation["component_status"],
        "tamarin_attestation_validation": attestation_validation,
        "obligations": results,
        "failed_obligation_ids": [row["id"] for row in results if not row["passed"]],
        "diagnostics": diagnostics,
        "formal_boundary": {
            "claim": "contract-relative acceptance over NativeFragment-v1 observations",
            "requires": ["source-bound Tamarin proof evidence for proof obligations", "all required observer components supported"],
            "not_claimed": observation["trusted_computing_base"]["excluded_claims"],
        },
    }
    report["certificate_sha256"] = canonical_hash(report)
    return report


__all__ = ["NATIVE_OBLIGATION_CERTIFICATE_VERSION", "SUPPORTED_OBLIGATIONS", "assess_native_fragment_adequacy", "evaluate_native_obligation"]
