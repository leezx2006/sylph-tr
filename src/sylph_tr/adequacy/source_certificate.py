"""Adequacy certificates for persisted free-form Tamarin generations.

The production path should prefer the Typed DSL.  This adapter exists so the
same independent-contract idea can audit external and historical systems that
generate raw ``.spthy`` source.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from sylph_tr.rag.model_catalog import SourceModel, classify_model
from sylph_tr.rag.paper_aligned import SourceSpec

from .contracts import contract_sha256, validate_requirement_contract


SOURCE_CERTIFICATE_SCHEMA_VERSION = "1.0"
SOURCE_OBLIGATION_KINDS = frozenset(
    {
        "tamarin_action_producer_coverage",
        "tamarin_positive_trace",
        "tamarin_reference_action_coverage",
    }
)


def _canonical_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _classify(source: str, label: str) -> dict[str, Any]:
    path = Path(label or "candidate.spthy")
    spec = SourceSpec(
        path=path.parent,
        source_tier="benchmark",
        source_family="semantic_adequacy_source_adapter",
        source_url="",
        license_id="unknown",
        quality="generated_candidate",
    )
    model, _ = classify_model(
        SourceModel(
            path=path,
            relative_path=path.as_posix(),
            spec=spec,
            text=source,
            source_sha256=hashlib.sha256(source.encode("utf-8")).hexdigest(),
            aliases=(),
        )
    )
    return model


def _verdicts(raw: Mapping[str, Any] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in (raw or {}).items():
        if isinstance(value, str):
            result[str(name)] = value.lower()
        elif isinstance(value, Mapping) and isinstance(value.get("verdict"), str):
            result[str(name)] = str(value["verdict"]).lower()
    return result


def assess_tamarin_source_adequacy(
    source: str,
    requirement_contract: Mapping[str, Any],
    *,
    verifier_results: Mapping[str, Any] | None = None,
    reference_source: str | None = None,
    candidate_label: str = "candidate.spthy",
    reference_label: str = "reference.spthy",
) -> dict[str, Any]:
    """Evaluate raw Tamarin structure without trusting generated lemmas alone."""

    contract_validation = validate_requirement_contract(requirement_contract)
    candidate = _classify(source, candidate_label)
    reference = _classify(reference_source, reference_label) if isinstance(reference_source, str) else None
    verdicts = _verdicts(verifier_results)
    emitted = set(candidate["dependencies"]["action_facts"])
    unresolved = set(candidate["dependencies"]["unresolved_lemma_action_facts"])
    lemmas = candidate["structure"]["lemmas"]
    witnesses = [lemma for lemma in lemmas if lemma["trace_quantifier"] == "exists-trace"]
    results: list[dict[str, Any]] = []
    if contract_validation["passed"]:
        for obligation in requirement_contract["obligations"]:
            kind = str(obligation.get("kind"))
            passed = False
            evidence: dict[str, Any] = {}
            if kind == "tamarin_action_producer_coverage":
                declared = obligation.get("actions")
                targets = set(str(item) for item in declared) if isinstance(declared, list) else set().union(
                    *(set(lemma["action_fact_references"]) for lemma in lemmas)
                ) if lemmas else set()
                missing = sorted(targets - emitted)
                passed = bool(targets) and not missing
                evidence = {
                    "scope": "declared" if isinstance(declared, list) else "all_lemma_action_references",
                    "targets": sorted(targets),
                    "emitted_action_facts": sorted(emitted),
                    "missing_action_producers": missing,
                    "parser_unresolved_action_references": sorted(unresolved),
                }
            elif kind == "tamarin_positive_trace":
                required_action = obligation.get("required_action")
                eligible = [
                    lemma
                    for lemma in witnesses
                    if not isinstance(required_action, str)
                    or required_action in lemma["action_fact_references"]
                ]
                require_verified = obligation.get("require_verified", True) is not False
                verified = [lemma["name"] for lemma in eligible if verdicts.get(str(lemma["name"])) == "verified"]
                passed = bool(eligible) and (bool(verified) if require_verified else True)
                evidence = {
                    "required_action": required_action,
                    "exists_trace_lemmas": [lemma["name"] for lemma in witnesses],
                    "eligible_witnesses": [lemma["name"] for lemma in eligible],
                    "verified_witnesses": verified,
                    "require_verified": require_verified,
                }
            elif kind == "tamarin_reference_action_coverage":
                reference_actions = set(reference["dependencies"]["action_facts"]) if reference else set()
                intersection = emitted & reference_actions
                recall = len(intersection) / len(reference_actions) if reference_actions else 0.0
                minimum = float(obligation.get("minimum_recall", 1.0))
                passed = bool(reference_actions) and recall >= minimum
                evidence = {
                    "candidate_actions": sorted(emitted),
                    "reference_actions": sorted(reference_actions),
                    "exact_name_intersection": sorted(intersection),
                    "exact_name_recall": recall,
                    "minimum_recall": minimum,
                    "limitation": "exact names are descriptive and are not invariant to semantics-preserving renaming",
                }
            else:
                evidence = {"error": "obligation is not supported by the raw Tamarin adapter"}
            results.append(
                {
                    "id": str(obligation.get("id")),
                    "kind": kind,
                    "passed": passed,
                    "evidence": evidence,
                }
            )
    substantive = bool(
        contract_validation["passed"]
        and results
        and all(row["kind"] in SOURCE_OBLIGATION_KINDS and row["passed"] for row in results)
    )
    provenance = requirement_contract.get("oracle_provenance", {})
    publication_eligible = bool(
        substantive
        and provenance.get("independence_level") == "dual_annotator_adjudicated"
        and provenance.get("candidate_model_access") is False
    )
    report = {
        "schema_version": SOURCE_CERTIFICATE_SCHEMA_VERSION,
        "adapter": "raw_tamarin_source",
        "adequacy_passed": substantive,
        "publication_eligible": publication_eligible,
        "candidate_source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "reference_source_sha256": hashlib.sha256(reference_source.encode("utf-8")).hexdigest() if isinstance(reference_source, str) else None,
        "contract_sha256": contract_sha256(requirement_contract),
        "contract_validation_passed": bool(contract_validation["passed"]),
        "contract_violations": deepcopy(contract_validation["violations"]),
        "verification_all_generated_lemmas_verified": bool(verdicts) and all(value == "verified" for value in verdicts.values()),
        "verifier_results": dict(sorted(verdicts.items())),
        "failed_obligation_ids": [row["id"] for row in results if not row["passed"]],
        "obligations": results,
        "source_structure": {
            "rules": candidate["structure"]["rule_count"],
            "lemmas": candidate["structure"]["lemma_count"],
            "emitted_action_facts": sorted(emitted),
            "unresolved_lemma_action_facts": sorted(unresolved),
        },
    }
    report["certificate_sha256"] = _canonical_hash(report)
    return report
