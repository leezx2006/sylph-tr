"""Preregistered paired design for semantic-adequacy feedback experiments."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import random
from typing import Any, Mapping, Sequence

from .contracts import validate_requirement_contract
from .annotation import validate_oracle_evidence


SEMANTIC_FEEDBACK_CONDITIONS = (
    "prover_only",
    "adequacy_detect",
    "adequacy_feedback",
)
EXPERIMENT_DESIGN_SCHEMA_VERSION = "sylph-tr.semantic-feedback-design/1.0"
PUBLIC_DESIGN_SCHEMA_VERSION = "sylph-tr.semantic-feedback-public/1.0"
PRIVATE_ORACLE_SCHEMA_VERSION = "sylph-tr.semantic-feedback-private-oracle/1.1"
LEGACY_PRIVATE_ORACLE_SCHEMA_VERSION = "sylph-tr.semantic-feedback-private-oracle/1.0"


def _canonical_hash(value: Any) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _condition_profile(name: str) -> dict[str, Any]:
    if name == "prover_only":
        return {
            "semantic_adequacy_mode": "disabled",
            "contract_supplied_to_backend": False,
            "contract_visible_to_model": False,
        }
    if name == "adequacy_detect":
        return {
            "semantic_adequacy_mode": "detect_only",
            "contract_supplied_to_backend": True,
            "contract_visible_to_model": False,
        }
    if name == "adequacy_feedback":
        return {
            "semantic_adequacy_mode": "feedback",
            "contract_supplied_to_backend": True,
            "contract_visible_to_model": False,
            "feedback_projection": "opaque_failed_obligation_codes_only",
        }
    raise ValueError(f"unknown semantic feedback condition: {name}")


def _validate_requirement_row(row: Any) -> dict[str, Any]:
    if not isinstance(row, Mapping):
        raise ValueError("each semantic feedback requirement must be an object")
    normalized = deepcopy(dict(row))
    for field in ("case_id", "family", "split"):
        if not isinstance(normalized.get(field), str) or not normalized[field].strip():
            raise ValueError(f"requirement {field} must be non-empty text")
    if normalized["split"] not in {"development", "test", "ood"}:
        raise ValueError("requirement split must be development, test, or ood")
    packet = normalized.get("input_packet")
    if not isinstance(packet, Mapping):
        raise ValueError("requirement input_packet must be an object")
    if "semantic_adequacy_contract" in packet:
        raise ValueError("source input_packet must not embed the private contract")
    allowed = {
        "natural_language", "threat_model", "security_goals", "modeling_notes"
    }
    if set(packet) != allowed:
        raise ValueError("input_packet must contain exactly the four model-visible fields")
    natural_language = packet.get("natural_language")
    if not isinstance(natural_language, str) or not natural_language.strip():
        raise ValueError("input_packet natural_language must be non-empty")
    if not isinstance(packet.get("security_goals"), list) or not all(
        isinstance(item, str) and item.strip()
        for item in packet.get("security_goals", [])
    ):
        raise ValueError("input_packet security_goals must be non-empty strings")
    contract_report = validate_requirement_contract(normalized.get("contract"))
    if contract_report.get("passed") is not True:
        raise ValueError("requirement contract is invalid")
    contract = contract_report["contract"]
    if contract.get("requirement_sha256") != hashlib.sha256(
        natural_language.encode("utf-8")
    ).hexdigest():
        raise ValueError("contract does not bind input_packet natural_language")
    normalized["input_packet"] = deepcopy(dict(packet))
    normalized["contract"] = deepcopy(contract)
    oracle_evidence = normalized.get("oracle_evidence")
    if oracle_evidence is not None:
        evidence_report = validate_oracle_evidence(contract, oracle_evidence)
        if evidence_report.get("passed") is not True:
            raise ValueError("requirement oracle evidence is invalid")
        normalized["oracle_evidence"] = deepcopy(dict(oracle_evidence))
        normalized["oracle_evidence_sha256"] = evidence_report[
            "oracle_evidence_sha256"
        ]
    else:
        normalized["oracle_evidence"] = None
        normalized["oracle_evidence_sha256"] = None
    normalized["contract_sha256"] = contract_report["contract_sha256"]
    normalized["input_packet_sha256"] = _canonical_hash(packet)
    return normalized


def _confirmatory_checks(
    requirements: Sequence[Mapping[str, Any]],
    *,
    models: Sequence[str],
    seeds: Sequence[int],
) -> None:
    if len(requirements) < 160:
        raise ValueError("confirmatory design requires at least 160 requirements")
    families = {str(row["family"]) for row in requirements}
    if len(families) < 8:
        raise ValueError("confirmatory design requires at least eight protocol families")
    development = [row for row in requirements if row["split"] == "development"]
    if len(development) / len(requirements) > 0.25:
        raise ValueError("development requirements may not exceed 25 percent")
    ood_families = {str(row["family"]) for row in requirements if row["split"] == "ood"}
    if len(ood_families) < 2:
        raise ValueError("confirmatory design requires at least two OOD families")
    for family in ood_families:
        if any(
            row["family"] == family and row["split"] != "ood"
            for row in requirements
        ):
            raise ValueError("OOD must hold out complete protocol families")
    if len(set(models)) < 4:
        raise ValueError("confirmatory design requires at least four models")
    if len(set(seeds)) < 3:
        raise ValueError("confirmatory design requires at least three seeds")
    for row in requirements:
        if row["split"] not in {"test", "ood"}:
            continue
        provenance = row["contract"].get("oracle_provenance", {})
        if not (
            provenance.get("independence_level") == "dual_annotator_adjudicated"
            and provenance.get("candidate_model_access") is False
        ):
            raise ValueError(
                "test/OOD contracts must be candidate-blind dual-adjudicated"
            )
        if validate_oracle_evidence(
            row["contract"], row.get("oracle_evidence")
        ).get("passed") is not True:
            raise ValueError(
                "test/OOD contracts require replayable dual-annotation oracle evidence"
            )


def build_semantic_feedback_experiment(
    requirements: Sequence[Mapping[str, Any]],
    *,
    models: Sequence[str],
    seeds: Sequence[int],
    design_seed: int,
    model_call_budget: int,
    tamarin_call_budget: int,
    max_rounds: int,
    initialization_model_call_budget: int | None = None,
    confirmatory: bool = False,
) -> dict[str, Any]:
    """Build public schedule and separately committed private oracle payload."""

    normalized = [_validate_requirement_row(row) for row in requirements]
    case_ids = [str(row["case_id"]) for row in normalized]
    if not normalized or len(set(case_ids)) != len(case_ids):
        raise ValueError("requirements must be non-empty with unique case_id values")
    model_ids = [str(model).strip() for model in models]
    seed_values = [int(seed) for seed in seeds]
    if not model_ids or any(not model for model in model_ids):
        raise ValueError("at least one non-empty model id is required")
    if len(set(model_ids)) != len(model_ids):
        raise ValueError("model ids must be unique")
    if not seed_values or len(set(seed_values)) != len(seed_values):
        raise ValueError("seeds must be non-empty and unique")
    if any(seed < 0 or seed > 2_147_483_647 for seed in seed_values):
        raise ValueError("seeds must be in [0, 2147483647]")
    initialization_budget = (
        int(model_call_budget)
        if initialization_model_call_budget is None
        else initialization_model_call_budget
    )
    for value, name in (
        (model_call_budget, "model_call_budget"),
        (tamarin_call_budget, "tamarin_call_budget"),
        (max_rounds, "max_rounds"),
        (initialization_budget, "initialization_model_call_budget"),
    ):
        if isinstance(value, bool) or int(value) < 1:
            raise ValueError(f"{name} must be positive")
    if confirmatory:
        _confirmatory_checks(normalized, models=model_ids, seeds=seed_values)

    conditions = list(SEMANTIC_FEEDBACK_CONDITIONS)
    shuffled = list(conditions)
    random.Random(int(design_seed)).shuffle(shuffled)
    blocks: list[dict[str, Any]] = []
    block_index = 0
    for row in normalized:
        for model in model_ids:
            for seed in seed_values:
                pair_id = _canonical_hash(
                    {
                        "schema_version": "sylph-tr.semantic-feedback-pair/1.0",
                        "case_id": row["case_id"],
                        "input_packet_sha256": row["input_packet_sha256"],
                        "model": model,
                        "seed": seed,
                    }
                )[:24]
                offset = block_index % len(shuffled)
                order = shuffled[offset:] + shuffled[:offset]
                blocks.append(
                    {
                        "pair_id": pair_id,
                        "case_id": row["case_id"],
                        "family": row["family"],
                        "split": row["split"],
                        "model": model,
                        "seed": seed,
                        "input_packet_sha256": row["input_packet_sha256"],
                        "contract_sha256": row["contract_sha256"],
                        "oracle_evidence_sha256": row[
                            "oracle_evidence_sha256"
                        ],
                        "initial_candidate_policy": (
                            "one closed-book validated candidate from a bounded "
                            "initialization attempt budget, hash-bound and replayed "
                            "identically across all conditions"
                        ),
                        "condition_order": [
                            {
                                "position": position,
                                "condition": condition,
                                **_condition_profile(condition),
                            }
                            for position, condition in enumerate(order, start=1)
                        ],
                    }
                )
                block_index += 1

    budgets = {
        "model_call_budget": int(model_call_budget),
        "tamarin_call_budget": int(tamarin_call_budget),
        "max_rounds": int(max_rounds),
        "initialization_model_call_budget": int(initialization_budget),
        "equal_across_conditions": True,
        "initialization_charged_to_conditions": False,
    }
    private_oracle = {
        "schema_version": PRIVATE_ORACLE_SCHEMA_VERSION,
        "candidate_access_prohibited": True,
        "contracts": {
            str(row["case_id"]): deepcopy(row["contract"])
            for row in normalized
        },
        "oracle_evidence": {
            str(row["case_id"]): deepcopy(row.get("oracle_evidence"))
            for row in normalized
        },
    }
    private_oracle["private_oracle_sha256"] = _canonical_hash(private_oracle)
    public = {
        "schema_version": PUBLIC_DESIGN_SCHEMA_VERSION,
        "status": "confirmatory_frozen" if confirmatory else "development_design",
        "conditions": conditions,
        "models": model_ids,
        "seeds": seed_values,
        "design_seed": int(design_seed),
        "budgets": budgets,
        "requirements": [
            {
                key: deepcopy(row[key])
                for key in (
                    "case_id", "family", "split", "input_packet",
                    "input_packet_sha256", "contract_sha256",
                    "oracle_evidence_sha256",
                )
            }
            for row in normalized
        ],
        "blocks": blocks,
        "private_oracle_sha256": private_oracle["private_oracle_sha256"],
        "analysis_policy": {
            "primary_unit": "natural-language requirement",
            "paired_initial_candidate": True,
            "cluster_by": "case_id",
            "primary_comparison": "adequacy_feedback versus adequacy_detect",
            "secondary_comparison": "adequacy_detect versus prover_only",
            "timeouts_are_terminal_outcomes": True,
            "optional_stopping": False,
        },
    }
    public["public_design_sha256"] = _canonical_hash(public)
    design = {
        "schema_version": EXPERIMENT_DESIGN_SCHEMA_VERSION,
        "public_design": public,
        "private_oracle": private_oracle,
    }
    design["experiment_design_sha256"] = _canonical_hash(design)
    validate_semantic_feedback_experiment(design, confirmatory=confirmatory)
    return design


def validate_semantic_feedback_experiment(
    raw: Any, *, confirmatory: bool = False
) -> dict[str, Any]:
    violations: list[str] = []
    if not isinstance(raw, Mapping):
        return {"passed": False, "violations": ["design.not_object"]}
    design = dict(raw)
    public = design.get("public_design")
    private = design.get("private_oracle")
    if design.get("schema_version") != EXPERIMENT_DESIGN_SCHEMA_VERSION:
        violations.append("design.schema_version")
    if not isinstance(public, Mapping) or not isinstance(private, Mapping):
        return {"passed": False, "violations": [*violations, "design.partitions"]}
    if public.get("conditions") != list(SEMANTIC_FEEDBACK_CONDITIONS):
        violations.append("public.conditions")
    if public.get("schema_version") != PUBLIC_DESIGN_SCHEMA_VERSION:
        violations.append("public.schema_version")
    if private.get("schema_version") not in {
        PRIVATE_ORACLE_SCHEMA_VERSION,
        LEGACY_PRIVATE_ORACLE_SCHEMA_VERSION,
    }:
        violations.append("private.schema_version")
    if private.get("candidate_access_prohibited") is not True:
        violations.append("private.candidate_access")
    if "contracts" in public or "semantic_adequacy_contract" in json.dumps(
        public, ensure_ascii=False
    ):
        violations.append("public.oracle_leak")
    private_without_hash = {
        key: value for key, value in private.items() if key != "private_oracle_sha256"
    }
    if private.get("private_oracle_sha256") != _canonical_hash(private_without_hash):
        violations.append("private.hash")
    public_without_hash = {
        key: value for key, value in public.items() if key != "public_design_sha256"
    }
    if public.get("public_design_sha256") != _canonical_hash(public_without_hash):
        violations.append("public.hash")
    design_without_hash = {
        key: value for key, value in design.items() if key != "experiment_design_sha256"
    }
    if design.get("experiment_design_sha256") != _canonical_hash(design_without_hash):
        violations.append("design.hash")

    requirements = public.get("requirements")
    contracts = private.get("contracts")
    oracle_evidence_by_case = private.get("oracle_evidence", {})
    requirement_by_case: dict[str, Mapping[str, Any]] = {}
    validated_contracts: dict[str, Mapping[str, Any]] = {}
    if not isinstance(requirements, list) or not requirements:
        violations.append("public.requirements")
    elif not isinstance(contracts, Mapping):
        violations.append("private.contracts")
    elif not isinstance(oracle_evidence_by_case, Mapping):
        violations.append("private.oracle_evidence")
    else:
        for row in requirements:
            if not isinstance(row, Mapping):
                violations.append("public.requirement_object")
                continue
            case_id = row.get("case_id")
            packet = row.get("input_packet")
            if not isinstance(case_id, str) or not case_id or case_id in requirement_by_case:
                violations.append("public.requirement_case_id")
                continue
            requirement_by_case[case_id] = row
            if not isinstance(packet, Mapping):
                violations.append("public.input_packet")
                continue
            allowed = {
                "natural_language", "threat_model", "security_goals", "modeling_notes"
            }
            if set(packet) != allowed:
                violations.append("public.input_packet_fields")
            if row.get("input_packet_sha256") != _canonical_hash(packet):
                violations.append("public.input_packet_hash")
            contract = contracts.get(case_id)
            contract_report = validate_requirement_contract(contract)
            if contract_report.get("passed") is not True:
                violations.append("private.contract_invalid")
                continue
            validated = contract_report["contract"]
            validated_contracts[case_id] = validated
            oracle_evidence = oracle_evidence_by_case.get(case_id)
            evidence_report = validate_oracle_evidence(
                validated, oracle_evidence
            )
            if oracle_evidence is not None and evidence_report.get(
                "passed"
            ) is not True:
                violations.append("private.oracle_evidence_invalid")
            if row.get("oracle_evidence_sha256") != (
                evidence_report.get("oracle_evidence_sha256")
                if oracle_evidence is not None
                else None
            ):
                violations.append("public.oracle_evidence_commitment")
            if row.get("contract_sha256") != contract_report.get("contract_sha256"):
                violations.append("public.contract_commitment")
            natural_language = packet.get("natural_language")
            if not isinstance(natural_language, str) or validated.get(
                "requirement_sha256"
            ) != hashlib.sha256(str(natural_language).encode("utf-8")).hexdigest():
                violations.append("private.requirement_binding")
        if set(contracts) != set(requirement_by_case):
            violations.append("private.contract_case_set")
        if oracle_evidence_by_case and set(oracle_evidence_by_case) != set(
            requirement_by_case
        ):
            violations.append("private.oracle_evidence_case_set")

    budgets = public.get("budgets")
    if not isinstance(budgets, Mapping) or budgets.get("equal_across_conditions") is not True:
        violations.append("public.equal_budgets")
    elif any(
        isinstance(budgets.get(name), bool)
        or not isinstance(budgets.get(name), int)
        or budgets.get(name, 0) < 1
        for name in ("model_call_budget", "tamarin_call_budget", "max_rounds")
    ):
        violations.append("public.budget_values")
    elif "initialization_model_call_budget" in budgets and (
        isinstance(budgets.get("initialization_model_call_budget"), bool)
        or not isinstance(budgets.get("initialization_model_call_budget"), int)
        or budgets.get("initialization_model_call_budget", 0) < 1
    ):
        violations.append("public.initialization_budget")

    blocks = public.get("blocks")
    if not isinstance(blocks, list) or not blocks:
        violations.append("public.blocks")
    else:
        seen: set[str] = set()
        observed_units: set[tuple[str, str, int]] = set()
        for block in blocks:
            if not isinstance(block, Mapping):
                violations.append("public.block_object")
                continue
            pair_id = block.get("pair_id")
            if not isinstance(pair_id, str) or pair_id in seen:
                violations.append("public.pair_id")
            else:
                seen.add(pair_id)
            case_id = block.get("case_id")
            model = block.get("model")
            seed = block.get("seed")
            if (
                not isinstance(case_id, str)
                or not isinstance(model, str)
                or isinstance(seed, bool)
                or not isinstance(seed, int)
            ):
                violations.append("public.block_unit")
            else:
                unit = (case_id, model, seed)
                if unit in observed_units:
                    violations.append("public.duplicate_unit")
                observed_units.add(unit)
                requirement = requirement_by_case.get(case_id)
                if requirement is None:
                    violations.append("public.block_case")
                else:
                    for field in (
                        "family", "split", "input_packet_sha256", "contract_sha256",
                        "oracle_evidence_sha256",
                    ):
                        if block.get(field) != requirement.get(field):
                            violations.append(f"public.block_{field}")
                    expected_pair_id = _canonical_hash(
                        {
                            "schema_version": "sylph-tr.semantic-feedback-pair/1.0",
                            "case_id": case_id,
                            "input_packet_sha256": requirement.get(
                                "input_packet_sha256"
                            ),
                            "model": model,
                            "seed": seed,
                        }
                    )[:24]
                    if pair_id != expected_pair_id:
                        violations.append("public.pair_id_binding")
            rows = block.get("condition_order")
            observed = [
                row.get("condition") for row in rows
            ] if isinstance(rows, list) and all(
                isinstance(row, Mapping) for row in rows
            ) else []
            if sorted(observed) != sorted(SEMANTIC_FEEDBACK_CONDITIONS):
                violations.append("public.incomplete_pair")
            if not isinstance(rows, list) or [
                row.get("position") for row in rows if isinstance(row, Mapping)
            ] != [1, 2, 3]:
                violations.append("public.condition_position")
            if isinstance(rows, list):
                for position, row in enumerate(rows, start=1):
                    if not isinstance(row, Mapping):
                        continue
                    condition = row.get("condition")
                    try:
                        expected_row = {
                            "position": position,
                            "condition": condition,
                            **_condition_profile(str(condition)),
                        }
                    except ValueError:
                        continue
                    if dict(row) != expected_row:
                        violations.append("public.condition_profile")

        models = public.get("models")
        seeds = public.get("seeds")
        if isinstance(models, list) and isinstance(seeds, list):
            try:
                expected_units = {
                    (case_id, str(model), int(seed))
                    for case_id in requirement_by_case
                    for model in models
                    for seed in seeds
                }
            except (TypeError, ValueError):
                violations.append("public.factor_levels")
            else:
                if observed_units != expected_units:
                    violations.append("public.factorial_coverage")
        else:
            violations.append("public.factor_levels")
    if confirmatory and public.get("status") != "confirmatory_frozen":
        violations.append("public.confirmatory_status")
    if confirmatory and requirement_by_case and len(validated_contracts) == len(
        requirement_by_case
    ):
        merged = [
            {
                **dict(row),
                "contract": validated_contracts[case_id],
                "oracle_evidence": oracle_evidence_by_case.get(case_id),
            }
            for case_id, row in requirement_by_case.items()
        ]
        try:
            _confirmatory_checks(
                merged,
                models=[str(model) for model in public.get("models", [])],
                seeds=[int(seed) for seed in public.get("seeds", [])],
            )
        except (TypeError, ValueError):
            violations.append("public.confirmatory_constraints")
    return {
        "schema_version": EXPERIMENT_DESIGN_SCHEMA_VERSION,
        "passed": not violations,
        "violations": list(dict.fromkeys(violations)),
        "public_design_sha256": public.get("public_design_sha256"),
        "private_oracle_sha256": private.get("private_oracle_sha256"),
        "experiment_design_sha256": design.get("experiment_design_sha256"),
    }


__all__ = [
    "EXPERIMENT_DESIGN_SCHEMA_VERSION",
    "SEMANTIC_FEEDBACK_CONDITIONS",
    "build_semantic_feedback_experiment",
    "validate_semantic_feedback_experiment",
]
