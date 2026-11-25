"""Compiler artifact/provenance construction, without workflow state or proof authority."""
from __future__ import annotations
from copy import deepcopy
import json
from typing import Any, Mapping
from sylph_tr.hashing import canonical_sha256
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.requirements.protocol_document_contract import check_document_obligations
from sylph_tr.acceptance.semantic_fidelity import semantic_action_fidelity_binding

def _bind_executable_operator_provenance(
    projection: Mapping[str, Any],
    semantic_action_plan: Mapping[str, Any],
    operator_composition: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Bind one host-authored origin to every action or reject the candidate.

    Origins are attached after semantic elaboration and checked against host
    catalogues. This checks consistency, not historical execution authenticity
    or compiler refinement. Direct plans may omit the composition entirely;
    an explicitly supplied executable composition must be supported and bound.
    """

    bound = dict(projection)
    if operator_composition is None:
        return bound
    if operator_composition.get("supported") is not True:
        raise SemanticActionError("operator.unsupported_composition", "operator_composition.supported",
                                  "an unsupported composition cannot fall back to direct-plan evaluation")
    origins = operator_composition.get("action_origins")
    if not isinstance(origins, list):
        raise SemanticActionError(
            "operator.provenance_missing",
            "operator_composition.action_origins",
            "a supported executable composition must bind every action origin",
        )
    expected: dict[tuple[str, int], str] = {}
    steps = semantic_action_plan.get("steps")
    if not isinstance(steps, list):
        raise SemanticActionError(
            "operator.plan_shape",
            "semantic_action_plan.steps",
            "steps must be an array",
        )
    for step in steps:
        if not isinstance(step, Mapping) or not isinstance(step.get("operations"), list):
            raise SemanticActionError(
                "operator.plan_shape",
                "semantic_action_plan.steps",
                "every step must contain operations",
            )
        step_id = str(step.get("step_id", ""))
        for operation_index, operation in enumerate(step["operations"]):
            if not isinstance(operation, Mapping):
                raise SemanticActionError(
                    "operator.plan_shape",
                    f"semantic_action_plan.{step_id}.operations[{operation_index}]",
                    "operation must be an object",
                )
            expected[(step_id, operation_index)] = str(operation.get("kind", ""))
    actual: dict[tuple[str, int], dict[str, Any]] = {}
    for row in origins:
        if not isinstance(row, Mapping):
            raise SemanticActionError(
                "operator.provenance_shape",
                "operator_composition.action_origins",
                "each action origin must be an object",
            )
        key = (str(row.get("step_id", "")), int(row.get("operation_index", -1)))
        if key in actual:
            raise SemanticActionError(
                "operator.provenance_duplicate",
                "operator_composition.action_origins",
                f"duplicate origin for {key[0]} operation {key[1]}",
            )
        actual[key] = dict(row)
    if set(actual) != set(expected):
        raise SemanticActionError(
            "operator.provenance_incomplete",
            "operator_composition.action_origins",
            json.dumps(
                {
                    "missing": sorted(set(expected) - set(actual)),
                    "extra": sorted(set(actual) - set(expected)),
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
    for key, kind in expected.items():
        row = actual[key]
        origin = row.get("origin")
        if row.get("operation_kind") != kind or not isinstance(origin, Mapping):
            raise SemanticActionError(
                "operator.provenance_mismatch",
                f"operator_composition.action_origins.{key[0]}[{key[1]}]",
                "operation kind and host origin must match the elaborated action",
            )
        for field in ("operator_id", "operator_version", "operator_instance_id", "source_hash"):
            if not isinstance(origin.get(field), str) or not origin.get(field):
                raise SemanticActionError(
                    "operator.provenance_field_missing",
                    f"operator_composition.action_origins.{key[0]}[{key[1]}].origin.{field}",
                    "operator provenance is incomplete",
                )
    from sylph_tr.generation.search.signature_operator_search import SIGNATURE_ATOMIC_OPERATOR_VERSION
    from sylph_tr.generation.search.signature_operator_search import SIGNATURE_OPERATOR_SEARCH_VERSION
    from sylph_tr.generation.search.signature_operator_search import SIGNATURE_EXECUTABLE_BINDING_VERSION
    from sylph_tr.generation.search.signature_operator_search import SIGNATURE_EXECUTABLE_KEY_VERSION
    from sylph_tr.generation.search.signature_operator_search import SIGNATURE_TYPED_CONTRACT_VERSION
    from sylph_tr.generation.search.signature_operator_search import validate_signature_atomic_application
    from sylph_tr.generation.search.signature_operator_search import signature_atomic_operator_catalog
    from sylph_tr.generation.planning.executable_protocol_operator import EXECUTABLE_COMPOSITION_VERSION
    from sylph_tr.generation.planning.executable_protocol_operator import EXECUTABLE_OPERATOR_VERSION
    from sylph_tr.generation.planning.executable_protocol_operator import EXECUTABLE_PROVENANCE_VERSION
    from sylph_tr.generation.planning.executable_protocol_operator import executable_operator_catalog

    schema = operator_composition.get("schema_version")
    if schema == SIGNATURE_OPERATOR_SEARCH_VERSION:
        catalog = signature_atomic_operator_catalog()
        catalog["operators"] += signature_atomic_operator_catalog(version=SIGNATURE_EXECUTABLE_BINDING_VERSION)["operators"]
        catalog["operators"] += signature_atomic_operator_catalog(version=SIGNATURE_EXECUTABLE_KEY_VERSION)["operators"]
        catalog["operators"] += signature_atomic_operator_catalog(version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]
        origin_version = operator_version = SIGNATURE_ATOMIC_OPERATOR_VERSION
    elif schema == EXECUTABLE_COMPOSITION_VERSION:
        catalog = executable_operator_catalog()
        origin_version, operator_version = EXECUTABLE_PROVENANCE_VERSION, EXECUTABLE_OPERATOR_VERSION
    else:
        raise SemanticActionError("operator.composition_version", "operator_composition.schema_version",
                                  "unsupported executable composition schema")
    body = {key: value for key, value in operator_composition.items() if key != "composition_sha256"}
    if operator_composition.get("composition_sha256") != canonical_sha256(body):
        raise SemanticActionError("operator.composition_hash_mismatch", "operator_composition.composition_sha256",
                                  "composition digest does not match its contents")
    if operator_composition.get("semantic_action_plan") != semantic_action_plan:
        raise SemanticActionError("operator.composition_plan_mismatch", "operator_composition.semantic_action_plan",
                                  "origin envelope and actual input plan differ")
    if canonical_sha256(operator_composition.get("augmented_requirement_environment")) != bound["typed_action_ir"]["requirement_sha256"]:
        raise SemanticActionError("operator.composition_requirement_mismatch", "operator_composition.augmented_requirement_environment",
                                  "origin envelope and elaborated requirements differ")
    contracts = {(row["schema_version"], row["operator_id"]): row for row in catalog["operators"]}
    for key, kind in expected.items():
        origin = actual[key]["origin"]
        if schema == SIGNATURE_OPERATOR_SEARCH_VERSION:
            origin_version = operator_version = origin.get("operator_version")
        contract = contracts.get((operator_version, origin["operator_id"]))
        valid = (
            contract is not None and origin.get("schema_version") == origin_version
            and origin["operator_version"] == operator_version
            and origin["source_hash"] == contract["source_hash"]
            and origin.get("proof_authority") == "none"
        )
        if valid and schema == SIGNATURE_OPERATOR_SEARCH_VERSION:
            valid = contract["contract"]["ir_operation"] == kind
        if not valid:
            raise SemanticActionError("operator.contract_mismatch",
                                      f"operator_composition.action_origins.{key[0]}[{key[1]}]",
                                      "origin must match the host operator contract, version and operation; it has no proof authority")
        if schema == SIGNATURE_OPERATOR_SEARCH_VERSION and operator_version == SIGNATURE_TYPED_CONTRACT_VERSION:
            step = next(step for step in semantic_action_plan["steps"] if step["step_id"] == key[0])
            validate_signature_atomic_application(origin["operator_id"], step["operations"][key[1]], step["role"],
                                                  operator_composition["augmented_requirement_environment"])
    typed_ir = deepcopy(dict(bound["typed_action_ir"]))
    typed_ir.pop("typed_action_ir_sha256", None)
    typed_ir["operator_action_provenance"] = [actual[key] for key in sorted(actual)]
    typed_ir["operator_composition_sha256"] = str(
        operator_composition.get("composition_sha256", "")
    )
    typed_ir["typed_action_ir_sha256"] = canonical_sha256(typed_ir)
    bound["typed_action_ir"] = typed_ir
    bound["projection_sha256"] = canonical_sha256(
        {"typed_action_ir": typed_ir, "protocol_dsl": bound["protocol_dsl"]}
    )
    return bound

def semantic_action_fidelity_binding_for_candidate(
    *,
    requirement_environment: Mapping[str, Any],
    semantic_action_plan: Mapping[str, Any],
    operator_composition: Mapping[str, Any] | None = None,
    document_contract: Mapping[str, Any] | None = None,
    source_text: str | None = None,
) -> dict[str, str]:
    """Derive the exact binding used by the canonical verification pipeline.

    Operator-authored candidates gain host provenance after ordinary semantic
    elaboration.  Fidelity evaluators must bind that final projection rather
    than a pre-provenance Typed IR hash.
    """

    projection = compile_semantic_action_plan(
        semantic_action_plan, requirement_environment
    )
    projection = _bind_executable_operator_provenance(
        projection,
        semantic_action_plan,
        operator_composition,
    )
    binding = semantic_action_fidelity_binding(projection)
    if document_contract is not None:
        report = check_document_obligations(document_contract, source_text=source_text,
            artifacts={"requirement_environment": validate_requirement_environment(requirement_environment).normalized,
                       "semantic_action_plan": semantic_action_plan, "protocol_dsl": projection["protocol_dsl"],
                       "typed_action_ir": projection["typed_action_ir"]})
        if document_contract["protocol_id"] != requirement_environment["protocol_id"] or not report["constraints_satisfied"]:
            raise ValueError("document_contract does not match the candidate")
        binding.update({name: report[name] for name in ("document_contract_sha256", "source_sha256")})
    return binding
