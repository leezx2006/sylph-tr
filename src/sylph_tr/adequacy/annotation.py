"""Candidate-blind dual-annotation workflow for publication-grade contracts.

Packets deliberately contain only the source requirement and annotation
instructions.  Candidate DSL, Tamarin source, generated properties, and model
outputs are not accepted by this module, which makes accidental unblinding
visible in the hash-bound audit trail.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from typing import Any, Mapping, Sequence

from .contracts import OBLIGATION_KINDS, requirement_contract, validate_requirement_contract


ANNOTATION_SCHEMA_VERSION = "1.0"
INSTRUCTIONS_VERSION = "semantic-adequacy-annotation-v1"
FAMILY_TEMPLATE_SCHEMA_VERSION = "sylph-tr.annotation-family-template/1.0"
CONTRACT_COMPONENTS = ("T+", "T-", "B", "X")


class AnnotationWorkflowError(ValueError):
    """Raised when blindness, identity, or hash invariants are violated."""


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _hash(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _without_hash(row: Mapping[str, Any], field: str) -> dict[str, Any]:
    result = deepcopy(dict(row))
    result.pop(field, None)
    return result


def make_family_annotation_template(
    *,
    template_id: str,
    protocol_family: str,
    allowed_obligation_kinds: Sequence[str],
    interpretation_rules: Sequence[str],
) -> dict[str, Any]:
    """Freeze the ontology visible to annotators for one protocol family."""

    if not template_id.strip() or not protocol_family.strip():
        raise AnnotationWorkflowError("template_id and protocol_family are required")
    kinds = sorted({str(item) for item in allowed_obligation_kinds})
    if not kinds or not set(kinds).issubset(OBLIGATION_KINDS):
        raise AnnotationWorkflowError("family template contains unsupported obligation kinds")
    rules = [str(item).strip() for item in interpretation_rules if str(item).strip()]
    if not rules:
        raise AnnotationWorkflowError("at least one interpretation rule is required")
    template = {
        "schema_version": FAMILY_TEMPLATE_SCHEMA_VERSION,
        "template_id": template_id,
        "protocol_family": protocol_family,
        "components": list(CONTRACT_COMPONENTS),
        "required_dispositions": list(CONTRACT_COMPONENTS),
        "allowed_obligation_kinds": kinds,
        "interpretation_rules": rules,
        "candidate_derived_content": False,
        "error_independence_claimed": False,
    }
    template["template_sha256"] = _hash(template)
    return template


def validate_family_annotation_template(raw: Any) -> dict[str, Any]:
    violations: list[str] = []
    if not isinstance(raw, Mapping):
        return {"passed": False, "violations": ["template.not_object"]}
    template = dict(raw)
    if template.get("schema_version") != FAMILY_TEMPLATE_SCHEMA_VERSION:
        violations.append("template.schema_version")
    if not isinstance(template.get("template_id"), str) or not template["template_id"].strip():
        violations.append("template.template_id")
    if not isinstance(template.get("protocol_family"), str) or not template["protocol_family"].strip():
        violations.append("template.protocol_family")
    if template.get("components") != list(CONTRACT_COMPONENTS):
        violations.append("template.components")
    if template.get("required_dispositions") != list(CONTRACT_COMPONENTS):
        violations.append("template.required_dispositions")
    kinds = template.get("allowed_obligation_kinds")
    if not isinstance(kinds, list) or not kinds or not set(map(str, kinds)).issubset(OBLIGATION_KINDS):
        violations.append("template.allowed_obligation_kinds")
    if template.get("candidate_derived_content") is not False:
        violations.append("template.candidate_derived_content")
    if template.get("error_independence_claimed") is not False:
        violations.append("template.error_independence_claim")
    if template.get("template_sha256") != _hash(_without_hash(template, "template_sha256")):
        violations.append("template.hash")
    return {"passed": not violations, "violations": violations, "template": deepcopy(template)}


def make_blind_annotation_packet(
    *, packet_id: str, protocol_id: str, split: str, requirement_text: str,
    protocol_family: str | None = None,
    family_template: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a packet that is structurally incapable of carrying a candidate."""

    values = (packet_id, protocol_id, split, requirement_text)
    if not all(isinstance(value, str) and value.strip() for value in values):
        raise AnnotationWorkflowError("packet fields must be non-empty strings")
    packet = {
        "schema_version": ANNOTATION_SCHEMA_VERSION,
        "instructions_version": INSTRUCTIONS_VERSION,
        "packet_id": packet_id,
        "protocol_id": protocol_id,
        "split": split,
        "requirement_text": requirement_text,
        "requirement_sha256": hashlib.sha256(requirement_text.encode("utf-8")).hexdigest(),
        "blindness_policy": {
            "candidate_artifacts_in_packet": False,
            "candidate_access_prohibited": True,
            "generator_context_access_prohibited": True,
            "other_annotation_access_prohibited": True,
            "error_independence_claimed": False,
        },
        "allowed_obligation_kinds": sorted(OBLIGATION_KINDS),
    }
    if family_template is not None:
        template_validation = validate_family_annotation_template(family_template)
        if not template_validation["passed"]:
            raise AnnotationWorkflowError(
                "invalid family template: " + ", ".join(template_validation["violations"])
            )
        family = str(protocol_family or family_template.get("protocol_family") or "")
        if family != family_template.get("protocol_family"):
            raise AnnotationWorkflowError("packet protocol family must match its frozen template")
        packet["protocol_family"] = family
        packet["family_template"] = deepcopy(dict(family_template))
        packet["allowed_obligation_kinds"] = list(family_template["allowed_obligation_kinds"])
        packet["information_flow_policy"] = {
            "visible_inputs": [
                "requirement_text", "protocol_id", "protocol_family", "split",
                "family_template", "annotation_instructions",
            ],
            "forbidden_inputs": [
                "candidate source", "generated properties", "Tamarin transcript",
                "generator prompt/context", "reference candidate", "other annotation",
            ],
            "enforcement": "packet allowlist plus signed access attestation",
        }
    packet["packet_sha256"] = _hash(packet)
    return packet


def validate_blind_annotation_packet(raw: Any) -> dict[str, Any]:
    violations: list[str] = []
    if not isinstance(raw, Mapping):
        return {"passed": False, "violations": ["packet.not_object"]}
    packet = dict(raw)
    for field in ("packet_id", "protocol_id", "split", "requirement_text"):
        if not isinstance(packet.get(field), str) or not packet[field].strip():
            violations.append(f"packet.{field}")
    if packet.get("schema_version") != ANNOTATION_SCHEMA_VERSION:
        violations.append("packet.schema_version")
    if packet.get("instructions_version") != INSTRUCTIONS_VERSION:
        violations.append("packet.instructions_version")
    requirement = packet.get("requirement_text")
    if isinstance(requirement, str) and packet.get("requirement_sha256") != hashlib.sha256(requirement.encode("utf-8")).hexdigest():
        violations.append("packet.requirement_hash")
    policy = packet.get("blindness_policy")
    if not isinstance(policy, Mapping) or policy.get("candidate_artifacts_in_packet") is not False or policy.get("candidate_access_prohibited") is not True or policy.get("error_independence_claimed") is not False:
        violations.append("packet.blindness_policy")
    if packet.get("packet_sha256") != _hash(_without_hash(packet, "packet_sha256")):
        violations.append("packet.hash")
    # Explicit denylist makes a future packet-format extension fail closed.
    forbidden = {"protocol_dsl", "model_spthy", "candidate", "generated_properties", "tamarin_output", "reference_candidate", "generator_prompt"}
    def nested_keys(value: Any) -> set[str]:
        if isinstance(value, Mapping):
            nested = {str(key) for key in value}
            for item in value.values():
                nested.update(nested_keys(item))
            return nested
        if isinstance(value, list):
            nested: set[str] = set()
            for item in value:
                nested.update(nested_keys(item))
            return nested
        return set()
    if forbidden.intersection(nested_keys(packet)):
        violations.append("packet.contains_candidate_artifact")
    template = packet.get("family_template")
    if template is not None:
        template_validation = validate_family_annotation_template(template)
        violations.extend("packet." + item for item in template_validation["violations"])
        if isinstance(template, Mapping) and packet.get("protocol_family") != template.get("protocol_family"):
            violations.append("packet.template_family_binding")
        if isinstance(template, Mapping) and packet.get("allowed_obligation_kinds") != template.get("allowed_obligation_kinds"):
            violations.append("packet.template_ontology_binding")
    return {"passed": not violations, "violations": violations, "packet": deepcopy(packet)}


def submit_blind_annotation(
    packet: Mapping[str, Any],
    *,
    annotator_code: str,
    obligations: Sequence[Mapping[str, Any]],
    candidate_access_attestation: bool,
    component_dispositions: Mapping[str, Mapping[str, Any]] | None = None,
    access_attestation: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Hash-bind one independent annotation to its candidate-free packet."""

    validation = validate_blind_annotation_packet(packet)
    if not validation["passed"]:
        raise AnnotationWorkflowError("invalid annotation packet: " + ", ".join(validation["violations"]))
    if not isinstance(annotator_code, str) or not annotator_code.strip():
        raise AnnotationWorkflowError("annotator_code must be non-empty")
    if candidate_access_attestation is not False:
        raise AnnotationWorkflowError("candidate-blind annotation requires a false access attestation")
    normalized = [deepcopy(dict(row)) for row in obligations]
    template = packet.get("family_template")
    normalized_dispositions = deepcopy(dict(component_dispositions or {}))
    normalized_access = deepcopy(dict(access_attestation or {}))
    if isinstance(template, Mapping):
        required_access = {
            "candidate_artifacts_accessed": False,
            "generator_context_accessed": False,
            "other_annotation_accessed": False,
            "direct_annotator_coordination": False,
        }
        if any(normalized_access.get(key) is not expected for key, expected in required_access.items()):
            raise AnnotationWorkflowError("family-template annotation requires a complete negative access attestation")
        allowed_kinds = set(map(str, template.get("allowed_obligation_kinds", [])))
        if any(str(row.get("kind")) not in allowed_kinds for row in normalized):
            raise AnnotationWorkflowError("obligation kind is outside the protocol-family template")
        for row in normalized:
            if row.get("component") not in CONTRACT_COMPONENTS:
                raise AnnotationWorkflowError("every templated obligation must name one of T+, T-, B, or X")
        if set(normalized_dispositions) != set(CONTRACT_COMPONENTS):
            raise AnnotationWorkflowError("component dispositions must cover exactly T+, T-, B, and X")
        for component, disposition in normalized_dispositions.items():
            if not isinstance(disposition, Mapping) or disposition.get("status") not in {"covered", "not_applicable"}:
                raise AnnotationWorkflowError(f"invalid disposition for {component}")
            if not isinstance(disposition.get("rationale"), str) or not disposition["rationale"].strip():
                raise AnnotationWorkflowError(f"disposition rationale required for {component}")
            if disposition.get("status") == "covered" and not any(row.get("component") == component for row in normalized):
                raise AnnotationWorkflowError(f"covered component {component} has no obligation")
    draft = requirement_contract(
        contract_id=f"draft-{packet['packet_id']}-{annotator_code}",
        protocol_id=str(packet["protocol_id"]),
        requirement_text=str(packet["requirement_text"]),
        obligations=normalized,
        independence_level="single_annotator",
        candidate_model_access=False,
    )
    contract_validation = validate_requirement_contract(draft)
    if not contract_validation["passed"]:
        codes = [str(row["code"]) for row in contract_validation["violations"]]
        raise AnnotationWorkflowError("invalid obligations: " + ", ".join(codes))
    submission = {
        "schema_version": ANNOTATION_SCHEMA_VERSION,
        "packet_id": packet["packet_id"],
        "packet_sha256": packet["packet_sha256"],
        "annotator_code": annotator_code,
        "candidate_access_attestation": False,
        "access_attestation": normalized_access,
        "family_template_sha256": template.get("template_sha256") if isinstance(template, Mapping) else None,
        "component_dispositions": normalized_dispositions,
        "error_independence_claimed": False,
        "obligations": normalized,
    }
    submission["submission_sha256"] = _hash(submission)
    return submission


def validate_annotation_submission(packet: Mapping[str, Any], raw: Any) -> dict[str, Any]:
    violations: list[str] = []
    packet_validation = validate_blind_annotation_packet(packet)
    if not packet_validation["passed"]:
        violations.extend(packet_validation["violations"])
    if not isinstance(raw, Mapping):
        return {"passed": False, "violations": [*violations, "submission.not_object"]}
    submission = dict(raw)
    if submission.get("schema_version") != ANNOTATION_SCHEMA_VERSION:
        violations.append("submission.schema_version")
    if submission.get("packet_id") != packet.get("packet_id") or submission.get("packet_sha256") != packet.get("packet_sha256"):
        violations.append("submission.packet_binding")
    if submission.get("candidate_access_attestation") is not False:
        violations.append("submission.candidate_access")
    if submission.get("error_independence_claimed") is not False:
        violations.append("submission.error_independence_claim")
    if not isinstance(submission.get("annotator_code"), str) or not submission["annotator_code"].strip():
        violations.append("submission.annotator_code")
    if submission.get("submission_sha256") != _hash(_without_hash(submission, "submission_sha256")):
        violations.append("submission.hash")
    obligations = submission.get("obligations")
    template = packet.get("family_template")
    if isinstance(template, Mapping):
        if submission.get("family_template_sha256") != template.get("template_sha256"):
            violations.append("submission.family_template_binding")
        access = submission.get("access_attestation")
        required_access = {
            "candidate_artifacts_accessed": False,
            "generator_context_accessed": False,
            "other_annotation_accessed": False,
            "direct_annotator_coordination": False,
        }
        if not isinstance(access, Mapping) or any(access.get(key) is not value for key, value in required_access.items()):
            violations.append("submission.access_attestation")
        dispositions = submission.get("component_dispositions")
        if not isinstance(dispositions, Mapping) or set(dispositions) != set(CONTRACT_COMPONENTS):
            violations.append("submission.component_dispositions")
        else:
            for component, disposition in dispositions.items():
                if not isinstance(disposition, Mapping) or disposition.get("status") not in {"covered", "not_applicable"} or not isinstance(disposition.get("rationale"), str) or not disposition["rationale"].strip():
                    violations.append(f"submission.component_disposition.{component}")
    if isinstance(obligations, list):
        if isinstance(template, Mapping):
            allowed_kinds = set(map(str, template.get("allowed_obligation_kinds", [])))
            for index, row in enumerate(obligations):
                if not isinstance(row, Mapping):
                    continue
                if str(row.get("kind")) not in allowed_kinds:
                    violations.append(f"submission.obligations[{index}].family_kind")
                if row.get("component") not in CONTRACT_COMPONENTS:
                    violations.append(f"submission.obligations[{index}].component")
        draft = requirement_contract(
            contract_id="validation-draft",
            protocol_id=str(packet.get("protocol_id") or "invalid"),
            requirement_text=str(packet.get("requirement_text") or "invalid"),
            obligations=[deepcopy(dict(row)) if isinstance(row, Mapping) else row for row in obligations],
            independence_level="single_annotator",
            candidate_model_access=False,
        )
        violations.extend(
            "submission." + str(row["code"])
            for row in validate_requirement_contract(draft)["violations"]
        )
    else:
        violations.append("submission.obligations")
    return {"passed": not violations, "violations": violations, "submission": deepcopy(submission)}


def _semantic_obligation(row: Mapping[str, Any]) -> dict[str, Any]:
    normalized = deepcopy(dict(row))
    for field in ("id", "rationale", "requirement_span", "annotator_note"):
        normalized.pop(field, None)
    return normalized


def annotation_agreement(left: Mapping[str, Any], right: Mapping[str, Any]) -> dict[str, Any]:
    """Report exact semantic-obligation agreement without pretending it is kappa."""

    left_rows = left.get("obligations", [])
    right_rows = right.get("obligations", [])
    if not isinstance(left_rows, list) or not isinstance(right_rows, list):
        raise AnnotationWorkflowError("submissions must contain obligation lists")
    left_set = {_hash(_semantic_obligation(row)) for row in left_rows if isinstance(row, Mapping)}
    right_set = {_hash(_semantic_obligation(row)) for row in right_rows if isinstance(row, Mapping)}
    union = left_set | right_set
    intersection = left_set & right_set
    kinds = sorted(
        {str(row.get("kind")) for row in [*left_rows, *right_rows] if isinstance(row, Mapping)}
    )
    by_kind = {}
    for kind in kinds:
        lset = {_hash(_semantic_obligation(row)) for row in left_rows if isinstance(row, Mapping) and row.get("kind") == kind}
        rset = {_hash(_semantic_obligation(row)) for row in right_rows if isinstance(row, Mapping) and row.get("kind") == kind}
        by_kind[kind] = {
            "left": len(lset),
            "right": len(rset),
            "exact_matches": len(lset & rset),
            "jaccard": len(lset & rset) / len(lset | rset) if lset | rset else 1.0,
        }
    left_dispositions = left.get("component_dispositions", {})
    right_dispositions = right.get("component_dispositions", {})
    component_rows: dict[str, Any] = {}
    agreements = 0
    for component in CONTRACT_COMPONENTS:
        lstatus = left_dispositions.get(component, {}).get("status") if isinstance(left_dispositions, Mapping) else None
        rstatus = right_dispositions.get(component, {}).get("status") if isinstance(right_dispositions, Mapping) else None
        same = lstatus is not None and lstatus == rstatus
        agreements += int(same)
        component_rows[component] = {"left": lstatus, "right": rstatus, "agrees": same}
    precision = len(intersection) / len(right_set) if right_set else (1.0 if not left_set else 0.0)
    recall = len(intersection) / len(left_set) if left_set else (1.0 if not right_set else 0.0)
    return {
        "metric": "exact_semantic_obligation_jaccard",
        "left": len(left_set),
        "right": len(right_set),
        "exact_matches": len(intersection),
        "jaccard": len(intersection) / len(union) if union else 1.0,
        "exact_precision_right_against_left": precision,
        "exact_recall_right_against_left": recall,
        "exact_f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "by_kind": by_kind,
        "component_disposition_agreement": {
            "agreed": agreements,
            "total": len(CONTRACT_COMPONENTS),
            "proportion": agreements / len(CONTRACT_COMPONENTS),
            "rows": component_rows,
        },
        "interpretation": "Agreement measures reproducibility, not correctness or error independence.",
    }


def adjudicate_annotations(
    packet: Mapping[str, Any],
    left: Mapping[str, Any],
    right: Mapping[str, Any],
    *,
    adjudicator_code: str,
    resolved_obligations: Sequence[Mapping[str, Any]],
    adjudication_rationale: str,
) -> dict[str, Any]:
    """Create an eligible contract only from two valid, distinct blind drafts."""

    for name, submission in (("left", left), ("right", right)):
        validation = validate_annotation_submission(packet, submission)
        if not validation["passed"]:
            raise AnnotationWorkflowError(f"invalid {name} submission: " + ", ".join(validation["violations"]))
    if left.get("annotator_code") == right.get("annotator_code"):
        raise AnnotationWorkflowError("dual annotation requires two distinct annotators")
    if not isinstance(adjudicator_code, str) or not adjudicator_code.strip():
        raise AnnotationWorkflowError("adjudicator_code must be non-empty")
    if not isinstance(adjudication_rationale, str) or not adjudication_rationale.strip():
        raise AnnotationWorkflowError("adjudication_rationale must be non-empty")
    resolved = [deepcopy(dict(row)) for row in resolved_obligations]
    template = packet.get("family_template")
    if isinstance(template, Mapping):
        allowed_kinds = set(map(str, template.get("allowed_obligation_kinds", [])))
        for index, row in enumerate(resolved):
            if str(row.get("kind")) not in allowed_kinds:
                raise AnnotationWorkflowError(f"resolved obligation {index} is outside the family template")
            if row.get("component") not in CONTRACT_COMPONENTS:
                raise AnnotationWorkflowError(f"resolved obligation {index} lacks a T+/T-/B/X component")
    agreement = annotation_agreement(left, right)
    oracle_evidence = {
        "schema_version": ANNOTATION_SCHEMA_VERSION,
        "packet": deepcopy(dict(packet)),
        "left_submission": deepcopy(dict(left)),
        "right_submission": deepcopy(dict(right)),
        "adjudication": {
            "adjudicator_code": adjudicator_code,
            "resolved_obligations": resolved,
            "adjudication_rationale": adjudication_rationale,
        },
    }
    oracle_evidence["oracle_evidence_sha256"] = _hash(oracle_evidence)
    contract = requirement_contract(
        contract_id=f"adjudicated-{packet['packet_id']}",
        protocol_id=str(packet["protocol_id"]),
        requirement_text=str(packet["requirement_text"]),
        obligations=resolved,
        independence_level="dual_annotator_adjudicated",
        candidate_model_access=False,
    )
    contract["oracle_provenance"].update(
        {
            "packet_sha256": packet["packet_sha256"],
            "annotator_submission_sha256": [left["submission_sha256"], right["submission_sha256"]],
            "annotator_codes": [left["annotator_code"], right["annotator_code"]],
            "adjudicator_code": adjudicator_code,
            "agreement": agreement,
            "adjudication_rationale_sha256": hashlib.sha256(adjudication_rationale.encode("utf-8")).hexdigest(),
            "oracle_evidence_sha256": oracle_evidence["oracle_evidence_sha256"],
            "family_template_sha256": packet.get("family_template", {}).get("template_sha256") if isinstance(packet.get("family_template"), Mapping) else None,
            "candidate_blind": True,
            "error_independence_claimed": False,
        }
    )
    contract["oracle_provenance"]["provenance_sha256"] = _hash(
        contract["oracle_provenance"]
    )
    validation = validate_requirement_contract(contract)
    if not validation["passed"]:
        codes = [str(row["code"]) for row in validation["violations"]]
        raise AnnotationWorkflowError("invalid adjudicated contract: " + ", ".join(codes))
    return {
        "contract": contract,
        "contract_sha256": validation["contract_sha256"],
        "agreement": agreement,
        "oracle_evidence": oracle_evidence,
        "audit_sha256": _hash(
            {
                "packet_sha256": packet["packet_sha256"],
                "submissions": [left["submission_sha256"], right["submission_sha256"]],
                "contract_sha256": validation["contract_sha256"],
            }
        ),
    }


def validate_oracle_evidence(
    contract: Mapping[str, Any], raw: Any
) -> dict[str, Any]:
    """Replay the complete candidate-blind dual-annotation provenance chain."""

    violations: list[str] = []
    if not isinstance(raw, Mapping):
        return {"passed": False, "violations": ["oracle_evidence.not_object"]}
    evidence = deepcopy(dict(raw))
    supplied_hash = evidence.get("oracle_evidence_sha256")
    if supplied_hash != _hash(_without_hash(evidence, "oracle_evidence_sha256")):
        violations.append("oracle_evidence.hash")
    provenance = contract.get("oracle_provenance")
    if not isinstance(provenance, Mapping) or provenance.get("oracle_evidence_sha256") != supplied_hash:
        violations.append("oracle_evidence.contract_binding")
    packet = evidence.get("packet")
    left = evidence.get("left_submission")
    right = evidence.get("right_submission")
    adjudication = evidence.get("adjudication")
    packet_validation = validate_blind_annotation_packet(packet)
    if not packet_validation["passed"]:
        violations.extend("oracle_evidence." + code for code in packet_validation["violations"])
    if isinstance(packet, Mapping):
        for label, submission in (("left", left), ("right", right)):
            validation = validate_annotation_submission(packet, submission)
            if not validation["passed"]:
                violations.extend(
                    f"oracle_evidence.{label}." + code for code in validation["violations"]
                )
    else:
        violations.append("oracle_evidence.packet")
    if not isinstance(left, Mapping) or not isinstance(right, Mapping):
        violations.append("oracle_evidence.submissions")
    else:
        if left.get("annotator_code") == right.get("annotator_code"):
            violations.append("oracle_evidence.distinct_annotators")
        if isinstance(provenance, Mapping):
            if provenance.get("annotator_submission_sha256") != [
                left.get("submission_sha256"), right.get("submission_sha256")
            ]:
                violations.append("oracle_evidence.submission_binding")
            if provenance.get("annotator_codes") != [
                left.get("annotator_code"), right.get("annotator_code")
            ]:
                violations.append("oracle_evidence.annotator_binding")
            if provenance.get("agreement") != annotation_agreement(left, right):
                violations.append("oracle_evidence.agreement_binding")
    if not isinstance(adjudication, Mapping):
        violations.append("oracle_evidence.adjudication")
    else:
        adjudicator = adjudication.get("adjudicator_code")
        if not isinstance(adjudicator, str) or not adjudicator:
            violations.append("oracle_evidence.adjudicator")
        elif isinstance(left, Mapping) and isinstance(right, Mapping) and adjudicator in {
            left.get("annotator_code"), right.get("annotator_code")
        }:
            violations.append("oracle_evidence.adjudicator_independence")
        if isinstance(provenance, Mapping) and provenance.get("adjudicator_code") != adjudicator:
            violations.append("oracle_evidence.adjudicator_binding")
        resolved = adjudication.get("resolved_obligations")
        if resolved != contract.get("obligations"):
            violations.append("oracle_evidence.resolved_obligations")
        rationale = adjudication.get("adjudication_rationale")
        rationale_hash = hashlib.sha256(str(rationale).encode("utf-8")).hexdigest()
        if not isinstance(rationale, str) or not rationale.strip():
            violations.append("oracle_evidence.rationale")
        elif isinstance(provenance, Mapping) and provenance.get("adjudication_rationale_sha256") != rationale_hash:
            violations.append("oracle_evidence.rationale_binding")
    if isinstance(packet, Mapping):
        if packet.get("requirement_text") != contract.get("requirement_text"):
            violations.append("oracle_evidence.requirement_binding")
        if packet.get("protocol_id") != contract.get("protocol_id"):
            violations.append("oracle_evidence.protocol_binding")
        if isinstance(provenance, Mapping) and provenance.get("packet_sha256") != packet.get("packet_sha256"):
            violations.append("oracle_evidence.packet_binding")
    return {
        "passed": not violations,
        "violations": violations,
        "oracle_evidence_sha256": supplied_hash,
    }
