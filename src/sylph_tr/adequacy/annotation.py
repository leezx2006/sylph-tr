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
_PACKET_FIELDS = frozenset(
    {
        "schema_version",
        "instructions_version",
        "packet_id",
        "protocol_id",
        "split",
        "requirement_text",
        "requirement_sha256",
        "blindness_policy",
        "allowed_obligation_kinds",
        "packet_sha256",
    }
)
_BLINDNESS_POLICY_FIELDS = frozenset(
    {"candidate_artifacts_in_packet", "candidate_access_prohibited"}
)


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


def make_blind_annotation_packet(
    *, packet_id: str, protocol_id: str, split: str, requirement_text: str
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
        },
        "allowed_obligation_kinds": sorted(OBLIGATION_KINDS),
    }
    packet["packet_sha256"] = _hash(packet)
    return packet


def validate_blind_annotation_packet(raw: Any) -> dict[str, Any]:
    violations: list[str] = []
    if not isinstance(raw, Mapping):
        return {"passed": False, "violations": ["packet.not_object"]}
    packet = dict(raw)
    if set(packet) != _PACKET_FIELDS:
        violations.append("packet.fields")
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
    if (
        not isinstance(policy, Mapping)
        or set(policy) != _BLINDNESS_POLICY_FIELDS
        or policy.get("candidate_artifacts_in_packet") is not False
        or policy.get("candidate_access_prohibited") is not True
    ):
        violations.append("packet.blindness_policy")
    if packet.get("allowed_obligation_kinds") != sorted(OBLIGATION_KINDS):
        violations.append("packet.allowed_obligation_kinds")
    if packet.get("packet_sha256") != _hash(_without_hash(packet, "packet_sha256")):
        violations.append("packet.hash")
    # The exact field allowlist above makes every future extension fail closed.
    # Keep the denylist as a specific diagnostic for common accidental leaks.
    forbidden = {"protocol_dsl", "model_spthy", "candidate", "generated_properties", "tamarin_output"}
    if forbidden.intersection(packet):
        violations.append("packet.contains_candidate_artifact")
    return {"passed": not violations, "violations": violations, "packet": deepcopy(packet)}


def submit_blind_annotation(
    packet: Mapping[str, Any],
    *,
    annotator_code: str,
    obligations: Sequence[Mapping[str, Any]],
    candidate_access_attestation: bool,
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
    if not isinstance(submission.get("annotator_code"), str) or not submission["annotator_code"].strip():
        violations.append("submission.annotator_code")
    if submission.get("submission_sha256") != _hash(_without_hash(submission, "submission_sha256")):
        violations.append("submission.hash")
    obligations = submission.get("obligations")
    if isinstance(obligations, list):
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
    return {
        "metric": "exact_semantic_obligation_jaccard",
        "left": len(left_set),
        "right": len(right_set),
        "exact_matches": len(intersection),
        "jaccard": len(intersection) / len(union) if union else 1.0,
        "by_kind": by_kind,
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
    contract = requirement_contract(
        contract_id=f"adjudicated-{packet['packet_id']}",
        protocol_id=str(packet["protocol_id"]),
        requirement_text=str(packet["requirement_text"]),
        obligations=[deepcopy(dict(row)) for row in resolved_obligations],
        independence_level="dual_annotator_adjudicated",
        candidate_model_access=False,
    )
    agreement = annotation_agreement(left, right)
    contract["oracle_provenance"].update(
        {
            "packet_sha256": packet["packet_sha256"],
            "annotator_submission_sha256": [left["submission_sha256"], right["submission_sha256"]],
            "annotator_codes": [left["annotator_code"], right["annotator_code"]],
            "adjudicator_code": adjudicator_code,
            "agreement": agreement,
            "adjudication_rationale_sha256": hashlib.sha256(adjudication_rationale.encode("utf-8")).hexdigest(),
        }
    )
    validation = validate_requirement_contract(contract)
    if not validation["passed"]:
        codes = [str(row["code"]) for row in validation["violations"]]
        raise AnnotationWorkflowError("invalid adjudicated contract: " + ", ".join(codes))
    return {
        "contract": contract,
        "contract_sha256": validation["contract_sha256"],
        "agreement": agreement,
        "audit_sha256": _hash(
            {
                "packet_sha256": packet["packet_sha256"],
                "submissions": [left["submission_sha256"], right["submission_sha256"]],
                "contract_sha256": validation["contract_sha256"],
            }
        ),
    }
