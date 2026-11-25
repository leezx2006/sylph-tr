"""Backend-owned executability and security lemmas for Paper-B workflows."""

from __future__ import annotations

from dataclasses import asdict
import base64
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Callable, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sylph_tr.compiler.property_ast import compile_property_ast
from sylph_tr.verification.proofs import ProofConfig, ProofStatus, run_proof


RESERVED_LEMMA_PREFIX = "SylphTRB_"
LEGACY_SECURITY_INTERFACE_VERSION = "1.0"
SECURITY_INTERFACE_VERSION = "2.0"
SEMANTIC_FIDELITY_EVIDENCE_SCHEMA = "sylph-tr.semantic-fidelity-evidence/3.0"
SEMANTIC_FIDELITY_SIGNATURE_ALGORITHM = "ed25519"
SEMANTIC_FIDELITY_TRUST_STORE_SCHEMA = "sylph-tr.semantic-fidelity-trust-store/1.0"
_FINAL_END = re.compile(r"(?im)^[ \t]*end[ \t]*$")


_V2_EVENT_PARAMETERS: dict[str, list[str]] = {
    "ProtocolStart": ["initiator", "responder", "sid"],
    "MessageSent": ["initiator", "responder", "sid", "transcript"],
    "ProtocolComplete": [
        "initiator",
        "responder",
        "sid",
        "transcript",
        "session_key",
    ],
    "Running": [
        "responder",
        "initiator",
        "sid",
        "transcript",
        "session_key",
    ],
    "Commit": [
        "initiator",
        "responder",
        "sid",
        "transcript",
        "session_key",
    ],
    "Secret": [
        "initiator",
        "responder",
        "sid",
        "transcript",
        "session_key",
    ],
    "RevealLTK": ["actor"],
}

_V2_BASE_FIDELITY_CHECKS = (
    "role_binding",
    "peer_binding",
    "session_binding",
    "transcript_binding",
    "session_key_binding",
    "cryptographic_validation_before_commit",
    "threat_model_alignment",
)


def _canonical_hash(value: Any) -> str:
    payload = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _load_private_key(value: str | bytes) -> Ed25519PrivateKey:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    key = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("semantic-fidelity signing key must be an Ed25519 private key")
    return key


def _load_public_key(value: str | bytes) -> Ed25519PublicKey:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    key = serialization.load_pem_public_key(raw)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("semantic-fidelity trust key must be an Ed25519 public key")
    return key


def semantic_fidelity_key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return "ed25519:" + hashlib.sha256(raw).hexdigest()


def load_semantic_fidelity_trust_store(path: Path) -> dict[str, str]:
    """Load an allowlisted evaluator-to-public-key mapping, rejecting ambiguity."""

    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, Mapping) or payload.get("schema_version") != SEMANTIC_FIDELITY_TRUST_STORE_SCHEMA:
        raise ValueError("invalid semantic-fidelity trust-store schema")
    rows = payload.get("evaluators")
    if not isinstance(rows, list) or not rows:
        raise ValueError("semantic-fidelity trust store has no evaluators")
    result: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError("semantic-fidelity evaluator entry must be an object")
        evaluator = row.get("evaluator")
        public_key_pem = row.get("public_key_pem")
        if not isinstance(evaluator, str) or not evaluator.strip():
            raise ValueError("semantic-fidelity evaluator id is invalid")
        if evaluator in result:
            raise ValueError(f"duplicate semantic-fidelity evaluator: {evaluator}")
        if not isinstance(public_key_pem, str):
            raise ValueError(f"semantic-fidelity evaluator {evaluator} has no public key")
        public_key = _load_public_key(public_key_pem)
        declared_key_id = row.get("key_id")
        if declared_key_id != semantic_fidelity_key_id(public_key):
            raise ValueError(f"semantic-fidelity evaluator {evaluator} key id mismatch")
        result[evaluator] = public_key_pem
    return result


def _action_table(task: Mapping[str, Any]) -> dict[str, int]:
    return {
        str(row["name"]): int(row["arity"])
        for row in task.get("required_actions", [])
        if isinstance(row, Mapping)
        and isinstance(row.get("name"), str)
        and isinstance(row.get("arity"), int)
    }


def _event_arguments(name: str, arity: int) -> list[str]:
    conventional = {
        "Started": ["session"],
        "Sent": ["actor", "session"],
        "Completed": ["session"],
        "Running": ["peer", "session"],
        "Commit": ["actor", "session"],
        "Secret": ["session"],
        "Reveal": ["compromised_actor"],
    }
    arguments = list(conventional.get(name, []))
    if len(arguments) == arity:
        return arguments
    return [f"{name.lower()}_{index + 1}" for index in range(arity)]


def _legacy_property_bundle(task: Mapping[str, Any]) -> dict[str, Any]:
    """Derive a frozen event-level property bundle from a Paper-B task."""

    actions = _action_table(task)
    properties = [str(row) for row in task.get("security_properties", [])]
    violations: list[dict[str, Any]] = []
    property_rows: list[dict[str, Any]] = []
    required_lemmas: list[str] = []
    goal_map: list[dict[str, str]] = []

    executable_name = RESERVED_LEMMA_PREFIX + "Executable"
    required_lemmas.append(executable_name)
    property_rows.append(
        {
            "kind": "reachability",
            "lemma_name": executable_name,
            "goal": None,
            "events": [
                {
                    "action": name,
                    "arguments": _event_arguments(name, arity),
                }
                for name, arity in actions.items()
            ],
            "ordered": False,
        }
    )

    if "authentication" in properties:
        if actions.get("Commit") != 2 or actions.get("Running") != 2:
            violations.append(
                {
                    "code": "paper_b.property.authentication_interface",
                    "message": "authentication requires Commit/2 and Running/2",
                }
            )
        else:
            name = RESERVED_LEMMA_PREFIX + "Authentication"
            required_lemmas.append(name)
            goal_map.append({"goal": "authentication", "lemma": name})
            property_rows.append(
                {
                    "kind": "agreement",
                    "lemma_name": name,
                    "goal": "authentication",
                    "trigger": {
                        "action": "Commit",
                        "arguments": ["actor", "session"],
                    },
                    "witness": {
                        "action": "Running",
                        "arguments": ["peer", "session"],
                    },
                    "agreement_variables": ["session"],
                    "injective": False,
                    "unique_by": [],
                }
            )

    if "secrecy" in properties:
        if actions.get("Secret") != 1:
            violations.append(
                {
                    "code": "paper_b.property.secrecy_interface",
                    "message": "secrecy requires Secret/1",
                }
            )
        else:
            name = RESERVED_LEMMA_PREFIX + "Secrecy"
            required_lemmas.append(name)
            goal_map.append({"goal": "secrecy", "lemma": name})
            exceptions = []
            if actions.get("Reveal") == 1:
                exceptions.append(
                    {
                        "event": {
                            "action": "Reveal",
                            "arguments": ["compromised_actor"],
                        },
                        "timing": "any",
                    }
                )
            property_rows.append(
                {
                    "kind": "secrecy",
                    "lemma_name": name,
                    "goal": "secrecy",
                    "secret_event": {
                        "action": "Secret",
                        "arguments": ["session"],
                    },
                    "secret_variable": "session",
                    "compromise_exceptions": exceptions,
                }
            )

    if "forward_secrecy" in properties:
        if actions.get("Secret") != 1 or actions.get("Reveal") != 1:
            violations.append(
                {
                    "code": "paper_b.property.forward_secrecy_interface",
                    "message": "forward secrecy requires Secret/1 and Reveal/1",
                }
            )
        else:
            name = RESERVED_LEMMA_PREFIX + "ForwardSecrecy"
            required_lemmas.append(name)
            goal_map.append({"goal": "forward_secrecy", "lemma": name})
            property_rows.append(
                {
                    "kind": "secrecy",
                    "lemma_name": name,
                    "goal": "forward_secrecy",
                    "secret_event": {
                        "action": "Secret",
                        "arguments": ["session"],
                    },
                    "secret_variable": "session",
                    "compromise_exceptions": [
                        {
                            "event": {
                                "action": "Reveal",
                                "arguments": ["compromised_actor"],
                            },
                            "timing": "before_secret",
                        }
                    ],
                }
            )

    supported = {"executability", "authentication", "secrecy", "forward_secrecy"}
    unsupported = sorted(set(properties) - supported)
    if unsupported:
        violations.append(
            {
                "code": "paper_b.property.unsupported",
                "message": "task requests unsupported security properties",
                "properties": unsupported,
            }
        )
    context = {
        "theory_name": str(task.get("task_id", "PaperB")),
        "action_facts": [
            {
                "name": name,
                "arity": arity,
                "parameters": _event_arguments(name, arity),
            }
            for name, arity in actions.items()
        ],
        "goal_lemma_map": goal_map,
    }
    document = {"schema_version": "1.0", "properties": property_rows}
    compiled = compile_property_ast(
        document,
        context,
        expected_lemmas=required_lemmas,
    )
    if not compiled["passed"]:
        violations.extend(compiled["violations"])
    return {
        "schema_version": "sylph-tr.paper-b-property-bundle/1.0",
        "passed": not violations,
        "violations": violations,
        "parameter_semantics": {
            name: _event_arguments(name, arity) for name, arity in actions.items()
        },
        "property_ast": document,
        "property_ast_sha256": _canonical_hash(document),
        "required_lemmas": required_lemmas,
        "compiled": compiled,
        "claim_boundary": (
            "event-level executability, secrecy, forward-secrecy, and session "
            "correspondence derived from the frozen Paper-B task interface; not a "
            "complete natural-language protocol oracle"
        ),
    }


def paper_b_required_actions_v2(task: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return the backend-owned event interface for the security endpoint v2.

    The event interface binds roles, a session identifier, the agreed
    transcript, and the session key.  A compromise event is deliberately not
    part of benign executability: it is available only as an exception in
    secrecy properties.
    """

    properties = {str(row) for row in task.get("security_properties", [])}
    names = ["ProtocolStart", "MessageSent", "ProtocolComplete"]
    if "authentication" in properties:
        names.extend(("Running", "Commit"))
    if "secrecy" in properties or "forward_secrecy" in properties:
        names.append("Secret")
    if "forward_secrecy" in properties:
        names.append("RevealLTK")
    return [
        {"name": name, "arity": len(_V2_EVENT_PARAMETERS[name])}
        for name in names
    ]


def _security_interface_version(task: Mapping[str, Any]) -> str:
    explicit = task.get("security_interface_version")
    if explicit is not None:
        return str(explicit)
    actions = _action_table(task)
    if any(
        name in actions
        for name in ("ProtocolStart", "MessageSent", "ProtocolComplete", "RevealLTK")
    ) or actions.get("Commit") == 5:
        return SECURITY_INTERFACE_VERSION
    return LEGACY_SECURITY_INTERFACE_VERSION


def _v2_required_fidelity_checks(properties: Sequence[str]) -> list[str]:
    checks = list(_V2_BASE_FIDELITY_CHECKS)
    requested = set(properties)
    if "authentication" in requested:
        checks.extend(("event_issuance_soundness", "injective_session_binding"))
    if "secrecy" in requested:
        checks.append("secret_not_released_by_honest_rules")
    if "forward_secrecy" in requested:
        checks.append("compromise_timing_bound")
    return checks


def _v2_property_bundle(task: Mapping[str, Any]) -> dict[str, Any]:
    actions = _action_table(task)
    properties = [str(row) for row in task.get("security_properties", [])]
    violations: list[dict[str, Any]] = []
    property_rows: list[dict[str, Any]] = []
    required_lemmas: list[str] = []
    goal_map: list[dict[str, str]] = []

    expected_actions = {
        row["name"]: row["arity"] for row in paper_b_required_actions_v2(task)
    }
    if actions != expected_actions:
        violations.append(
            {
                "code": "paper_b.v2.event_interface",
                "message": "required_actions must exactly match the security endpoint v2 interface",
                "expected": expected_actions,
                "actual": actions,
            }
        )

    executable_events = [
        {
            "action": name,
            "arguments": list(_V2_EVENT_PARAMETERS[name]),
        }
        for name in expected_actions
        if name != "RevealLTK"
    ]
    executable_name = RESERVED_LEMMA_PREFIX + "Executable"
    required_lemmas.append(executable_name)
    property_rows.append(
        {
            "kind": "reachability",
            "lemma_name": executable_name,
            "goal": None,
            "events": executable_events,
            # Non-vacuity requires one trace containing every honest milestone.
            # Authentication supplies its own strict Running-before-Commit order;
            # imposing a total order here would incorrectly forbid co-emitted
            # audit events such as ProtocolComplete and Commit.
            "ordered": False,
        }
    )

    if "authentication" in properties:
        name = RESERVED_LEMMA_PREFIX + "InjectiveAgreement"
        required_lemmas.append(name)
        goal_map.append({"goal": "authentication", "lemma": name})
        property_rows.append(
            {
                "kind": "agreement",
                "lemma_name": name,
                "goal": "authentication",
                "trigger": {
                    "action": "Commit",
                    "arguments": list(_V2_EVENT_PARAMETERS["Commit"]),
                },
                "witness": {
                    "action": "Running",
                    "arguments": list(_V2_EVENT_PARAMETERS["Running"]),
                },
                "agreement_variables": [
                    "initiator",
                    "responder",
                    "sid",
                    "transcript",
                    "session_key",
                ],
                "injective": True,
                "unique_by": ["sid"],
            }
        )

    secret_event = {
        "action": "Secret",
        "arguments": list(_V2_EVENT_PARAMETERS["Secret"]),
    }
    compromise_events = [
        {"action": "RevealLTK", "arguments": [actor]}
        for actor in ("initiator", "responder")
    ]
    if "secrecy" in properties:
        name = RESERVED_LEMMA_PREFIX + "SessionKeySecrecy"
        required_lemmas.append(name)
        goal_map.append({"goal": "secrecy", "lemma": name})
        property_rows.append(
            {
                "kind": "secrecy",
                "lemma_name": name,
                "goal": "secrecy",
                "secret_event": secret_event,
                "secret_variable": "session_key",
                "compromise_exceptions": [
                    {"event": event, "timing": "any"}
                    for event in compromise_events
                    if "RevealLTK" in actions
                ],
            }
        )

    if "forward_secrecy" in properties:
        name = RESERVED_LEMMA_PREFIX + "ForwardSecrecy"
        required_lemmas.append(name)
        goal_map.append({"goal": "forward_secrecy", "lemma": name})
        property_rows.append(
            {
                "kind": "secrecy",
                "lemma_name": name,
                "goal": "forward_secrecy",
                "secret_event": secret_event,
                "secret_variable": "session_key",
                "compromise_exceptions": [
                    {"event": event, "timing": "before_secret"}
                    for event in compromise_events
                ],
            }
        )

    supported = {"executability", "authentication", "secrecy", "forward_secrecy"}
    unsupported = sorted(set(properties) - supported)
    if unsupported:
        violations.append(
            {
                "code": "paper_b.property.unsupported",
                "message": "task requests unsupported security properties",
                "properties": unsupported,
            }
        )

    context = {
        "theory_name": str(task.get("task_id", "PaperB")),
        "action_facts": [
            {
                "name": name,
                "arity": arity,
                "parameters": list(_V2_EVENT_PARAMETERS[name]),
            }
            for name, arity in expected_actions.items()
        ],
        "goal_lemma_map": goal_map,
    }
    document = {"schema_version": "1.0", "properties": property_rows}
    compiled = compile_property_ast(document, context, expected_lemmas=required_lemmas)
    if not compiled["passed"]:
        violations.extend(compiled["violations"])
    public_contract = {
        "schema_version": "sylph-tr.paper-b-public-security-interface/2.0",
        "event_parameters": {
            name: list(_V2_EVENT_PARAMETERS[name]) for name in expected_actions
        },
        "security_goals": [
            row for row in properties if row != "executability"
        ],
        "event_issuance_policy": (
            "Commit and Running must be justified by modeled cryptographic validation; "
            "event placement alone is not semantic-fidelity evidence"
        ),
    }
    required_fidelity_checks = _v2_required_fidelity_checks(properties)
    contract_body = {
        "interface_version": SECURITY_INTERFACE_VERSION,
        "public_contract": public_contract,
        "property_ast_sha256": _canonical_hash(document),
        "required_lemmas": required_lemmas,
        "required_fidelity_checks": required_fidelity_checks,
    }
    return {
        "schema_version": "sylph-tr.paper-b-property-bundle/2.0",
        "security_interface_version": SECURITY_INTERFACE_VERSION,
        "passed": not violations,
        "violations": violations,
        "parameter_semantics": public_contract["event_parameters"],
        "public_contract": public_contract,
        "property_ast": document,
        "property_ast_sha256": _canonical_hash(document),
        "required_lemmas": required_lemmas,
        "required_fidelity_checks": required_fidelity_checks,
        "security_contract_sha256": _canonical_hash(contract_body),
        "compiled": compiled,
        "claim_boundary": (
            "injective role/peer/session/transcript/session-key agreement and "
            "session-specific secrecy are proved only for the declared event interface; "
            "independent candidate-bound semantic-fidelity evidence is additionally mandatory"
        ),
    }


def paper_b_property_bundle(task: Mapping[str, Any]) -> dict[str, Any]:
    """Derive a backend-owned property bundle with frozen V6 compatibility."""

    version = _security_interface_version(task)
    if version == SECURITY_INTERFACE_VERSION:
        return _v2_property_bundle(task)
    if version == LEGACY_SECURITY_INTERFACE_VERSION:
        bundle = _legacy_property_bundle(task)
        bundle["security_interface_version"] = LEGACY_SECURITY_INTERFACE_VERSION
        return bundle
    return {
        "schema_version": "sylph-tr.paper-b-property-bundle/2.0",
        "security_interface_version": version,
        "passed": False,
        "violations": [
            {
                "code": "paper_b.property.interface_version",
                "message": "unsupported security interface version",
                "actual": version,
            }
        ],
        "property_ast": {"schema_version": "1.0", "properties": []},
        "property_ast_sha256": "",
        "required_lemmas": [],
        "compiled": {"passed": False, "lemma_units": [], "rendered_lemmas": []},
    }


def make_semantic_fidelity_evidence(
    source: str,
    bundle: Mapping[str, Any],
    *,
    checks: Mapping[str, bool],
    evaluator: str,
    signing_private_key: str | bytes,
    evaluation_report_sha256: str,
) -> dict[str, Any]:
    """Sign an evaluator-produced judgment bound to exact candidate inputs.

    The private key belongs to the isolated evaluator.  Experiment runners and
    endpoint validators must receive only its public key.
    """

    if not re.fullmatch(r"[0-9a-f]{64}", evaluation_report_sha256):
        raise ValueError("evaluation_report_sha256 must be a lowercase SHA-256 digest")
    private_key = _load_private_key(signing_private_key)

    body = {
        "schema_version": SEMANTIC_FIDELITY_EVIDENCE_SCHEMA,
        "signature_algorithm": SEMANTIC_FIDELITY_SIGNATURE_ALGORITHM,
        "candidate_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "security_contract_sha256": str(bundle.get("security_contract_sha256", "")),
        "evaluator": str(evaluator),
        "evaluator_key_id": semantic_fidelity_key_id(private_key.public_key()),
        "evaluation_report_sha256": evaluation_report_sha256,
        "checks": {str(name): bool(value) for name, value in checks.items()},
    }
    signature = private_key.sign(_canonical_bytes(body))
    return {
        **body,
        "signature": base64.b64encode(signature).decode("ascii"),
        "evidence_sha256": _canonical_hash(body),
    }


def _validate_semantic_fidelity_evidence(
    evidence: Mapping[str, Any] | None,
    *,
    source_sha256: str,
    bundle: Mapping[str, Any],
    trusted_evaluator_public_keys: Mapping[str, str | bytes] | None,
) -> dict[str, Any]:
    violations: list[dict[str, Any]] = []
    if not isinstance(evidence, Mapping):
        return {
            "passed": False,
            "status": "missing",
            "violations": [{"code": "semantic_fidelity.missing"}],
        }
    body = {
        key: value
        for key, value in evidence.items()
        if key not in {"evidence_sha256", "signature"}
    }
    if evidence.get("schema_version") != SEMANTIC_FIDELITY_EVIDENCE_SCHEMA:
        violations.append({"code": "semantic_fidelity.schema"})
    if evidence.get("candidate_sha256") != source_sha256:
        violations.append({"code": "semantic_fidelity.candidate_binding"})
    if evidence.get("security_contract_sha256") != bundle.get("security_contract_sha256"):
        violations.append({"code": "semantic_fidelity.contract_binding"})
    if evidence.get("evidence_sha256") != _canonical_hash(body):
        violations.append({"code": "semantic_fidelity.digest"})
    if not isinstance(evidence.get("evaluator"), str) or not evidence.get("evaluator"):
        violations.append({"code": "semantic_fidelity.evaluator"})
    if evidence.get("signature_algorithm") != SEMANTIC_FIDELITY_SIGNATURE_ALGORITHM:
        violations.append({"code": "semantic_fidelity.signature_algorithm"})
    report_hash = evidence.get("evaluation_report_sha256")
    if not isinstance(report_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", report_hash):
        violations.append({"code": "semantic_fidelity.evaluation_report_binding"})
    evaluator = evidence.get("evaluator")
    trusted_key_value = (
        trusted_evaluator_public_keys.get(evaluator)
        if isinstance(evaluator, str) and trusted_evaluator_public_keys
        else None
    )
    if trusted_key_value is None:
        violations.append({"code": "semantic_fidelity.untrusted_evaluator"})
    else:
        try:
            public_key = _load_public_key(trusted_key_value)
            if evidence.get("evaluator_key_id") != semantic_fidelity_key_id(public_key):
                violations.append({"code": "semantic_fidelity.evaluator_key_binding"})
            signature = base64.b64decode(str(evidence.get("signature", "")), validate=True)
            public_key.verify(signature, _canonical_bytes(body))
        except (InvalidSignature, ValueError, TypeError):
            violations.append({"code": "semantic_fidelity.signature"})
    checks = evidence.get("checks")
    if not isinstance(checks, Mapping):
        checks = {}
        violations.append({"code": "semantic_fidelity.checks"})
    required = list(bundle.get("required_fidelity_checks", []))
    missing = sorted(set(required) - set(checks))
    failed = sorted(name for name in required if checks.get(name) is not True)
    extras = sorted(set(checks) - set(required))
    if missing:
        violations.append({"code": "semantic_fidelity.missing_checks", "checks": missing})
    if failed:
        violations.append({"code": "semantic_fidelity.failed_checks", "checks": failed})
    if extras:
        violations.append({"code": "semantic_fidelity.extra_checks", "checks": extras})
    return {
        "passed": not violations,
        "status": "passed" if not violations else "failed",
        "violations": violations,
        "evidence_sha256": evidence.get("evidence_sha256"),
        "evaluator": evidence.get("evaluator"),
        "checks": dict(checks),
    }


def inject_paper_b_lemmas(source: str, rendered_lemmas: Sequence[str]) -> str:
    if RESERVED_LEMMA_PREFIX in source:
        raise ValueError("candidate collides with the reserved Paper-B lemma namespace")
    matches = list(_FINAL_END.finditer(source))
    if not matches:
        raise ValueError("candidate has no final Tamarin end marker")
    marker = matches[-1]
    injected = "\n\n".join(str(row).strip() for row in rendered_lemmas)
    return source[: marker.start()].rstrip() + "\n\n" + injected + "\n\nend\n"


def evaluate_paper_b_security_endpoint(
    source: str,
    task: Mapping[str, Any],
    *,
    output_path: Path,
    tamarin: str,
    timeout_seconds: float,
    semantic_fidelity_evidence: Mapping[str, Any] | None = None,
    trusted_semantic_fidelity_evaluators: Mapping[str, str | bytes] | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    bundle = paper_b_property_bundle(task)
    interface_version = str(
        bundle.get(
            "security_interface_version", LEGACY_SECURITY_INTERFACE_VERSION
        )
    )
    source_sha256 = hashlib.sha256(source.encode("utf-8")).hexdigest()
    if interface_version == SECURITY_INTERFACE_VERSION:
        fidelity = _validate_semantic_fidelity_evidence(
            semantic_fidelity_evidence,
            source_sha256=source_sha256,
            bundle=bundle,
            trusted_evaluator_public_keys=trusted_semantic_fidelity_evaluators,
        )
    else:
        fidelity = {
            "passed": None,
            "status": "not_required_for_legacy_v6",
            "violations": [],
        }
    if not bundle["passed"]:
        return {
            "schema_version": "sylph-tr.paper-b-security-endpoint/2.0",
            "security_interface_version": interface_version,
            "status": "invalid_property_bundle",
            "executability_proved": False,
            "security_goal_proved": False,
            "proof_endpoint_passed": False,
            "semantic_fidelity_passed": False,
            "semantic_fidelity": fidelity,
            "primary_endpoint_passed": False,
            "property_bundle": bundle,
            "proofs": [],
            "attack_traces": [],
        }
    try:
        proof_source = inject_paper_b_lemmas(
            source, bundle["compiled"]["rendered_lemmas"]
        )
    except ValueError as exc:
        return {
            "schema_version": "sylph-tr.paper-b-security-endpoint/2.0",
            "security_interface_version": interface_version,
            "status": "lemma_injection_rejected",
            "executability_proved": False,
            "security_goal_proved": False,
            "proof_endpoint_passed": False,
            "semantic_fidelity_passed": False,
            "semantic_fidelity": fidelity,
            "primary_endpoint_passed": False,
            "property_bundle": bundle,
            "proofs": [],
            "attack_traces": [],
            "error": str(exc),
        }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(proof_source, encoding="utf-8", newline="\n")
    kind_by_lemma = {
        str(row["lemma_name"]): str(row["kind"])
        for row in bundle["property_ast"]["properties"]
    }
    config = ProofConfig(tamarin=tamarin, timeout_seconds=timeout_seconds, cancelled=cancelled)
    proofs = []
    for unit in bundle["compiled"]["lemma_units"]:
        if cancelled and cancelled():
            break
        result = run_proof(
            output_path,
            str(unit["name"]),
            str(unit["trace_quantifier"]),
            config,
        )
        row = asdict(result)
        row["property_kind"] = kind_by_lemma[str(unit["name"])]
        proofs.append(row)
        if result.status == ProofStatus.CANCELLED.value or (cancelled and cancelled()):
            break
    executable = [row for row in proofs if row["property_kind"] == "reachability"]
    security = [row for row in proofs if row["property_kind"] != "reachability"]
    executability_proved = bool(executable) and all(
        row["status"] == ProofStatus.VERIFIED.value for row in executable
    )
    security_goal_proved = bool(security) and all(
        row["status"] == ProofStatus.VERIFIED.value for row in security
    )
    proof_endpoint = executability_proved and security_goal_proved
    semantic_fidelity_passed = (
        bool(fidelity["passed"])
        if interface_version == SECURITY_INTERFACE_VERSION
        else True
    )
    was_cancelled = bool((cancelled and cancelled()) or any(row["status"] == ProofStatus.CANCELLED.value for row in proofs))
    primary = proof_endpoint and semantic_fidelity_passed and not was_cancelled
    if was_cancelled:
        status = "cancelled"
    elif primary:
        status = "verified"
    elif any(row["status"] == ProofStatus.FALSIFIED.value for row in proofs):
        status = "counterexample"
    elif any(
        row["status"]
        in {
            ProofStatus.TIMEOUT.value,
            ProofStatus.UNKNOWN.value,
            ProofStatus.TOOL_ERROR.value,
        }
        for row in proofs
    ):
        status = "inconclusive"
    elif proof_endpoint and fidelity["status"] == "missing":
        status = "semantic_fidelity_missing"
    elif proof_endpoint and not semantic_fidelity_passed:
        status = "semantic_fidelity_failed"
    else:
        status = "proof_failed"
    return {
        "schema_version": "sylph-tr.paper-b-security-endpoint/2.0",
        "security_interface_version": interface_version,
        "status": status,
        "executability_proved": executability_proved,
        "security_goal_proved": security_goal_proved,
        "proof_endpoint_passed": proof_endpoint,
        "semantic_fidelity_passed": semantic_fidelity_passed,
        "semantic_fidelity": fidelity,
        "primary_endpoint_passed": primary,
        "property_bundle": bundle,
        "proof_source_path": str(output_path),
        "proof_source_sha256": hashlib.sha256(proof_source.encode("utf-8")).hexdigest(),
        "proofs": proofs,
        "attack_traces": [row["attack_trace"] for row in proofs if row.get("attack_trace")],
    }


__all__ = [
    "LEGACY_SECURITY_INTERFACE_VERSION",
    "RESERVED_LEMMA_PREFIX",
    "SECURITY_INTERFACE_VERSION",
    "SEMANTIC_FIDELITY_EVIDENCE_SCHEMA",
    "SEMANTIC_FIDELITY_SIGNATURE_ALGORITHM",
    "SEMANTIC_FIDELITY_TRUST_STORE_SCHEMA",
    "evaluate_paper_b_security_endpoint",
    "inject_paper_b_lemmas",
    "load_semantic_fidelity_trust_store",
    "make_semantic_fidelity_evidence",
    "paper_b_property_bundle",
    "paper_b_required_actions_v2",
    "semantic_fidelity_key_id",
]
