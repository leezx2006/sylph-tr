"""Typed, executable protocol operators for the canonical Semantic Action path.

The existing semantic sketch catalog is retrieval guidance.  This module adds
host-owned operators whose contracts can be checked and whose constructors
produce deterministic requirement and Semantic Action fragments.  Operators
never carry proof authority: their output must still pass the existing
Semantic Action kernel, Rule Seal, Tamarin checks, and independent fidelity
gate.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256

from sylph_tr.domain.semantic_types import REQUIREMENT_ENVIRONMENT_VERSION
from sylph_tr.domain.semantic_types import SEMANTIC_ACTION_PLAN_VERSION
from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment


EXECUTABLE_OPERATOR_VERSION = "sylph-tr.executable-protocol-operator/1.0"
EXECUTABLE_OPERATOR_CATALOG_VERSION = (
    "sylph-tr.executable-protocol-operator-catalog/1.0"
)
EXECUTABLE_COMPOSITION_VERSION = "sylph-tr.executable-operator-composition/1.0"
EXECUTABLE_PROVENANCE_VERSION = "sylph-tr.executable-operator-provenance/1.0"


@dataclass(frozen=True, slots=True)
class OperatorDiagnostic:
    code: str
    operator: str
    message: str
    repair_scope: str
    requires_sketch_rollback: bool
    consumer_port: str | None = None
    missing_value: str | None = None
    candidate_producers: tuple[str, ...] = ()

    def to_data(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "code": self.code,
            "operator": self.operator,
            "message": self.message,
            "repair_scope": self.repair_scope,
            "requires_sketch_rollback": self.requires_sketch_rollback,
            "candidate_producers": list(self.candidate_producers),
        }
        if self.consumer_port is not None:
            body["consumer_port"] = self.consumer_port
        if self.missing_value is not None:
            body["missing_value"] = self.missing_value
        return body


FragmentConstructor = Callable[[Mapping[str, str]], dict[str, Any]]


@dataclass(frozen=True, slots=True)
class ExecutableOperator:
    operator_id: str
    semantic_intent: tuple[str, ...]
    role_parameters: tuple[str, ...]
    value_inputs: Mapping[str, str]
    preconditions: tuple[str, ...]
    message_contract: Mapping[str, Any]
    state_contract: Mapping[str, Any]
    knowledge_contract: Mapping[str, Any]
    event_contract: Mapping[str, Any]
    property_obligations: tuple[str, ...]
    composition_ports: Mapping[str, Mapping[str, Any]]
    negative_conditions: tuple[str, ...]
    literature_basis: tuple[str, ...]
    constructor: FragmentConstructor

    def to_data(self) -> dict[str, Any]:
        body = {
            "schema_version": EXECUTABLE_OPERATOR_VERSION,
            "operator_id": self.operator_id,
            "semantic_intent": list(self.semantic_intent),
            "type_parameters": {},
            "role_parameters": list(self.role_parameters),
            "value_inputs": dict(self.value_inputs),
            "preconditions": list(self.preconditions),
            "message_contract": dict(self.message_contract),
            "state_contract": dict(self.state_contract),
            "knowledge_contract": dict(self.knowledge_contract),
            "event_contract": dict(self.event_contract),
            "property_obligations": list(self.property_obligations),
            "composition_ports": {
                key: dict(value) for key, value in self.composition_ports.items()
            },
            "ir_constructor": {
                "kind": "host_python_constructor",
                "callable": self.constructor.__name__,
                "deterministic": True,
                "llm_code_accepted": False,
            },
            "negative_conditions": list(self.negative_conditions),
            "provenance": {
                "literature_basis": list(self.literature_basis),
                "proof_authority": "none_requires_fresh_rule_seal_and_tamarin",
            },
        }
        return {**body, "source_hash": canonical_sha256(body)}


def _fragment(kind: str, bindings: Mapping[str, str], **effects: Any) -> dict[str, Any]:
    """Return a closed host-owned fragment, never raw Tamarin or free variables."""

    return {
        "fragment_kind": kind,
        "bindings": dict(sorted((str(k), str(v)) for k, v in bindings.items())),
        "effects": effects,
        "deterministic": True,
        "proof_authority": "none",
    }


def _fresh_challenge(bindings: Mapping[str, str]) -> dict[str, Any]:
    return _fragment(
        "fresh_challenge",
        bindings,
        operations=["fresh_value", "create_state", "send_message"],
        outputs=["fresh_challenge", "pending_challenge_state"],
    )


def _signed_transcript(bindings: Mapping[str, str]) -> dict[str, Any]:
    return _fragment(
        "signed_transcript_authentication",
        bindings,
        operations=[
            "build_transcript",
            "sign_registered",
            "build_local_transcript",
            "compare_bound_field",
            "verify_registered_signature",
        ],
        outputs=["signature_evidence", "verified_peer_evidence"],
    )


def _mac_transcript(bindings: Mapping[str, str]) -> dict[str, Any]:
    return _fragment(
        "mac_transcript_authentication",
        bindings,
        operations=["build_transcript", "compute_mac", "verify_mac"],
        outputs=["mac_evidence", "verified_peer_evidence"],
    )


def _proof_of_possession(bindings: Mapping[str, str]) -> dict[str, Any]:
    return _fragment(
        "proof_of_possession",
        bindings,
        operations=["build_transcript", "sign_registered", "verify_registered_signature"],
        outputs=["possession_evidence", "verified_possession"],
    )


def _ephemeral_dh(bindings: Mapping[str, str]) -> dict[str, Any]:
    return _fragment(
        "ephemeral_diffie_hellman",
        bindings,
        operations=["fresh_value", "contribute_dh_share"],
        outputs=["local_exponent", "local_share", "peer_share"],
    )


def _session_key(bindings: Mapping[str, str]) -> dict[str, Any]:
    return _fragment(
        "session_key_derivation",
        bindings,
        operations=["derive_session_key"],
        inputs=["local_exponent", "peer_share"],
        outputs=["session_key"],
    )


def _key_confirmation(bindings: Mapping[str, str]) -> dict[str, Any]:
    return _fragment(
        "key_confirmation",
        bindings,
        operations=["compute_mac", "verify_mac", "confirm_session_key"],
        inputs=["session_key", "confirmation_transcript"],
        outputs=["verified_key_confirmation"],
    )


def _one_time_authorization(bindings: Mapping[str, str]) -> dict[str, Any]:
    return _fragment(
        "one_time_authorization",
        bindings,
        operations=["create_state", "consume_state"],
        outputs=["linear_authorization_capability"],
    )


def _linear_state(bindings: Mapping[str, str]) -> dict[str, Any]:
    return _fragment(
        "linear_state_transition",
        bindings,
        operations=["create_state", "consume_state"],
        inputs=["continuation_values"],
        outputs=["transported_continuation_values"],
    )


def _threshold_approval(bindings: Mapping[str, str]) -> dict[str, Any]:
    return _fragment(
        "nested_or_threshold_approval",
        bindings,
        operations=["verify_registered_signature", "consume_state"],
        inputs=["approval_evidence_set", "common_transcript"],
        outputs=["verified_threshold_evidence"],
    )


def _commit_after_evidence(bindings: Mapping[str, str]) -> dict[str, Any]:
    return _fragment(
        "commit_after_peer_evidence",
        bindings,
        operations=["emit_commit"],
        inputs=["verified_peer_evidence"],
        outputs=["commit_event"],
    )


def _secrecy_exception(bindings: Mapping[str, str]) -> dict[str, Any]:
    return _fragment(
        "secrecy_with_compromise_exception",
        bindings,
        operations=["emit_secret"],
        inputs=["secret_value", "explicit_compromise_policy"],
        outputs=["secrecy_obligation"],
    )


def _op(
    operator_id: str,
    *,
    intents: Sequence[str],
    roles: Sequence[str],
    values: Mapping[str, str],
    preconditions: Sequence[str],
    message: Mapping[str, Any],
    state: Mapping[str, Any],
    knowledge: Mapping[str, Any],
    event: Mapping[str, Any],
    obligations: Sequence[str],
    ports: Mapping[str, Mapping[str, Any]],
    negative: Sequence[str],
    constructor: FragmentConstructor,
) -> ExecutableOperator:
    return ExecutableOperator(
        operator_id=operator_id,
        semantic_intent=tuple(intents),
        role_parameters=tuple(roles),
        value_inputs=dict(values),
        preconditions=tuple(preconditions),
        message_contract=dict(message),
        state_contract=dict(state),
        knowledge_contract=dict(knowledge),
        event_contract=dict(event),
        property_obligations=tuple(obligations),
        composition_ports={key: dict(value) for key, value in ports.items()},
        negative_conditions=tuple(negative),
        literature_basis=(
            "Dolev-Yao symbolic network model",
            "Lowe-style agreement event discipline",
            "Tamarin multiset-rewriting linear-fact semantics",
        ),
        constructor=constructor,
    )


_OPERATORS: tuple[ExecutableOperator, ...] = (
    _op(
        "fresh_challenge",
        intents=("freshness", "replay_prevention"),
        roles=("issuer", "recipient"),
        values={"challenge": "Challenge"},
        preconditions=("issuer owns fresh challenge",),
        message={"must_send": ["challenge"], "sender": "issuer", "receiver": "recipient"},
        state={"linear": True, "must_carry": ["challenge"]},
        knowledge={"issuer_before": [], "recipient_after": ["challenge"]},
        event={},
        obligations=("executability",),
        ports={
            "challenge": {"direction": "out", "type": "Challenge"},
            "pending_state": {"direction": "out", "type": "LinearState"},
        },
        negative=("globally reusable challenge",),
        constructor=_fresh_challenge,
    ),
    _op(
        "signed_transcript_authentication",
        intents=("authentication", "transcript_binding"),
        roles=("signer", "verifier"),
        values={"transcript": "Transcript", "evidence": "Signature", "verified": "Verified"},
        preconditions=("registered verifier key", "local transcript reconstruction"),
        message={"must_send": ["signature evidence", "required transcript fields"]},
        state={},
        knowledge={"verifier_before": ["all transcript components"]},
        event={"running_after": "sign", "commit_after": "verify"},
        obligations=("injective_agreement",),
        ports={
            "transcript": {"direction": "in", "type": "Transcript"},
            "verified_peer_evidence": {"direction": "out", "type": "Verified"},
        },
        negative=("message-supplied verification key", "received transcript used without local reconstruction"),
        constructor=_signed_transcript,
    ),
    _op(
        "mac_transcript_authentication",
        intents=("authentication", "transcript_binding"),
        roles=("producer", "verifier"),
        values={"transcript": "Transcript", "evidence": "Mac", "verified": "Verified"},
        preconditions=("pre-established shared key",),
        message={"must_send": ["MAC evidence", "required transcript fields"]},
        state={},
        knowledge={"both_roles_before": ["shared key"]},
        event={"commit_after": "verify_mac"},
        obligations=("injective_agreement",),
        ports={"verified_peer_evidence": {"direction": "out", "type": "Verified"}},
        negative=("shared key absent",),
        constructor=_mac_transcript,
    ),
    _op(
        "proof_of_possession",
        intents=("holder_binding", "authentication"),
        roles=("holder", "verifier"),
        values={"holder_key": "SigningPrivateKey", "verified": "Verified"},
        preconditions=("holder private key never crosses network",),
        message={"must_send": ["possession signature"]},
        state={},
        knowledge={"holder_before": ["holder private key"]},
        event={"commit_after": "possession verification"},
        obligations=("holder_binding",),
        ports={"verified_possession": {"direction": "out", "type": "Verified"}},
        negative=("proof generated by non-holder",),
        constructor=_proof_of_possession,
    ),
    _op(
        "ephemeral_diffie_hellman",
        intents=("fresh_key_exchange",),
        roles=("local", "peer"),
        values={"exponent": "DhExponent", "share": "DhShare"},
        preconditions=("fresh exponent per session",),
        message={"must_send": ["local share"]},
        state={"must_carry": ["local exponent", "local share"]},
        knowledge={"local_only": ["local exponent"]},
        event={},
        obligations=("executability",),
        ports={
            "local_exponent": {"direction": "out", "type": "DhExponent"},
            "local_share": {"direction": "out", "type": "DhShare"},
            "peer_share": {"direction": "in", "type": "DhShare"},
        },
        negative=("reused exponent",),
        constructor=_ephemeral_dh,
    ),
    _op(
        "session_key_derivation",
        intents=("session_key",),
        roles=("local", "peer"),
        values={"local_exponent": "DhExponent", "peer_share": "DhShare", "session_key": "SessionKey"},
        preconditions=("DH owners match selected roles",),
        message={},
        state={"must_carry": ["session key when used later"]},
        knowledge={"local_before": ["local exponent", "peer share"]},
        event={},
        obligations=("session_key_consistency",),
        ports={
            "local_exponent": {"direction": "in", "type": "DhExponent"},
            "peer_share": {"direction": "in", "type": "DhShare"},
            "session_key": {"direction": "out", "type": "SessionKey"},
        },
        negative=("peer share unavailable",),
        constructor=_session_key,
    ),
    _op(
        "key_confirmation",
        intents=("key_confirmation", "agreement"),
        roles=("producer", "verifier"),
        values={"session_key": "SessionKey", "transcript": "Transcript", "verified": "Verified"},
        preconditions=("session key derived", "confirmation binds transcript"),
        message={"must_send": ["confirmation evidence"]},
        state={"must_carry": ["session key", "transcript"]},
        knowledge={"both_roles_before": ["session key"]},
        event={"commit_after": "confirmation verification"},
        obligations=("session_key_consistency", "injective_agreement"),
        ports={
            "session_key": {"direction": "in", "type": "SessionKey"},
            "verified_key_confirmation": {"direction": "out", "type": "Verified"},
        },
        negative=("unconfirmed key acceptance",),
        constructor=_key_confirmation,
    ),
    _op(
        "one_time_authorization",
        intents=("authorization", "replay_prevention"),
        roles=("issuer", "consumer"),
        values={"authorization_context": "Transcript"},
        preconditions=("authorization identifier is session-bound",),
        message={"must_send": ["authorization context"]},
        state={"linear": True, "consume_exactly_once": True},
        knowledge={"consumer_before": ["verified authorization"]},
        event={"commit_after": "linear consume"},
        obligations=("injective_agreement",),
        ports={"authorization_state": {"direction": "out", "type": "LinearState"}},
        negative=("persistent reusable authorization",),
        constructor=_one_time_authorization,
    ),
    _op(
        "linear_state_transition",
        intents=("state_lifecycle",),
        roles=("owner",),
        values={"continuation_values": "Any"},
        preconditions=("single owner or declared access role",),
        message={},
        state={"linear": True, "consume_exactly_once": True},
        knowledge={"owner_after": ["all continuation fields"]},
        event={},
        obligations=("executability",),
        ports={
            "continuation_values": {"direction": "in", "type": "Any"},
            "transported_values": {"direction": "out", "type": "Any"},
        },
        negative=("owner replaced by current role",),
        constructor=_linear_state,
    ),
    _op(
        "nested_or_threshold_approval",
        intents=("threshold_authorization",),
        roles=("approver_a", "approver_b", "verifier"),
        values={"common_transcript": "Transcript", "verified": "Verified"},
        preconditions=("independent approval evidence", "identical context"),
        message={"must_send": ["both approval evidence values"]},
        state={"linear": True, "consume_exactly_once": True},
        knowledge={"verifier_before": ["both verification keys", "all transcript fields"]},
        event={"commit_after": "both verifications"},
        obligations=("injective_agreement",),
        ports={"verified_threshold_evidence": {"direction": "out", "type": "Verified"}},
        negative=("one approval reused as two",),
        constructor=_threshold_approval,
    ),
    _op(
        "commit_after_peer_evidence",
        intents=("event_ordering",),
        roles=("claimant",),
        values={"verified": "Verified"},
        preconditions=("verified evidence is locally derived",),
        message={},
        state={},
        knowledge={"claimant_before": ["verified peer evidence"]},
        event={"requires_guard": True},
        obligations=("injective_agreement",),
        ports={"verified_peer_evidence": {"direction": "in", "type": "Verified"}},
        negative=("commit before verification",),
        constructor=_commit_after_evidence,
    ),
    _op(
        "secrecy_with_compromise_exception",
        intents=("secrecy", "compromise_model"),
        roles=("owner",),
        values={"secret": "Any"},
        preconditions=("secret is never output", "compromise is explicit"),
        message={"forbidden_fields": ["secret"]},
        state={},
        knowledge={"adversary_absent": ["secret"]},
        event={"secret_after": "secret derivation"},
        obligations=("secrecy",),
        ports={"secret_value": {"direction": "in", "type": "Any"}},
        negative=("implicit compromise exception", "network output of secret"),
        constructor=_secrecy_exception,
    ),
)

_OPERATOR_BY_ID = {operator.operator_id: operator for operator in _OPERATORS}


def executable_operator_catalog() -> dict[str, Any]:
    body = {
        "schema_version": EXECUTABLE_OPERATOR_CATALOG_VERSION,
        "operators": [operator.to_data() for operator in _OPERATORS],
        "authority": "host_constraints_and_constructors_only_no_proof_authority",
    }
    return {**body, "catalog_sha256": canonical_sha256(body)}


def get_executable_operator(operator_id: str) -> ExecutableOperator:
    try:
        return _OPERATOR_BY_ID[str(operator_id)]
    except KeyError as exc:
        raise KeyError(f"unknown executable protocol operator: {operator_id}") from exc


def executable_operator_selection_contract(
    environment: RequirementEnvironment | Mapping[str, Any],
    *,
    candidate_operator_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Closed LLM contract: choose declared operators and declared bindings only."""

    env = (
        environment
        if isinstance(environment, RequirementEnvironment)
        else validate_requirement_environment(environment)
    )
    candidates = sorted(
        set(candidate_operator_ids or _OPERATOR_BY_ID)
        & set(_OPERATOR_BY_ID)
    )
    if not candidates:
        raise ValueError("candidate_operator_ids must contain a supported operator")
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "schema_version": {
                "type": "string",
                "enum": [EXECUTABLE_COMPOSITION_VERSION],
            },
            "protocol_id": {"type": "string", "enum": [env.protocol_id]},
            "operator_ids": {
                "type": "array",
                "minItems": 1,
                "uniqueItems": True,
                "items": {"type": "string", "enum": candidates},
            },
            "role_bindings": {
                "type": "object",
                "additionalProperties": {
                    "type": "string",
                    "enum": sorted(env.roles),
                },
            },
        },
        "required": ["schema_version", "protocol_id", "operator_ids", "role_bindings"],
    }


def _diagnostic(
    code: str,
    operator: str,
    message: str,
    *,
    repair_scope: str = "operator_wiring",
    rollback: bool = False,
    consumer_port: str | None = None,
    missing_value: str | None = None,
    producers: Sequence[str] = (),
) -> dict[str, Any]:
    return OperatorDiagnostic(
        code=code,
        operator=operator,
        message=message,
        repair_scope=repair_scope,
        requires_sketch_rollback=rollback,
        consumer_port=consumer_port,
        missing_value=missing_value,
        candidate_producers=tuple(producers),
    ).to_data()


def _origin(
    operator_id: str,
    instance_id: str,
    retrieval_unit_ids: Sequence[str],
) -> dict[str, Any]:
    operator = get_executable_operator(operator_id)
    return {
        "schema_version": EXECUTABLE_PROVENANCE_VERSION,
        "operator_id": operator_id,
        "operator_version": EXECUTABLE_OPERATOR_VERSION,
        "operator_instance_id": instance_id,
        "retrieval_unit_ids": sorted(set(map(str, retrieval_unit_ids))),
        "source_hash": operator.to_data()["source_hash"],
        "generated_by": "deterministic_executable_operator_elaborator",
        "proof_authority": "none",
    }


def _append_unique(items: list[str], values: Sequence[str]) -> list[str]:
    for value in values:
        if value not in items:
            items.append(value)
    return items


def compose_signed_challenge_vertical_slice(
    requirement_environment: Mapping[str, Any],
    *,
    retrieval_unit_ids: Sequence[str] = (),
) -> dict[str, Any]:
    """Close and compose the first executable signed-challenge vertical slice.

    The function either returns a fully host-generated Semantic Action Plan or
    a stable diagnostic.  It never calls an LLM and never weakens a declared
    security goal.  The returned environment only adds fields that are
    necessary to transport or locally reconstruct already-declared semantics.
    """

    try:
        env = validate_requirement_environment(requirement_environment)
    except SemanticActionError as exc:
        return {
            "schema_version": EXECUTABLE_COMPOSITION_VERSION,
            "supported": False,
            "diagnostics": [
                _diagnostic(
                    "composition.invalid_requirement_environment",
                    "signed_transcript_authentication",
                    str(exc),
                    repair_scope="requirement_semantics",
                    rollback=True,
                )
            ],
        }
    relations = env.semantic_relations or {}
    authentications = relations.get("authentications", {})
    signatures = [
        (str(verified_ref), dict(row))
        for verified_ref, row in authentications.items()
        if isinstance(row, Mapping) and row.get("kind") == "signature"
    ]
    if len(env.roles) != 2 or len(signatures) != 1:
        return {
            "schema_version": EXECUTABLE_COMPOSITION_VERSION,
            "supported": False,
            "diagnostics": [
                _diagnostic(
                    "composition.vertical_slice_not_applicable",
                    "signed_transcript_authentication",
                    "the first vertical slice requires exactly two roles and one signature authentication",
                    repair_scope="sketch_selection",
                    rollback=True,
                )
            ],
        }

    verified_ref, authentication = signatures[0]
    signer = str(authentication["producer_role"])
    verifier = str(authentication["verifier_role"])
    transcript_ref = str(authentication["message_ref"])
    evidence_ref = str(authentication["evidence_ref"])
    transcript_relations = relations.get("transcripts", {})
    components = list(transcript_relations.get(transcript_ref, []))
    if len(components) < 2:
        return {
            "schema_version": EXECUTABLE_COMPOSITION_VERSION,
            "supported": False,
            "diagnostics": [
                _diagnostic(
                    "composition.transcript_contract_missing",
                    "signed_transcript_authentication",
                    f"{transcript_ref} has no closed component relation",
                    repair_scope="requirement_semantics",
                    rollback=True,
                )
            ],
        }

    challenges = [
        value_ref
        for value_ref, semantic_type in env.values.items()
        if semantic_type.kind in {"Challenge", "Nonce"}
        and env.value_creators.get(value_ref) == verifier
        and value_ref in components
    ]
    if len(challenges) != 1:
        return {
            "schema_version": EXECUTABLE_COMPOSITION_VERSION,
            "supported": False,
            "diagnostics": [
                _diagnostic(
                    "composition.fresh_challenge_ambiguous",
                    "fresh_challenge",
                    "expected one verifier-created fresh challenge in the signed transcript",
                    repair_scope="requirement_semantics",
                    rollback=True,
                )
            ],
        }
    challenge_ref = challenges[0]
    response_messages = [
        message_id
        for message_id, row in env.messages.items()
        if row["sender"] == signer
        and row["receiver"] == verifier
        and evidence_ref in row["fields"]
    ]
    ordered_message_ids = list(env.messages)
    response_index = (
        ordered_message_ids.index(response_messages[0])
        if len(response_messages) == 1
        else -1
    )
    challenge_messages = [
        message_id
        for message_id, row in env.messages.items()
        if row["sender"] == verifier
        and row["receiver"] == signer
        and challenge_ref in row["fields"]
        and ordered_message_ids.index(message_id) < response_index
    ]
    if len(challenge_messages) != 1 or len(response_messages) != 1:
        return {
            "schema_version": EXECUTABLE_COMPOSITION_VERSION,
            "supported": False,
            "diagnostics": [
                _diagnostic(
                    "composition.message_edge_missing",
                    "fresh_challenge",
                    "expected one challenge edge and one signed response edge",
                    repair_scope="requirement_semantics",
                    rollback=True,
                )
            ],
        }
    challenge_message = challenge_messages[0]
    response_message = response_messages[0]
    challenge_index = ordered_message_ids.index(challenge_message)
    signer_components = {
        component
        for component in components
        if env.value_creators.get(component) == signer
    }
    prerequisite_messages = [
        message_id
        for message_id, row in env.messages.items()
        if ordered_message_ids.index(message_id) < challenge_index
        and row["sender"] == signer
        and row["receiver"] == verifier
        and signer_components <= set(row["fields"])
    ]
    if len(prerequisite_messages) > 1:
        return {
            "schema_version": EXECUTABLE_COMPOSITION_VERSION,
            "supported": False,
            "diagnostics": [
                _diagnostic(
                    "composition.prerequisite_message_ambiguous",
                    "fresh_challenge",
                    "multiple pre-challenge messages cover all signer-created transcript components",
                    repair_scope="sketch_selection",
                    rollback=True,
                )
            ],
        }
    prerequisite_message = (
        prerequisite_messages[0] if prerequisite_messages else None
    )
    prerequisite_fields = (
        set(env.messages[prerequisite_message]["fields"])
        if prerequisite_message is not None
        else set()
    )

    augmented = deepcopy(dict(env.normalized))
    messages_by_id = {str(row["id"]): row for row in augmented["messages"]}
    challenge_fields = messages_by_id[challenge_message]["fields"]
    response_fields = messages_by_id[response_message]["fields"]
    state_rows = [
        row
        for row in augmented["states"]
        if row["owner"] == verifier and row["persistent"] is False
    ]
    if len(state_rows) > 1:
        containing = [row for row in state_rows if challenge_ref in row["fields"]]
        state_rows = containing
    if not state_rows:
        state_id = f"{challenge_ref}_pending_state"
        state = {
            "id": state_id,
            "owner": verifier,
            "access_roles": [verifier],
            "persistent": False,
            "initial": False,
            "fields": [challenge_ref],
        }
        augmented["states"].append(state)
    elif len(state_rows) == 1:
        state = state_rows[0]
        state_id = str(state["id"])
    else:
        return {
            "schema_version": EXECUTABLE_COMPOSITION_VERSION,
            "supported": False,
            "diagnostics": [
                _diagnostic(
                    "composition.linear_state_ambiguous",
                    "linear_state_transition",
                    "no unique verifier-owned linear state can carry the challenge",
                    repair_scope="sketch_selection",
                    rollback=True,
                )
            ],
        }

    # A state that carries a value freshly created by this very operator
    # instance cannot already exist in the initial multiset.  Requirement
    # extraction sometimes marks all declared states as initial; for the
    # uniquely selected pending-challenge state this normalization is
    # deterministic and preserves the declared one-shot lifecycle.
    if state.get("initial") is True and challenge_ref in state.get("fields", []):
        state["initial"] = False

    # Remove fields that the verifier cannot know when it creates the pending
    # state.  Signer-owned values remain state-carried only when a unique
    # pre-challenge request has already transported them.
    state["fields"] = [
        field
        for field in state["fields"]
        if env.value_creators.get(field) != signer
        or field in prerequisite_fields
    ]

    diagnostics: list[dict[str, Any]] = []
    for component in components:
        if component in env.public_values:
            continue
        creator = env.value_creators.get(component)
        if creator == verifier:
            _append_unique(challenge_fields, [component])
            _append_unique(state["fields"], [component])
        elif creator == signer:
            if (
                prerequisite_message is not None
                and component in prerequisite_fields
            ):
                # This value is already bound by the request and carried in
                # the verifier's continuation. Rebinding it from the response
                # would require an unsupported state/network correspondence.
                _append_unique(state["fields"], [component])
            else:
                _append_unique(response_fields, [component])
        else:
            diagnostics.append(
                _diagnostic(
                    "composition.knowledge_source_unsupported",
                    "signed_transcript_authentication",
                    f"no legal two-party transport source for transcript component {component}",
                    repair_scope="sketch_selection",
                    rollback=True,
                    consumer_port="transcript_component",
                    missing_value=component,
                )
            )
    if diagnostics:
        return {
            "schema_version": EXECUTABLE_COMPOSITION_VERSION,
            "supported": False,
            "diagnostics": diagnostics,
        }

    _append_unique(response_fields, [transcript_ref, evidence_ref])
    _append_unique(state["fields"], [challenge_ref])
    local_transcript_ref = f"{transcript_ref}_local_at_{verifier}"
    if local_transcript_ref not in {row["id"] for row in augmented["values"]}:
        augmented["values"].append(
            {
                "id": local_transcript_ref,
                "type": {"kind": "Transcript"},
                "creator": None,
                "public": False,
            }
        )
    semantic_relations = augmented.setdefault(
        "semantic_relations",
        {"transcripts": {}, "hash_bindings": {}, "authentications": {}, "dh_exchanges": {}},
    )
    semantic_relations["transcripts"][local_transcript_ref] = list(components)
    deterministic_note = (
        "Executable operator elaboration adds a distinct verifier-local transcript alias, "
        "transports every non-public component on its unique legal message edge, and "
        "carries verifier-owned continuation values through one non-initial linear state."
    )
    provenance = augmented.get("provenance")
    if isinstance(provenance, dict):
        abstractions = provenance.get("modeling_abstractions")
        if isinstance(abstractions, list) and deterministic_note not in abstractions:
            abstractions.append(deterministic_note)
    try:
        augmented_env = validate_requirement_environment(augmented)
    except SemanticActionError as exc:
        return {
            "schema_version": EXECUTABLE_COMPOSITION_VERSION,
            "supported": False,
            "diagnostics": [
                _diagnostic(
                    "composition.augmented_environment_rejected",
                    "signed_transcript_authentication",
                    str(exc),
                    repair_scope="operator_wiring",
                    rollback=True,
                )
            ],
        }

    signing_keys = [
        key_id
        for key_id, row in augmented_env.keys.items()
        if row["kind"] == "signing_private" and row["owner"] == signer
    ]
    verification_keys = [
        key_id
        for key_id, row in augmented_env.keys.items()
        if row["kind"] == "verification_public"
        and row["owner"] == signer
        and row["trust_source"] == "registered"
    ]
    if len(signing_keys) != 1 or len(verification_keys) != 1:
        return {
            "schema_version": EXECUTABLE_COMPOSITION_VERSION,
            "supported": False,
            "diagnostics": [
                _diagnostic(
                    "composition.registered_key_pair_missing",
                    "signed_transcript_authentication",
                    "a unique signer private key and registered verification key are required",
                    repair_scope="requirement_semantics",
                    rollback=True,
                )
            ],
        }

    matching_goals = [
        row
        for row in augmented_env.security_goals
        if row["kind"] == "injective_agreement"
        and augmented_env.events[str(row["commit_event"])]["guard_verified"] == [verified_ref]
    ]
    if len(matching_goals) != 1:
        return {
            "schema_version": EXECUTABLE_COMPOSITION_VERSION,
            "supported": False,
            "diagnostics": [
                _diagnostic(
                    "composition.agreement_event_pair_missing",
                    "commit_after_peer_evidence",
                    "one injective agreement goal guarded by the signature verification is required",
                    repair_scope="requirement_semantics",
                    rollback=True,
                )
            ],
        }
    running_event = str(matching_goals[0]["running_event"])
    commit_event = str(matching_goals[0]["commit_event"])

    final_messages = [
        message_id
        for message_id, row in augmented_env.messages.items()
        if row["sender"] == verifier
        and row["receiver"] == signer
        and message_id != challenge_message
        and all(
            value in augmented_env.public_values
            or augmented_env.value_creators.get(value) == verifier
            or value in state["fields"]
            or value == verified_ref
            for value in row["fields"]
        )
    ]

    issue_operations = [
        *(
            [{"kind": "receive_message", "message_id": prerequisite_message}]
            if prerequisite_message is not None
            else []
        ),
        {"kind": "fresh_value", "value_ref": challenge_ref},
        {"kind": "create_state", "state_id": state_id},
        {"kind": "send_message", "message_id": challenge_message},
    ]
    issue_operator_ids = [
        *(["fresh_challenge"] if prerequisite_message is not None else []),
        "fresh_challenge",
        "linear_state_transition",
        "fresh_challenge",
    ]
    step_specs: list[tuple[str, str, list[dict[str, Any]], list[str]]] = []
    if prerequisite_message is not None:
        step_specs.append(
            (
                "operator_send_prerequisite_request",
                signer,
                [{"kind": "send_message", "message_id": prerequisite_message}],
                ["signed_transcript_authentication"],
            )
        )
    step_specs.extend([
        (
            "operator_issue_fresh_challenge",
            verifier,
            issue_operations,
            issue_operator_ids,
        ),
        (
            "operator_sign_bound_transcript",
            signer,
            [
                {"kind": "receive_message", "message_id": challenge_message},
                {"kind": "build_transcript", "output_ref": transcript_ref, "components": list(components)},
                {
                    "kind": "sign_registered",
                    "key_ref": signing_keys[0],
                    "message_ref": transcript_ref,
                    "output_ref": evidence_ref,
                },
                {"kind": "emit_running", "event_id": running_event},
                {"kind": "send_message", "message_id": response_message},
            ],
            [
                "fresh_challenge",
                "signed_transcript_authentication",
                "signed_transcript_authentication",
                "signed_transcript_authentication",
                "signed_transcript_authentication",
            ],
        ),
        (
            "operator_verify_then_commit",
            verifier,
            [
                {"kind": "receive_message", "message_id": response_message},
                {"kind": "consume_state", "state_id": state_id},
                {"kind": "build_transcript", "output_ref": local_transcript_ref, "components": list(components)},
                {"kind": "compare_bound_field", "left_ref": local_transcript_ref, "right_ref": transcript_ref},
                {
                    "kind": "verify_registered_signature",
                    "key_ref": verification_keys[0],
                    "message_ref": local_transcript_ref,
                    "signature_ref": evidence_ref,
                    "output_ref": verified_ref,
                },
                {"kind": "emit_commit", "event_id": commit_event},
                *(
                    [{"kind": "send_message", "message_id": final_messages[0]}]
                    if len(final_messages) == 1
                    else []
                ),
                {"kind": "terminate"},
            ],
            [
                "signed_transcript_authentication",
                "linear_state_transition",
                "signed_transcript_authentication",
                "signed_transcript_authentication",
                "signed_transcript_authentication",
                "commit_after_peer_evidence",
                *(["commit_after_peer_evidence"] if len(final_messages) == 1 else []),
                "commit_after_peer_evidence",
            ],
        ),
    ])
    if len(final_messages) == 1:
        step_specs.append(
            (
                "operator_receive_confirmation",
                signer,
                [
                    {"kind": "receive_message", "message_id": final_messages[0]},
                    {"kind": "terminate"},
                ],
                ["commit_after_peer_evidence", "commit_after_peer_evidence"],
            )
        )

    steps: list[dict[str, Any]] = []
    action_origins: list[dict[str, Any]] = []
    for step_id, role, operations, operator_ids in step_specs:
        steps.append({"step_id": step_id, "role": role, "operations": operations})
        for index, operator_id in enumerate(operator_ids):
            action_origins.append(
                {
                    "step_id": step_id,
                    "operation_index": index,
                    "operation_kind": operations[index]["kind"],
                    "origin": _origin(
                        operator_id,
                        f"{augmented_env.protocol_id}:{operator_id}:1",
                        retrieval_unit_ids,
                    ),
                }
            )
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": augmented_env.protocol_id,
        "steps": steps,
    }
    body = {
        "schema_version": EXECUTABLE_COMPOSITION_VERSION,
        "supported": True,
        "operator_ids": [
            "fresh_challenge",
            "signed_transcript_authentication",
            "linear_state_transition",
            "commit_after_peer_evidence",
        ],
        "operator_fragments": [
            get_executable_operator(operator_id).constructor(
                {"signer": signer, "verifier": verifier, "challenge": challenge_ref}
            )
            for operator_id in (
                "fresh_challenge",
                "signed_transcript_authentication",
                "linear_state_transition",
                "commit_after_peer_evidence",
            )
        ],
        "augmented_requirement_environment": augmented_env.normalized,
        "semantic_action_plan": plan,
        "action_origins": action_origins,
        "diagnostics": [],
        "authority": "host_generated_candidate_requires_full_canonical_validation",
        "proof_authority": "none",
    }
    return {**body, "composition_sha256": canonical_sha256(body)}


def classify_repair_escalation(
    diagnostic_history: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Deterministically choose local repair or sketch rollback.

    Repeating a diagnostic code, failing to reduce diagnostic cardinality, or
    oscillating back to a previous code requires a sketch-level rollback.
    """

    codes = [str(row.get("code", "")) for row in diagnostic_history if row.get("code")]
    repeated = len(codes) >= 2 and codes[-1] == codes[-2]
    oscillating = len(codes) >= 3 and codes[-1] in codes[:-1]
    counts = [
        int(row.get("diagnostic_count", 1))
        for row in diagnostic_history
        if row.get("code")
    ]
    nondecreasing = len(counts) >= 2 and counts[-1] >= counts[-2]
    explicitly_required = bool(
        diagnostic_history
        and diagnostic_history[-1].get("requires_sketch_rollback") is True
    )
    rollback = explicitly_required or repeated or oscillating or nondecreasing
    body = {
        "decision": "sketch_rollback" if rollback else "deterministic_local_repair",
        "requires_sketch_rollback": rollback,
        "repeated_diagnostic": repeated,
        "oscillating_diagnostic": oscillating,
        "diagnostic_count_not_decreasing": nondecreasing,
        "explicitly_required": explicitly_required,
        "history_sha256": canonical_sha256(list(diagnostic_history)),
    }
    return {**body, "decision_sha256": canonical_sha256(body)}


__all__ = [
    "EXECUTABLE_COMPOSITION_VERSION",
    "EXECUTABLE_OPERATOR_CATALOG_VERSION",
    "EXECUTABLE_OPERATOR_VERSION",
    "EXECUTABLE_PROVENANCE_VERSION",
    "ExecutableOperator",
    "OperatorDiagnostic",
    "classify_repair_escalation",
    "compose_signed_challenge_vertical_slice",
    "executable_operator_catalog",
    "executable_operator_selection_contract",
    "get_executable_operator",
]
