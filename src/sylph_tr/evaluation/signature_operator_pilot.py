"""Versioned public cases for the finite signature-operator synthesis pilot.

The public cases contain requirement semantics and expected gate behavior only.
They intentionally contain no Semantic Action Plan, Tamarin model, proof, or
repair answer that the graph search could replay.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan

CASE_SET_VERSION = "2.0-explicit-semantics-20261016"


def _environment(
    *,
    protocol_id: str,
    signer: str,
    verifier: str,
    challenge_kind: str = "challenge",
    include_request: bool = False,
    request_before_challenge: bool = False,
    include_session: bool = False,
    include_context: bool = False,
    include_confirmation: bool = False,
) -> dict[str, Any]:
    signer_id = f"{signer.lower()}Identity"
    verifier_id = f"{verifier.lower()}Identity"
    challenge = f"{verifier.lower()}Freshness"
    transcript = f"{protocol_id}Transcript"
    evidence = f"{protocol_id}Signature"
    verified = f"{protocol_id}SignatureVerified"
    base_values: list[dict[str, Any]] = [
        {
            "value_id": signer_id,
            "kind": "agent",
            "source": "public",
            "source_role": None,
        },
        {
            "value_id": verifier_id,
            "kind": "agent",
            "source": "public",
            "source_role": None,
        },
        {
            "value_id": challenge,
            "kind": challenge_kind,
            "source": "fresh",
            "source_role": verifier,
        },
    ]
    components = [signer_id, verifier_id, challenge]
    verifier_fields = [challenge]
    if include_request:
        request = f"{protocol_id}Request"
        base_values.append(
            {
                "value_id": request,
                "kind": "request",
                "source": "initial",
                "source_role": signer,
            }
        )
        components.append(request)
    else:
        request = None
    if include_session:
        session = f"{protocol_id}Session"
        base_values.append(
            {
                "value_id": session,
                "kind": "session_id",
                "source": "initial",
                "source_role": verifier,
            }
        )
        components.append(session)
        verifier_fields.append(session)
    else:
        session = None
    if include_context:
        context = f"{protocol_id}Context"
        base_values.append(
            {
                "value_id": context,
                "kind": "payload",
                "source": "initial",
                "source_role": verifier,
            }
        )
        components.append(context)
        verifier_fields.append(context)
    else:
        context = None

    messages: list[dict[str, Any]] = []
    if request is not None and request_before_challenge:
        messages.append(
            {
                "message_id": f"{protocol_id}RequestMessage",
                "sender": signer,
                "receiver": verifier,
                "fields": [request],
            }
        )
    messages.extend(
        [
            {
                "message_id": f"{protocol_id}FreshnessMessage",
                "sender": verifier,
                "receiver": signer,
                "fields": verifier_fields,
            },
            {
                "message_id": f"{protocol_id}SignedResponse",
                "sender": signer,
                "receiver": verifier,
                "fields": [transcript, evidence],
            },
        ]
    )
    if include_confirmation:
        messages.append(
            {
                "message_id": f"{protocol_id}Confirmation",
                "sender": verifier,
                "receiver": signer,
                "fields": [session or challenge],
            }
        )
    plan = {
        "schema_version": "sylph-tr.requirement-semantic-plan/1.0",
        "protocol_id": protocol_id,
        "roles": [{"role_id": signer}, {"role_id": verifier}],
        "base_values": base_values,
        "transcripts": [
            {"transcript_id": transcript, "components": components}
        ],
        "hash_bindings": [],
        "authentications": [
            {
                "authentication_id": f"{protocol_id}Authentication",
                "kind": "signature",
                "producer_role": signer,
                "verifier_role": verifier,
                "message_ref": transcript,
                "evidence_ref": evidence,
                "verified_ref": verified,
                "verification_trust_source": "registered",
                "key_initialization": "repeatable",
            }
        ],
        "dh_exchanges": [],
        "messages": messages,
        "states": [],
        "security_intents": [
            {"goal_id": f"{protocol_id}Executable", "kind": "exists_trace"},
            {
                "goal_id": f"{protocol_id}InjectiveAgreement",
                "kind": "injective_agreement",
                "agreement_fields": [transcript],
                "verified_ref": verified,
            },
        ],
        "threat_assumptions": ["Dolev-Yao without key compromise."],
        "threat_model": {"network": "active_dolev_yao", "compromises": []},
        "modeling_abstractions": [
            "The verifier challenge or nonce is freshly generated for each symbolic run.",
        ],
    }
    source = (
        f"{signer} authenticates to {verifier} with a registered signature over "
        f"the frozen transcript components {', '.join(components)}."
        " Key registration is repeatable. Use an active Dolev-Yao network with no key compromise."
    )
    return elaborate_requirement_semantic_plan(plan, source_text=source)[
        "requirement_environment"
    ]


def build_signature_operator_pilot_cases() -> list[dict[str, Any]]:
    """Return five positive synthesis cases and five fail-closed cases."""

    positive_specs = [
        (
            "one_way_signature_challenge",
            "A Claimant proves possession of a registered signing key by signing a fresh Verifier challenge bound to both public identities.",
            _environment(
                protocol_id="OneWaySignatureChallenge",
                signer="Claimant",
                verifier="Verifier",
            ),
        ),
        (
            "identity_bound_authorization",
            "A Device requests authorization, then signs a fresh Gateway challenge together with both identities and the requested authorization scope.",
            _environment(
                protocol_id="IdentityBoundAuthorization",
                signer="Device",
                verifier="Gateway",
                include_request=True,
                request_before_challenge=True,
            ),
        ),
        (
            "session_context_binding",
            "A Client signs a fresh Service challenge bound to both identities, a Service session identifier, and an explicit service context.",
            _environment(
                protocol_id="SessionContextBinding",
                signer="Client",
                verifier="Service",
                include_session=True,
                include_context=True,
            ),
        ),
        (
            "three_message_login_confirmation",
            "A User signs a fresh Server login challenge bound to both identities, account request, and session identifier; the Server sends confirmation only after verification.",
            _environment(
                protocol_id="ThreeMessageLoginConfirmation",
                signer="User",
                verifier="Server",
                include_request=True,
                include_session=True,
                include_confirmation=True,
            ),
        ),
        (
            "fresh_nonce_injective_agreement",
            "A Prover signs a fresh RelyingParty nonce bound to both identities, a request, and a relying-party context, establishing injective agreement.",
            _environment(
                protocol_id="FreshNonceInjectiveAgreement",
                signer="Prover",
                verifier="RelyingParty",
                challenge_kind="nonce",
                include_request=True,
                request_before_challenge=True,
                include_context=True,
            ),
        ),
    ]
    cases: list[dict[str, Any]] = [
        {
            "case_id": case_id,
            "natural_language": natural_language,
            "expected": "synthesis_supported",
            "requirement_environment": environment,
            "synthesis_constraints": (
                {
                    "require_post_verification_confirmation": True,
                    "confirmation_fields": [
                        "ThreeMessageLoginConfirmationSession"
                    ],
                }
                if case_id == "three_message_login_confirmation"
                else {}
            ),
        }
        for case_id, natural_language, environment in positive_specs
    ]

    base_negative = deepcopy(positive_specs[0][2])
    cases.extend(
        [
            {
                "case_id": "unsat_commit_before_verification",
                "expected": "rejected_before_tamarin",
                "expected_code": "search.unsatisfiable_event_order",
                "requirement_environment": deepcopy(base_negative),
                "synthesis_constraints": {
                    "commit_must_precede_verification": True
                },
            },
            {
                "case_id": "unsat_injective_without_freshness",
                "expected": "rejected_before_tamarin",
                "expected_code": "search.injective_freshness_unsatisfied",
                "requirement_environment": deepcopy(base_negative),
                "synthesis_constraints": {"forbid_freshness": True},
            },
            {
                "case_id": "unsat_missing_transcript_transport",
                "expected": "rejected_before_tamarin",
                "expected_code": "search.no_valid_candidate",
                "requirement_environment": deepcopy(base_negative),
                "synthesis_constraints": {},
            },
            {
                "case_id": "unsat_missing_signing_key",
                "expected": "rejected_before_tamarin",
                "expected_code": "search.invalid_requirement_environment",
                "requirement_environment": deepcopy(base_negative),
                "synthesis_constraints": {},
            },
            {
                "case_id": "unsupported_anonymous_explicit_identity",
                "expected": "rejected_before_tamarin",
                "expected_code": "search.unsupported_identity_semantics",
                "requirement_environment": deepcopy(base_negative),
                "synthesis_constraints": {
                    "anonymous_signer": True,
                    "require_explicit_identity_binding": True,
                    "anonymous_identity_mechanism": None,
                },
            },
        ]
    )
    missing_transport = cases[-3]["requirement_environment"]
    missing_transport["roles"].append(
        {"id": "Witness", "initial_values": ["witnessContext"]}
    )
    missing_transport["values"].append(
        {
            "id": "witnessContext",
            "type": {"kind": "Payload"},
            "creator": "Witness",
            "public": False,
        }
    )
    transcript_id = next(iter(missing_transport["semantic_relations"]["transcripts"]))
    missing_transport["semantic_relations"]["transcripts"][transcript_id].append(
        "witnessContext"
    )
    missing_key = cases[-2]["requirement_environment"]
    missing_key["keys"] = [
        row for row in missing_key["keys"] if row["kind"] != "signing_private"
    ]
    for case in cases:
        case["case_set_version"] = CASE_SET_VERSION
        if "natural_language" in case:
            case["natural_language"] += " Key registration is repeatable; active Dolev-Yao network; no key compromise."
    return cases


__all__ = ["CASE_SET_VERSION", "build_signature_operator_pilot_cases"]
