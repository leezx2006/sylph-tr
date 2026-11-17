#!/usr/bin/env python3
"""Freeze the candidate-free 32-case, eight-family Paper-A development design."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
SCHEMA_VERSION = "sylph-tr.paper-a-development-design/1.0"
DESIGN_SEED = 20260825


FAMILIES: tuple[dict[str, str], ...] = (
    {
        "id": "dev_mac_request_response",
        "protocol": "MAC-authenticated request--response",
        "flow": "Alice sends a request and Bob authenticates a response under a pre-shared MAC key",
        "mechanism": "a direction-separated pre-shared MAC key",
        "session": "Alice's fresh request nonce",
        "secret": "the Alice--Bob MAC key",
    },
    {
        "id": "dev_signed_nonce_challenge",
        "protocol": "Signed nonce challenge",
        "flow": "Alice challenges Bob and Bob signs the challenge together with the request context",
        "mechanism": "Bob's signing key and Alice's authentic copy of Bob's verification key",
        "session": "Alice's fresh challenge",
        "secret": "Bob's signing key",
    },
    {
        "id": "dev_unilateral_key_confirmation",
        "protocol": "Unilateral session-key confirmation",
        "flow": "Alice and Bob derive a session key and Bob confirms possession to Alice",
        "mechanism": "a transcript-bound confirmation MAC under the derived key",
        "session": "both ephemeral contributions and the derived session identifier",
        "secret": "the relevant long-term authentication credential",
    },
    {
        "id": "dev_bidirectional_key_confirmation",
        "protocol": "Bidirectional session-key confirmation",
        "flow": "Alice and Bob exchange direction-separated key-confirmation tags",
        "mechanism": "two role-labelled confirmation MACs under the derived session key",
        "session": "both fresh contributions and the ordered transcript",
        "secret": "the relevant long-term authentication credential",
    },
    {
        "id": "dev_one_time_capability",
        "protocol": "One-time authenticated capability",
        "flow": "an issuer grants Bob a capability that Bob consumes once for one application action",
        "mechanism": "an issuer-authenticated token plus linear consumption state",
        "session": "the fresh capability identifier and intended action",
        "secret": "the issuer's token-authentication key",
    },
    {
        "id": "dev_kdc_ticket_renewal",
        "protocol": "KDC ticket renewal",
        "flow": "a trusted server renews an Alice--Bob ticket and both peers accept the new epoch key",
        "mechanism": "client--server long-term keys and an epoch-bound server ticket",
        "session": "the fresh ticket identifier and renewal epoch",
        "secret": "the relevant client's long-term server key",
    },
    {
        "id": "dev_stateful_counter_channel",
        "protocol": "Stateful counter-authenticated channel",
        "flow": "Alice sends a counter-labelled protected message and Bob advances receive state exactly once",
        "mechanism": "a channel authentication key and linear receive-counter state",
        "session": "the channel identifier and next counter value",
        "secret": "the channel authentication key",
    },
    {
        "id": "dev_controller_group_join",
        "protocol": "Controller-authenticated group join",
        "flow": "a controller admits one member and distributes an epoch-specific group key",
        "mechanism": "a controller signature, a fresh epoch, and explicit membership state",
        "session": "the admitted identity, group identifier, and fresh epoch",
        "secret": "the controller signing key or a current member credential",
    },
)


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()


def build_design() -> dict[str, Any]:
    requirements: list[dict[str, Any]] = []
    for family in FAMILIES:
        for variant in range(1, 5):
            injective = variant in {2, 4}
            include_context = variant in {3, 4}
            compromise = variant == 4
            agreement = "injective agreement" if injective else "non-injective agreement"
            data = "payload M and application context C" if include_context else "payload M"
            exception = (
                f"Only a reveal of {family['secret']} before acceptance may exempt the claim; "
                "unrelated or later reveals are not exceptions."
                if compromise
                else "No long-term-secret reveal exception is permitted for this case."
            )
            uniqueness = (
                "Every acceptance must correspond one-to-one to a unique earlier matching run, and replayed acceptance is forbidden."
                if injective
                else "Every acceptance must have an earlier matching honest run; uniqueness is not required."
            )
            natural_language = (
                f"{family['protocol']}. {family['flow']} using {family['mechanism']}. "
                f"At acceptance, the accepting role must obtain {agreement} with the intended peer "
                f"on {data} and on {family['session']}. {uniqueness} "
                "Accepted freshness values must originate before acceptance. The protected payload "
                f"must remain unknown to the symbolic network attacker. {exception} "
                "The model must contain a complete honest execution reaching acceptance."
            )
            packet = {
                "natural_language": natural_language,
                "threat_model": (
                    "Active Dolev--Yao attacker controls delivery, replay, interleaving, and message "
                    "construction; only the explicitly named and temporally scoped reveal is admissible."
                ),
                "security_goals": [
                    f"{agreement} on {data}",
                    f"Bind acceptance to {family['session']}",
                    "Freshness origin precedes acceptance",
                    "Protected-payload secrecy within the stated compromise boundary",
                    "At least one complete honest acceptance trace",
                ],
                "modeling_notes": (
                    "Use one self-contained native Tamarin theory. Make send, accept, freshness, "
                    "session, state-consumption, and reveal events explicit."
                ),
            }
            requirements.append(
                {
                    "case_id": f"{family['id']}--v{variant:02d}",
                    "protocol_id": family["protocol"],
                    "family": family["id"],
                    "split": "development",
                    "variant": variant,
                    "input_packet": packet,
                    "input_packet_sha256": canonical_hash(packet),
                }
            )
    family_ids = {row["family"] for row in requirements}
    if len(requirements) != 32 or len(family_ids) != 8:
        raise AssertionError("development design must contain 32 cases in 8 families")
    confirmatory_family_ids = {
        "symmetric_authenticated_transport",
        "signature_authenticated_transport",
        "public_key_confidential_transport",
        "challenge_response",
        "authenticated_diffie_hellman",
        "compromise_scoped_secrecy",
        "three_party_key_distribution",
        "replay_resistant_channel",
        "stateful_symmetric_ratchet",
        "dynamic_group_key_protocol",
    }
    if family_ids & confirmatory_family_ids:
        raise AssertionError("development and confirmatory family identifiers must be disjoint")
    result = {
        "schema_version": SCHEMA_VERSION,
        "status": "candidate_free_design_locked",
        "design_seed": DESIGN_SEED,
        "scope": "development_only_not_confirmatory",
        "family_partition": {
            "development_family_ids": sorted(family_ids),
            "confirmatory_family_ids_reserved": sorted(confirmatory_family_ids),
            "overlap": [],
        },
        "requirements": requirements,
    }
    result["design_sha256"] = canonical_hash(result)
    return result


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    os.replace(temporary, path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT
        / "benchmarks/semantic-drift/paper-a-development-32-v1-public.json",
    )
    args = parser.parse_args()
    design = build_design()
    write_json(args.output, design)
    print(json.dumps({"output": str(args.output), "design_sha256": design["design_sha256"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
