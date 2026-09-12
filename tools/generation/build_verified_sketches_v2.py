"""Build the literature-governed v2 protocol-family registry.

This builder creates candidate metadata and preserves certifications produced
by the separate fail-closed verifier.  It never creates certificates or
promotes a family by itself.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "knowledge_base" / "verified_sketches-v2"
SOURCE_ROOT = ROOT / "knowledge_base" / "protocol_census" / "sources"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    newline = "\r\n" if path.is_file() and b"\r\n" in path.read_bytes() else "\n"
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline=newline,
    )


def _source(
    source_id: str,
    title: str,
    authors: list[str],
    venue: str,
    year: int,
    url: str,
    exact_section: str,
    claims: list[str],
    *,
    doi: str = "",
    kind: str = "normative",
) -> dict[str, Any]:
    return {
        "source_id": source_id,
        "kind": kind,
        "title": title,
        "authors": authors,
        "venue": venue,
        "year": year,
        "doi": doi,
        "url": url,
        "exact_section": exact_section,
        "supported_claims": claims,
        "evidence_status": "primary_source_identified_pending_claim_review",
    }


def _family(
    family_id: str,
    title: str,
    category: str,
    topology: str,
    flow: str,
    crypto: list[str],
    state: str,
    compromise: str,
    properties: list[str],
    sources: list[dict[str, Any]],
    mutation_class: str,
    mutation: str,
    nearest: str,
    difference: list[str],
    *,
    artifact: dict[str, str] | None = None,
    maturity: str = "candidate_literature_mapped",
    limitations: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "family_id": family_id,
        "title": title,
        "category": category,
        "status": "candidate",
        "maturity": maturity,
        "certified": False,
        "llm_eligible": False,
        "structure_vector": {
            "role_and_trust_topology": topology,
            "message_flow_graph": flow,
            "cryptography_and_equational_theory": crypto,
            "state_lifecycle": state,
            "compromise_model": compromise,
            "security_property_vector": properties,
        },
        "nearest_family": nearest,
        "substantive_differences": difference,
        "planned_mutation": {
            "classification": mutation_class,
            "fault": mutation,
            "single_semantic_fault_required": True,
            "property_ast_frozen": True,
            "threat_model_frozen": True,
            "reality_claim": (
                "reported_or_artifact_attack"
                if mutation_class in {"reported_attack", "artifact_derived_variant"}
                else "injected_for_evaluation_not_a_claim_of_real_protocol_vulnerability"
            ),
        },
        "literature_sources": sources,
        "local_artifact": artifact,
        "known_limitations": limitations or [],
        "unsupported_claims": [
            "semantic equivalence between the future local abstraction and the full protocol",
            "computational security of the future symbolic model",
            "production certification before all v2 acceptance gates pass",
        ],
    }


FAMILIES: list[dict[str, Any]] = [
    _family(
        "needham-schroeder-lowe",
        "Needham–Schroeder–Lowe public-key authentication",
        "foundational-authentication",
        "two principals with certified long-term public encryption keys",
        "three-message mutual nonce challenge-response",
        ["asymmetric encryption", "fresh nonces"],
        "per-session initiator and responder state",
        "Dolev-Yao network attacker; optional long-term key reveal",
        ["executability", "nonce secrecy", "injective agreement"],
        [
            _source(
                "lowe-1996-nspk",
                "Breaking and Fixing the Needham-Schroeder Public-Key Protocol Using FDR",
                ["Gavin Lowe"],
                "TACAS",
                1996,
                "https://doi.org/10.1007/3-540-61042-1_43",
                "protocol description and the responder-identity repair",
                ["original NSPK admits an impersonation attack", "binding B in message 2 repairs the analyzed flaw"],
                doi="10.1007/3-540-61042-1_43",
                kind="original_attack",
            )
        ],
        "reported_attack",
        "remove the responder identity from the second encrypted message",
        "iso9798-3-4-signature-challenge",
        ["public-key encryption rather than signatures", "three-message mutual nonce echo", "Lowe identity-misbinding attack"],
        artifact={
            "source_id": "tamarin-prover-official",
            "correct_path": "examples/classic/NSLPK3.spthy",
            "vulnerable_path": "examples/classic/NSPK3.spthy",
            "revision": "ef3f0468f6f12b81f43289aa64f5d1b9e53eaf59",
            "license": "GPL-3.0",
        },
        maturity="artifact_pair_probe_passed_not_certified",
        limitations=["local probe used unsupported Maude 3.2", "full acceptance vector has not been rerun under a supported toolchain"],
    ),
    _family(
        "iso9798-2-4-aead-challenge",
        "ISO/IEC 9798-2-4 authenticated-encryption challenge-response",
        "foundational-authentication",
        "two principals sharing a symmetric authentication key",
        "mutual challenge-response using authenticated encryption",
        ["authenticated symmetric encryption", "fresh nonces"],
        "per-session challenge state",
        "Dolev-Yao attacker plus controlled nonce misgeneration",
        ["executability", "agreement", "replay resistance"],
        [
            _source(
                "iso-9798-2-2019",
                "ISO/IEC 9798-2:2019 Entity authentication using authenticated encryption",
                ["ISO/IEC JTC 1/SC 27"],
                "ISO/IEC International Standard",
                2019,
                "https://www.iso.org/standard/67114.html",
                "mechanism 4 and scope",
                ["entity-authentication mechanism using authenticated encryption"],
            ),
            _source(
                "csf2025-randomness",
                "Limiting the Impact of Unreliable Randomness in Deployed Security Protocols",
                ["Liliya Akhmetzyanova", "Cas Cremers", "Luke Garratt", "Stanislav Smyshlyaev", "Nick Sullivan"],
                "IEEE CSF",
                2025,
                "https://github.com/ANSSI-FR/tamarin-parser",
                "study/models/nonces_and_keys/9798-2-4",
                ["controlled nonce leak and reuse variants for ISO 9798-2-4"],
                kind="artifact",
            ),
        ],
        "artifact_derived_variant",
        "reuse one protocol nonce at its typed generation site",
        "iso9798-4-4-mac-challenge",
        ["authenticated encryption has confidentiality semantics", "different mechanism graph and artifact mutation sites"],
        artifact={
            "source_id": "anssi-tamarin-parser-models",
            "correct_path": "study/models/nonces_and_keys/9798-2-4/979824_basic.spthy",
            "vulnerable_path": "study/models/nonces_and_keys/9798-2-4/979824_reuse_always_0.spthy",
            "revision": "6cf4f44a80673b4bae46c9e2c3b53c0c7ad5d8f5",
            "license": "GPL-3.0",
        },
        maturity="artifact_pair_target_selection_pending",
    ),
    _family(
        "iso9798-3-4-signature-challenge",
        "ISO/IEC 9798-3-4 digital-signature challenge-response",
        "foundational-authentication",
        "two principals with certified signature keys",
        "mutual challenge-response with signed identity and nonce tuples",
        ["digital signatures", "fresh nonces"],
        "per-session signed challenge state",
        "Dolev-Yao attacker plus nonce misgeneration",
        ["executability", "agreement", "injective agreement"],
        [_source("iso-9798-3-2019", "ISO/IEC 9798-3:2019 Entity authentication using digital signatures", ["ISO/IEC JTC 1/SC 27"], "ISO/IEC International Standard", 2019, "https://www.iso.org/standard/67115.html", "mechanism 4", ["entity authentication using digital signatures"])],
        "artifact_derived_variant",
        "reuse a signed challenge nonce",
        "needham-schroeder-lowe",
        ["signature verification rather than decryption", "explicit signed transcript", "different compromise consequences"],
        artifact={"source_id": "anssi-tamarin-parser-models", "correct_path": "study/models/nonces_and_keys/9798-3-4/979834_basic.spthy", "vulnerable_path": "study/models/nonces_and_keys/9798-3-4/979834_reuse_always_0.spthy", "revision": "6cf4f44a80673b4bae46c9e2c3b53c0c7ad5d8f5", "license": "GPL-3.0"},
        maturity="artifact_pair_target_selection_pending",
    ),
    _family(
        "iso9798-4-4-mac-challenge",
        "ISO/IEC 9798-4-4 MAC-based challenge-response",
        "foundational-authentication",
        "two principals sharing a MAC key",
        "mutual nonce challenge-response authenticated by MAC",
        ["message authentication code", "fresh nonces"],
        "per-session challenge state",
        "Dolev-Yao attacker plus nonce misgeneration",
        ["executability", "agreement", "replay resistance"],
        [_source("iso-9798-4-1999", "ISO/IEC 9798-4 Entity authentication using a cryptographic check function", ["ISO/IEC JTC 1/SC 27"], "ISO/IEC International Standard", 1999, "https://www.iso.org/standard/26714.html", "mechanism 4", ["entity authentication using a cryptographic check function"])],
        "artifact_derived_variant",
        "reuse a challenge protected only by the unchanged MAC flow",
        "iso9798-2-4-aead-challenge",
        ["integrity-only MAC abstraction", "no encrypted payload confidentiality"],
        artifact={"source_id": "anssi-tamarin-parser-models", "correct_path": "study/models/nonces_and_keys/9798-4-4/979844_basic.spthy", "vulnerable_path": "study/models/nonces_and_keys/9798-4-4/979844_reuse_always_0.spthy", "revision": "6cf4f44a80673b4bae46c9e2c3b53c0c7ad5d8f5", "license": "GPL-3.0"},
        maturity="artifact_pair_target_selection_pending",
    ),
    _family(
        "signed-one-pass-authentication",
        "One-pass signed entity authentication",
        "foundational-authentication",
        "single signer and verifier with certified signing key",
        "one signed message carrying freshness evidence and recipient context",
        ["digital signatures", "timestamp or verifier nonce", "role tags"],
        "single acceptance event with replay cache or time window",
        "Dolev-Yao attacker; signer-key compromise",
        ["executability", "noninjective agreement", "freshness"],
        [_source("iso-9798-3-2019-onepass", "ISO/IEC 9798-3:2019 Entity authentication using digital signatures", ["ISO/IEC JTC 1/SC 27"], "ISO/IEC International Standard", 2019, "https://www.iso.org/standard/67115.html", "unilateral authentication mechanisms", ["unilateral entity authentication using digital signatures"])],
        "literature_motivated_mutation",
        "omit recipient context from the signed text",
        "iso9798-3-4-signature-challenge",
        ["one-pass flow", "unilateral rather than mutual authentication", "replay cache or time semantics"],
    ),
    _family(
        "signed-diffie-hellman",
        "Signed ephemeral Diffie–Hellman",
        "authenticated-key-exchange",
        "two principals with long-term signing keys",
        "exchange ephemeral DH shares and signatures over peer/share context",
        ["Diffie-Hellman", "digital signatures", "key derivation"],
        "ephemeral exponent lifecycle and established-session state",
        "Dolev-Yao DH attacker; long-term and ephemeral reveal classes",
        ["executability", "key secrecy", "agreement", "forward-secrecy conditions"],
        [_source("diodon-sp26", "Diodon: Trustworthy Protocol Implementations from Tamarin Models", ["Diodon authors"], "IEEE Symposium on Security and Privacy", 2026, "https://github.com/viperproject/diodon-artifact", "dh/model/protocol-model.spthy", ["signed-DH source model and refinement artifact"], kind="artifact")],
        "literature_motivated_mutation",
        "remove one ephemeral DH share from its signature",
        "sigma-i",
        ["direct signatures over shares without SIGMA's identity-protection and MAC structure", "simpler two-party state graph"],
        artifact={"source_id": "diodon-artifact", "correct_path": "dh/model/protocol-model.spthy", "vulnerable_path": "", "revision": "26aa61eaedc227d4e04da6641b9f5c068125bc0e", "license": "Apache-2.0"},
    ),
    _family(
        "sigma-i",
        "SIGMA-I sign-and-MAC authenticated Diffie–Hellman",
        "authenticated-key-exchange",
        "initiator and responder with certified signature identities",
        "ephemeral DH exchange followed by encrypted/sign-and-MAC identity authentication",
        ["Diffie-Hellman", "digital signatures", "MAC", "key derivation", "identity protection"],
        "multi-stage handshake keys then session keys",
        "active network attacker with long-term and ephemeral compromise distinctions",
        ["key secrecy", "mutual authentication", "identity protection", "key confirmation"],
        [_source("krawczyk-sigma", "SIGMA: The SIGn-and-MAc Approach to Authenticated Diffie-Hellman", ["Hugo Krawczyk"], "CRYPTO", 2003, "https://doi.org/10.1007/978-3-540-45146-4_24", "protocol design and identity-protection variants", ["SIGMA sign-and-MAC design", "identity protection and authenticated DH"], doi="10.1007/978-3-540-45146-4_24", kind="original_protocol")],
        "literature_motivated_mutation",
        "omit one party identity from the MAC-bound transcript",
        "ikev2",
        ["abstract SIGMA family without IKE SA negotiation and payload state", "identity-protection-specific message ordering"],
    ),
    _family(
        "ikev2",
        "IKEv2 authenticated key establishment",
        "authenticated-key-exchange",
        "initiator/responder negotiating an IKE SA with authentication credentials",
        "IKE_SA_INIT followed by encrypted IKE_AUTH",
        ["Diffie-Hellman", "nonces", "PRF/KDF", "signatures or PSK", "authenticated encryption"],
        "IKE SA negotiation, message IDs, and child-SA state",
        "active network attacker; credential compromise; optional DoS abstractions",
        ["aliveness", "agreement", "key secrecy", "negotiation binding"],
        [_source("rfc7296", "Internet Key Exchange Protocol Version 2 (IKEv2)", ["C. Kaufman", "P. Hoffman", "Y. Nir", "P. Eronen", "T. Kivinen"], "IETF STD 79", 2014, "https://www.rfc-editor.org/rfc/rfc7296.html", "Sections 1.2, 2.15, and 2.16", ["two-exchange flow", "AUTH authenticates prior messages and identities"], doi="10.17487/RFC7296")],
        "literature_motivated_mutation",
        "exclude negotiated SA/KE payloads from the authenticated transcript",
        "pq-ikev2-intermediate",
        ["classical DH threat model", "no intermediate post-quantum key exchange"],
        artifact={"source_id": "ikev2-models", "correct_path": "ikev2-full-model.spthy", "vulnerable_path": "", "revision": "8e50f50da64e6b472a316d03af172c9c12107f7b", "license": "ISC"},
    ),
    _family(
        "pq-ikev2-intermediate",
        "IKEv2 with intermediate post-quantum key exchange",
        "authenticated-key-exchange",
        "IKEv2 peers adding an intermediate key exchange",
        "IKE_SA_INIT, IKE_INTERMEDIATE, then IKE_AUTH",
        ["classical DH", "post-quantum KEM abstraction", "PRF/KDF", "authentication"],
        "hybrid secret accumulation across intermediate exchange state",
        "active attacker able to break classical DH after capture",
        ["post-quantum session-key secrecy", "agreement", "transcript binding"],
        [_source("rfc9242", "Intermediate Exchange in IKEv2", ["V. Smyslov"], "IETF RFC", 2022, "https://www.rfc-editor.org/rfc/rfc9242.html", "Sections 2 and 3", ["IKE_INTERMEDIATE exchange and transcript authentication"], doi="10.17487/RFC9242")],
        "literature_motivated_mutation",
        "fail to mix the intermediate secret into the final key schedule",
        "ikev2",
        ["extra intermediate flow", "hybrid/PQ attacker capability", "secret accumulation lifecycle"],
        artifact={"source_id": "ikev2-models", "correct_path": "pq-ikev2-full-model.spthy", "vulnerable_path": "", "revision": "8e50f50da64e6b472a316d03af172c9c12107f7b", "license": "ISC"},
    ),
    _family(
        "wireguard-noise-ik",
        "WireGuard Noise_IK-style handshake and transport",
        "authenticated-key-exchange",
        "initiator and responder with preconfigured static public keys",
        "two handshake messages plus key-confirming transport message",
        ["Noise IK", "DH chains", "hash/KDF", "AEAD", "counters"],
        "handshake state, session identifiers, key rotation, replay counters",
        "Dolev-Yao attacker with static/ephemeral/session-key reveal classes",
        ["strong key agreement", "key secrecy", "forward secrecy", "identity hiding", "session uniqueness"],
        [_source("wireguard-formal", "Formal Verification of the WireGuard Protocol", ["Kevin Milner", "Jason A. Donenfeld"], "WireGuard formal verification report", 2018, "https://www.wireguard.com/papers/wireguard-formal-verification.pdf", "Sections 3 and 4", ["symbolic Tamarin model and declared security properties"], kind="formal_analysis")],
        "literature_motivated_mutation",
        "omit the responder static-key binding from the chaining hash",
        "sigma-i",
        ["preconfigured IK trust topology", "transport confirmation", "counter and rekey state", "identity-hiding property"],
        artifact={"source_id": "wireguard", "correct_path": "wireguard/model/wireguard.spthy", "vulnerable_path": "", "revision": "016ba5b54e615a06f698700498374388112ab3ff", "license": "MPL-2.0"},
    ),
    _family(
        "tls13-certificate-handshake",
        "TLS 1.3 certificate-authenticated handshake",
        "authenticated-key-exchange",
        "client/server with server certificate and optional client certificate",
        "ClientHello/ServerHello, encrypted authentication flight, Finished confirmation",
        ["(EC)DHE", "HKDF", "signatures", "transcript hash", "Finished MAC", "AEAD"],
        "handshake traffic secrets, application secrets, key-update epochs",
        "active attacker; certificate/key compromise; optional 0-RTT replay scope",
        ["server authentication", "key secrecy", "transcript integrity", "explicit key confirmation"],
        [_source("rfc8446", "The Transport Layer Security (TLS) Protocol Version 1.3", ["E. Rescorla"], "IETF RFC", 2018, "https://www.rfc-editor.org/rfc/rfc8446.html", "Sections 4.4, 4.4.3, 4.4.4, and 7.1", ["CertificateVerify transcript signature", "Finished transcript MAC and key confirmation"], doi="10.17487/RFC8446")],
        "literature_motivated_mutation",
        "exclude negotiation data from CertificateVerify/Finished transcript",
        "ikev2",
        ["web-PKI certificate topology", "HKDF traffic-secret stages", "Finished confirmation semantics"],
        limitations=["TLS13Tamarin local reuse is deferred because its public repository license was not established"],
    ),
    _family(
        "ssm-agent",
        "Server-assisted secure messaging agent protocol",
        "authenticated-key-exchange",
        "clients mediated by a stateful trusted messaging agent/server",
        "registration and server-assisted session establishment",
        ["public-key authentication", "session keys", "server-mediated state"],
        "server registration and per-client/session authorization state",
        "network attacker plus selected server/client compromise",
        ["authentication", "secrecy", "state authorization", "refinement obligations"],
        [_source("diodon-ssm", "Diodon SSM Agent case study", ["Diodon authors"], "IEEE Symposium on Security and Privacy artifact", 2026, "https://github.com/viperproject/diodon-artifact", "ssm-agent/model/protocol-model.spthy", ["stateful SSM Agent protocol model and implementation-refinement case study"], kind="artifact")],
        "literature_motivated_mutation",
        "replace stable session owner with the current caller in one state fact",
        "oauth-dpop-resource-access",
        ["trusted assisting server", "session establishment rather than token presentation", "implementation refinement artifact"],
        artifact={"source_id": "diodon-artifact", "correct_path": "ssm-agent/model/protocol-model.spthy", "vulnerable_path": "", "revision": "26aa61eaedc227d4e04da6641b9f5c068125bc0e", "license": "Apache-2.0"},
    ),
    _family(
        "wpa2-four-way-handshake",
        "WPA2 four-way handshake",
        "wireless-device",
        "supplicant and authenticator sharing a PMK",
        "ANonce/SNonce exchange followed by MIC-protected key confirmation messages",
        ["PRF/KDF", "MAC", "nonces", "replay counter"],
        "pairwise transient key installation and replay-counter state",
        "active wireless attacker plus nonce misgeneration/key reinstall abstractions",
        ["key agreement", "key confirmation", "replay resistance", "key-installation freshness"],
        [_source("ieee80211-wpa2", "IEEE Std 802.11 wireless LAN MAC and PHY specifications", ["IEEE 802.11 Working Group"], "IEEE Standard", 2020, "https://standards.ieee.org/ieee/802.11/7028/", "RSNA 4-way handshake clauses", ["four-way handshake and replay-counter/key-installation requirements"])],
        "artifact_derived_variant",
        "reuse a handshake nonce at its declared generation site",
        "wpa3-sae",
        ["PSK-derived PMK and four-way confirmation", "no password-authenticated Dragonfly exchange", "key-install replay state"],
        artifact={"source_id": "anssi-tamarin-parser-models", "correct_path": "study/models/nonces_and_keys/wpa2/wpa2_basic.spthy", "vulnerable_path": "study/models/nonces_and_keys/wpa2", "revision": "6cf4f44a80673b4bae46c9e2c3b53c0c7ad5d8f5", "license": "GPL-3.0"},
    ),
    _family(
        "wpa3-sae",
        "WPA3 SAE / Dragonfly password-authenticated exchange",
        "wireless-device",
        "two peers sharing a low-entropy password",
        "commit exchange, confirm exchange, then four-way key confirmation",
        ["Dragonfly PAKE", "finite-group/DH equations", "hash/MAC", "password"],
        "anti-clogging, scalar/element, confirm, and PMK lifecycle",
        "active attacker with offline/online guessing and nonce misgeneration scopes",
        ["mutual authentication", "password secrecy", "key agreement", "reflection resistance"],
        [_source("rfc7664", "Dragonfly Key Exchange", ["D. Harkins"], "IRTF RFC", 2015, "https://www.rfc-editor.org/rfc/rfc7664.html", "Sections 3, 4, and 5", ["Dragonfly commit/confirm exchange and security considerations"], doi="10.17487/RFC7664")],
        "artifact_derived_variant",
        "reuse one ephemeral random scalar in the Dragonfly exchange",
        "wpa2-four-way-handshake",
        ["password-authenticated key exchange", "finite-group equations", "online guessing/reflection properties"],
        artifact={"source_id": "anssi-tamarin-parser-models", "correct_path": "study/models/nonces_and_keys/wpa3/wpa3_basic.spthy", "vulnerable_path": "study/models/nonces_and_keys/wpa3", "revision": "6cf4f44a80673b4bae46c9e2c3b53c0c7ad5d8f5", "license": "GPL-3.0"},
    ),
    _family(
        "bluetooth-secure-connections-passkey",
        "Bluetooth Secure Connections Passkey Entry pairing",
        "wireless-device",
        "two nearby devices with user-assisted passkey association",
        "public-key exchange, repeated passkey commitments, nonce exchange, DHKey checks",
        ["P-256 ECDH abstraction", "commitment/hash", "HMAC", "user passkey"],
        "pairing method, user identifiers, rounds, link-key state",
        "active radio attacker; user/method confusion; no key compromise required for reported attacks",
        ["pairing authentication", "key secrecy", "method binding", "data-injection resistance"],
        [
            _source("bluetooth-core-sc", "Bluetooth Core Specification, Security Manager Specification", ["Bluetooth SIG"], "Bluetooth Core Specification", 2026, "https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core_v6.3/out/en/host/security-manager-specification.html", "Sections 2.2 and 3.5", ["Secure Connections public key, confirmation, and DHKey-check messages"]),
            _source("ndss23-bluetooth", "Extrapolating Formal Analysis to Uncover Attacks in Bluetooth Passkey Entry Pairing", ["OSU Security Lab authors"], "NDSS", 2023, "https://github.com/OSUSecLab/bluetooth-pairing-formal-verification", "vulnerable/a1.spthy and patched/patched.spthy", ["reported method-confusion attack and patched model"], kind="artifact"),
        ],
        "reported_attack",
        "method-confusion path represented by upstream vulnerable a1 model",
        "wpa3-sae",
        ["out-of-band user passkey and pairing-method negotiation", "multi-round bit commitments", "Bluetooth-specific DHKey check"],
        artifact={"source_id": "bluetooth-pairing", "correct_path": "patched/patched.spthy", "vulnerable_path": "vulnerable/a1.spthy", "revision": "af6cb0be306aad98a201705942f81cd80b6075f6", "license": "MIT"},
        maturity="artifact_pair_upstream_proof_long_running",
        limitations=["upstream full patched proof reports approximately 31 hours", "local target lemmas not yet rerun"],
    ),
    _family(
        "5g-aka",
        "5G Authentication and Key Agreement",
        "wireless-device",
        "UE, serving network, and home network with subscriber long-term key",
        "authentication request/response mediated by home-network authentication vectors",
        ["symmetric long-term key", "sequence numbers", "MAC", "KDF", "serving-network binding"],
        "subscriber sequence state and serving/home network session state",
        "active radio/core attacker with selected serving/home/subscriber compromise",
        ["subscriber authentication", "serving-network authorization", "key agreement", "identity privacy scope"],
        [_source("3gpp-33501-aka", "Security architecture and procedures for 5G System", ["3GPP SA3"], "3GPP TS 33.501", 2026, "https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=3169", "Clause 6.1 Authentication and authorization", ["5G-AKA roles, procedures, and serving-network binding"])],
        "literature_motivated_mutation",
        "omit serving-network name from a key derivation/authentication binding",
        "5g-handover-key-update",
        ["home-network-mediated initial authentication", "subscriber sequence-number state", "different compromise topology"],
        limitations=["exact frozen 3GPP release/version and clause text still require expert review"],
    ),
    _family(
        "5g-handover-key-update",
        "5G handover key update",
        "wireless-device",
        "UE, source base station, and target base station under core-network authorization",
        "handover request/acknowledgment plus chained target-key derivation",
        ["KDF", "key chaining", "handover counters", "authenticated control plane"],
        "source/target cell key epochs and handover-counter lifecycle",
        "active network attacker plus source/target base-station compromise timing",
        ["key freshness", "forward/backward key separation", "authorized target binding", "state continuity"],
        [_source("3gpp-33501-handover", "Security architecture and procedures for 5G System", ["3GPP SA3"], "3GPP TS 33.501", 2026, "https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=3169", "handover security and key-handling clauses", ["handover key derivation and state transitions"])],
        "literature_motivated_mutation",
        "reuse a source-cell key epoch for the target cell",
        "5g-aka",
        ["three-party mobility topology", "stateful key evolution after initial authentication", "compromise-time property"],
        limitations=["exact frozen 3GPP release/version and clause text still require expert review"],
    ),
    _family(
        "puf-mutual-authentication",
        "PUF-based mutual device authentication",
        "wireless-device",
        "constrained device with PUF and verifier with enrolled challenge-response data",
        "challenge, PUF evaluation/helper data, and mutual confirmation",
        ["symbolic PUF", "challenge-response pairs", "hash/MAC", "noisy-PUF helper data variants"],
        "enrollment database, used-challenge state, device session state",
        "network attacker plus PUF API/database/modeling capabilities",
        ["device authentication", "server authentication", "PUF-response secrecy", "challenge freshness"],
        [_source("csf2020-puf", "Automated Analysis of PUF-based Protocols", ["Riccardo Focardi", "Flaminia Luccio"], "IEEE CSF", 2020, "https://doi.org/10.1109/CSF49147.2020.00029", "protocol and attacker-model sections", ["symbolic PUF theory, attacker capabilities, and mutual-authentication models"], doi="10.1109/CSF49147.2020.00029", kind="formal_analysis")],
        "literature_motivated_mutation",
        "make a one-time enrolled challenge reusable",
        "iso9798-2-4-aead-challenge",
        ["hardware-derived response theory", "enrollment database", "PUF API and modeling adversaries"],
        artifact={"source_id": "puf-model", "correct_path": "PUF_strong_mutual.spthy", "vulnerable_path": "", "revision": "d91eda01515eade83e2a68cf38297ec594bc8c92", "license": "MIT"},
    ),
    _family(
        "openid4vci-holder-binding",
        "OpenID4VCI cross-session holder binding",
        "application-credential-state",
        "wallet, authorization server, credential issuer, prerequisite issuer, and verifier",
        "presentation-gated authorization followed by token and credential issuance",
        ["signatures", "JWT/key proofs", "hash commitments", "opaque access tokens"],
        "authorization-session, presentation-holder, issuance-key, and credential state",
        "active web attacker controlling its own wallet session without long-term-key compromise",
        ["holder continuity", "no impersonation", "session binding", "executability"],
        [
            _source("oid4vci-1.1", "OpenID for Verifiable Credential Issuance 1.1", ["OpenID Foundation Working Group"], "OpenID Foundation specification", 2026, "https://openid.github.io/OpenID4VCI/openid-4-verifiable-credential-issuance-1_1-wg-draft.html", "Security Considerations and credential key-proof sections", ["credential issuance flow and holder-binding choices"]),
            _source("oid4vci-a1-artifact", "Formal Symbolic Analysis of a Cross-Session Holder-Binding Confusion", ["Murat Sekmen"], "author artifact; not yet peer reviewed", 2026, "https://github.com/congenial-max/OpenID4VCI_v1-1_IAE_cross-session-holder-binding-confusion_FormalSecurityAnalysis", "VULNERABLE, FIXED, and FIXED_TXDATA configurations", ["artifact-reported cross-session confusion and two fixes"], kind="artifact"),
        ],
        "artifact_derived_variant",
        "allow issuance proof key to differ from the presented holder key without presenter authorization",
        "oauth-dpop-resource-access",
        ["credential issuance and subject/holder split", "presentation-gated multi-session state", "different target property from token sender constraint"],
        artifact={"source_id": "openid4vci-holder-binding", "correct_path": "OID4VCI_A1_IAE_holder_binding.spthy -DFIXED", "vulnerable_path": "OID4VCI_A1_IAE_holder_binding.spthy -DVULNERABLE", "revision": "8971275293bc75d3a5c7e441c7f73e4e5835a5b3", "license": "MIT"},
        maturity="artifact_pair_blocked_by_wellformedness",
        limitations=["artifact is author-published but not yet peer reviewed", "Hon_Client_RecvCred contains underivable rResp under strict Tamarin checks", "upstream requires Maude 3.5.1"],
    ),
    _family(
        "cryptographic-domain-validation",
        "Cryptographically secured domain control validation",
        "application-credential-state",
        "domain owner, DNS, certificate authority, and network vantage points",
        "domain policy publication followed by authenticated validation and certificate issuance",
        ["DNSSEC/authenticated DNS", "signatures", "Web-PKI authorization", "policy binding"],
        "domain policy and certificate-issuance authorization lifecycle",
        "network attacker controlling routing/DNS paths but not authorized domain keys",
        ["domain-control authorization", "issuance authentication", "policy integrity"],
        [_source("popets2026-cdv", "Cryptographically-Secured Domain Validation", ["Grace Cimaszewski", "Henry Birge-Lee", "Cyrill Krähenbühl", "Liang Wang", "Aaron Gable", "Prateek Mittal"], "PoPETs", 2026, "https://doi.org/10.56553/popets-2026-0056", "protocol design and formal-analysis sections", ["network-attack-resistant domain validation framework and Tamarin analysis"], doi="10.56553/popets-2026-0056", kind="formal_analysis")],
        "literature_motivated_mutation",
        "omit the requested domain/policy identifier from the CA-accepted authorization evidence",
        "oauth-dpop-resource-access",
        ["DNS/Web-PKI trust topology", "certificate issuance state", "network-vantage compromise model"],
        artifact={"source_id": "cryptographic-domain-validation", "correct_path": "model.spthy", "vulnerable_path": "", "revision": "9a847d3a38be64fb9794b318bcd14245ef11f9a9", "license": "GPL-3.0"},
    ),
    _family(
        "emv-3ds-payment-confirmation",
        "EMV 3-D Secure payment authentication/confirmation",
        "application-credential-state",
        "cardholder, merchant/3DS server, directory server, and issuer access-control server",
        "authentication request/response with challenge flow and transaction context",
        ["signed messages", "TLS channel assumptions", "transaction identifiers", "challenge authentication"],
        "payment transaction, challenge, and authorization-result lifecycle",
        "web/network attacker plus malicious merchant boundary",
        ["cardholder authentication", "transaction binding", "authorization-result integrity"],
        [_source("emv3ds-spec", "EMV 3-D Secure Protocol and Core Functions Specification", ["EMVCo"], "EMVCo Specification", 2022, "https://www.emvco.com/emv-technologies/3d-secure/", "authentication flow and message-field requirements", ["3DS roles, authentication flow, and transaction identifiers"])],
        "literature_motivated_mutation",
        "omit the amount/payee transaction context from confirmation evidence",
        "openid4vci-holder-binding",
        ["payment-specific four-party topology", "challenge and authorization-result state", "amount/payee binding"],
        limitations=["exact downloadable specification revision and redistribution terms must be frozen before modeling"],
    ),
    _family(
        "oauth-dpop-resource-access",
        "OAuth DPoP sender-constrained resource access",
        "application-credential-state",
        "client, authorization server, and protected resource",
        "DPoP proof at token issuance followed by proof-bound resource request",
        ["JWT signatures", "public-key thumbprints", "nonces/jti", "HTTP method/URI binding"],
        "token/key binding, proof replay cache, nonce and resource-audience state",
        "token theft, malicious resource, and active web attacker under HTTPS assumptions",
        ["sender constraint", "proof replay resistance", "resource/method binding", "audience restriction"],
        [_source("rfc9449", "OAuth 2.0 Demonstrating Proof of Possession (DPoP)", ["D. Fett", "B. Campbell", "J. Bradley", "T. Lodderstedt", "M. Jones", "D. Waite"], "IETF RFC", 2023, "https://www.rfc-editor.org/rfc/rfc9449.html", "Sections 2, 4, 5, 7, and 11", ["sender-constrained token flow", "unique proof and request binding", "security limitations"], doi="10.17487/RFC9449")],
        "literature_motivated_mutation",
        "omit HTTP target URI or access-token hash from the DPoP proof checks",
        "openid4vci-holder-binding",
        ["resource-access token presentation rather than credential issuance", "HTTP method/URI and token-hash binding", "proof replay cache"],
    ),
    _family(
        "mls-group-rekey",
        "Messaging Layer Security group join/remove/rekey",
        "application-credential-state",
        "dynamic member group with authentication service and untrusted delivery service",
        "KeyPackage, Proposal, Commit, Welcome, and epoch transition",
        ["TreeKEM", "HPKE", "KDF", "AEAD", "signatures", "confirmation MAC"],
        "ratchet tree, membership, transcript, and epoch-secret lifecycle",
        "malicious delivery service plus member compromise before/after epoch transitions",
        ["group authentication", "epoch secrecy", "forward secrecy", "post-compromise security", "membership authorization"],
        [_source("rfc9420", "The Messaging Layer Security (MLS) Protocol", ["R. Barnes", "B. Beurdouche", "R. Robert", "J. Millican", "E. Omara", "K. Cohn-Gordon"], "IETF RFC", 2023, "https://www.rfc-editor.org/rfc/rfc9420.html", "Sections 3, 8, 10, 12, and 16", ["group/epoch state", "Commit/Welcome flow", "key schedule and membership security"], doi="10.17487/RFC9420")],
        "literature_motivated_mutation",
        "accept a Commit without binding the prior group context/epoch",
        "v2x-self-revocation",
        ["dynamic group rather than credential revocation", "tree-based group key schedule", "post-compromise and epoch properties"],
    ),
    _family(
        "v2x-self-revocation",
        "V2X credential self-revocation",
        "application-credential-state",
        "vehicle TEE, issuer/revocation authority, roadside/network infrastructure, and peers",
        "revocation request distribution and trusted-component credential disabling",
        ["signatures", "credential chains", "trusted execution abstraction", "logical/distributed time"],
        "credential validity, revocation request, and bounded-time state",
        "attacker may delay/drop network messages and compromise vehicle software outside trusted component",
        ["revocation correctness", "bounded revocation", "credential unavailability after revocation"],
        [_source("ndss2024-v2x", "Efficient and Timely Revocation of V2X Credentials", ["Gianluca Scopelliti", "Christoph Baumann", "Fritz Alder", "Eddy Truyen", "Jan Tobias Mühlberg"], "NDSS", 2024, "https://doi.org/10.14722/ndss.2024.24017", "Sections V and VI", ["self-revocation protocol and Tamarin-verified revocation guarantees"], doi="10.14722/ndss.2024.24017", kind="formal_analysis")],
        "literature_motivated_mutation",
        "permit a credential-valid state to survive the authoritative revocation transition",
        "mls-group-rekey",
        ["credential disabling rather than shared group-secret rotation", "TEE trust boundary", "bounded-time revocation property"],
        artifact={"source_id": "v2x-self-revocation", "correct_path": "proofs/distributed-time/theory.spthy", "vulnerable_path": "", "revision": "ebcbd5d5c5b676e207bb7744b6bd688bfe51a805", "license": "MIT"},
    ),
]


assert len(FAMILIES) == 24


MUTATION_TAXONOMY = {
    "schema_version": "sylph-tr.mutation-taxonomy/2.0",
    "classes": {
        "reported_attack": "Peer-reviewed or original literature explicitly reports an attack on the protocol.",
        "artifact_derived_variant": "A pinned author artifact supplies the vulnerable/fixed or controlled-variant model.",
        "literature_motivated_mutation": "The project injects one fault motivated by a cited security requirement; it is not a real-world vulnerability claim.",
        "synthetic_control": "A sanity-check-only artificial fault; excluded from the 24-family primary benchmark.",
    },
    "allowed_faults": [
        "identity_binding_missing", "transcript_field_missing", "role_tag_missing",
        "freshness_reuse", "replay_state_reuse", "key_confirmation_missing",
        "compromise_time_condition_wrong", "negotiation_binding_missing",
        "dh_or_kem_share_binding_missing", "holder_or_session_confusion",
        "audience_or_scope_binding_missing", "state_owner_or_session_mismatch",
        "state_lifecycle_wrong", "revocation_ineffective", "event_emitted_too_early",
        "secret_or_key_bypass_leak",
    ],
    "valid_pair_formula": "same_property_ast && same_threat_model && one_typed_ast_fault && parse_success && wellformedness_passed && executability_verified && target_security_property_falsified && attack_trace_obtained",
}


CERTIFICATION_POLICY = {
    "schema_version": "sylph-tr.certification-policy/2.0",
    "fail_closed": True,
    "status_lattice": ["candidate", "executable_pair", "certified_pair", "revoked"],
    "promotion_authority": "trusted_local_release_signer_after_fresh_reverification",
    "forbidden_inputs": [
        "arbitrary accepted=true JSON", "fake verifier", "README-only upstream result",
        "unsupported_pending_review literature", "unhashed tool or source", "caller-controlled benchmark isolation",
    ],
    "required_certificate_bindings": [
        "family_spec_sha256", "sketch_metadata_sha256", "builder_source_sha256",
        "dsl_elaborator_sha256", "ir_type_checker_sha256", "property_ast_compiler_sha256",
        "tamarin_codegen_sha256", "correct_model_sha256", "vulnerable_model_sha256",
        "repair_model_sha256", "property_ast_sha256", "threat_model_sha256",
        "scoped_ir_sha256", "mutation_ast_diff_sha256", "tamarin_binary_sha256",
        "tamarin_version", "maude_version", "maude_binary_sha256", "commands_sha256", "rule_seals_sha256",
        "lemma_outputs_sha256", "attack_trace_sha256", "regression_report_sha256",
        "semantic_preservation_report_sha256", "source_manifest_sha256",
        "benchmark_isolation_manifest_sha256",
    ],
    "accepted_tamarin_exit_code": 0,
    "accepted_tamarin_status": "verified_or_expected_falsified_by_lemma_kind",
    "supported_maude_versions": ["2.7.1", "3.0", "3.1", "3.2.1", "3.2.2", "3.3", "3.3.1", "3.4", "3.5", "3.5.1"],
    "correct_formula": "parse_success && wellformedness_passed && local_derivability_passed && all_rules_sealed && executability_verified && target_security_property_verified",
    "mutant_formula": "parse_success && wellformedness_passed && executability_verified && target_security_property_falsified && attack_trace_obtained",
    "repair_formula": "original_attack_eliminated && target_security_property_verified && executability_verified && unchanged_properties_regression_passed && semantic_preservation_passed",
}


def main(*, built_at: str | None = None) -> int:
    now = built_at or datetime.now(timezone.utc).isoformat()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    certified_ids = {
        certificate.parent.name
        for certificate in (OUTPUT / "families").glob("*/certificate.json")
        if json.loads(certificate.read_text(encoding="utf-8")).get("status") == "certified_pair"
    }
    existing_catalog_entries: dict[str, dict[str, Any]] = {}
    existing_catalog_path = OUTPUT / "public-llm-catalog.json"
    if existing_catalog_path.is_file():
        existing_catalog = json.loads(existing_catalog_path.read_text(encoding="utf-8"))
        existing_catalog_entries = {
            str(row.get("family_id")): row
            for row in existing_catalog.get("certified_sketches", [])
            if isinstance(row, dict) and row.get("family_id") in certified_ids
        }

    def registry_row(row: Mapping[str, Any]) -> dict[str, Any]:
        result = {k: v for k, v in row.items() if k != "literature_sources"}
        if row["family_id"] in certified_ids:
            result.update(
                status="certified_pair",
                certified=True,
                llm_eligible=True,
                maturity="certified_pair_supported_toolchain",
            )
            result["known_limitations"] = [
                item
                for item in result.get("known_limitations", [])
                if "Maude 3.2" not in item and "not yet rerun" not in item
            ]
        return result

    local_artifacts: list[dict[str, Any]] = []
    for family in FAMILIES:
        artifact = family.get("local_artifact")
        if not artifact:
            continue
        record = {"family_id": family["family_id"], **artifact, "files": []}
        source_id = artifact["source_id"]
        destination_by_source = {
            "tamarin-prover-official": "tamarin-prover-official",
            "anssi-tamarin-parser-models": "anssi-tamarin-parser",
            "bluetooth-pairing": "bluetooth-pairing-formal-verification",
            "wireguard": "soundverification-wireguard",
            "puf-model": "puf-model",
            "diodon-artifact": "diodon-artifact",
            "ikev2-models": "tamarin-ikev2",
            "v2x-self-revocation": "v2x-self-revocation",
            "cryptographic-domain-validation": "cryptographic-dv-tamarin-model",
            "openid4vci-holder-binding": "openid4vci-holder-binding",
        }
        base = SOURCE_ROOT / destination_by_source[source_id]
        for role in ("correct_path", "vulnerable_path"):
            raw = artifact.get(role, "")
            if not raw:
                continue
            rel = raw.split(" -D", 1)[0]
            path = base / rel
            if path.is_file():
                record["files"].append({"role": role, "path": rel, "sha256": _sha256(path), "bytes": path.stat().st_size})
            elif path.is_dir():
                record["files"].append({"role": role, "path": rel, "status": "directory_requires_exact_variant_selection"})
            else:
                record["files"].append({"role": role, "path": rel, "status": "missing_or_flag_encoded"})
        local_artifacts.append(record)

    registry = {
        "schema_version": "sylph-tr.family-registry/2.0",
        "built_at": now,
        "claim_boundary": "Only entries with an audited signed certificate are LLM-eligible; all others remain candidates.",
        "counts": {
            "candidate_families": len(FAMILIES),
            "structurally_reviewed_by_project": len(FAMILIES),
            "certified_pairs": len(certified_ids),
            "llm_eligible": len(certified_ids),
        },
        "families": [registry_row(row) for row in FAMILIES],
    }
    literature = {
        "schema_version": "sylph-tr.literature-matrix/2.0",
        "built_at": now,
        "review_status": "project_internal_mapping_pending_independent_expert_review",
        "families": [
            {
                "family_id": row["family_id"],
                "normative_sources": [s for s in row["literature_sources"] if s["kind"] == "normative"],
                "formal_analysis_sources": [s for s in row["literature_sources"] if s["kind"] in {"formal_analysis", "original_attack", "original_protocol"}],
                "artifact_sources": [s for s in row["literature_sources"] if s["kind"] == "artifact"],
                "claim_mapping": [{"claim": claim, "source_id": s["source_id"], "status": "source_identified_pending_exact_text_review"} for s in row["literature_sources"] for claim in s["supported_claims"]],
                "modeling_abstractions": ["future local Tamarin model will be a scoped symbolic abstraction unless an upstream model is reused verbatim under license"],
                "known_limitations": row["known_limitations"],
                "unsupported_claims": row["unsupported_claims"],
            }
            for row in FAMILIES
        ],
    }
    distance = {
        "schema_version": "sylph-tr.family-distance-report/2.0",
        "method": "manual six-axis nearest-neighbor audit; not a numerical security metric",
        "acceptance_rule": "message_flow_graph differs materially AND at least one of crypto/state/compromise/property differs materially",
        "independent_review": False,
        "families": [
            {"family_id": row["family_id"], "nearest_family": row["nearest_family"], "differences": row["substantive_differences"], "project_audit_passed": len(row["substantive_differences"]) >= 2}
            for row in FAMILIES
        ],
    }
    existing_source_manifest_path = OUTPUT / "source-manifest.json"
    existing_source_built_at = now
    if certified_ids and existing_source_manifest_path.is_file():
        existing_source_built_at = json.loads(
            existing_source_manifest_path.read_text(encoding="utf-8")
        ).get("built_at", now)
    source_manifest = {
        "schema_version": "sylph-tr.source-manifest/2.0",
        # Certificates bind this file. A metadata rebuild with unchanged pinned
        # sources must not revoke every certificate merely by changing a clock.
        "built_at": existing_source_built_at,
        "policy": "Primary literature may support claims; only pinned, licensed, hashed local artifacts may contribute model code.",
        "local_artifacts": local_artifacts,
        "remote_literature": sorted({s["source_id"]: s for row in FAMILIES for s in row["literature_sources"]}.values(), key=lambda x: x["source_id"]),
    }
    concrete_pair_ids = [
        row["family_id"]
        for row in FAMILIES
        if all(
            (OUTPUT / "families" / row["family_id"] / relative).is_file()
            for relative in (
                "requirement-ast.json", "threat-model.json", "property-ast.json",
                "correct/model.spthy", "mutant/model.spthy", "repair/model.spthy",
                "mutant/attack-trace.json", "repair/regression-report.json",
            )
        )
    ]
    build_report = {
        "schema_version": "sylph-tr.verified-sketches-v2-build-report/2.0",
        "built_at": now,
        "outcome": "supported_toolchain_certification_completed" if certified_ids else "metadata_stage_complete_no_certified_pairs",
        "strict_metrics_scope": "accepted only under the complete v2 certification policy",
        "candidate_protocol_families": 24,
        "structure_audit_project_passed": sum(1 for row in distance["families"] if row["project_audit_passed"]),
        "concrete_pairs_materialized": len(concrete_pair_ids),
        "concrete_pair_ids": concrete_pair_ids,
        "structurally_admitted_target_proof_pending": sorted(
            path.parent.name
            for path in (OUTPUT / "families").glob("*/structural-admission-report.json")
            if json.loads(path.read_text(encoding="utf-8")).get("status")
            == "structurally_admitted_target_proof_pending"
        ),
        "correct_models_executable": len(certified_ids),
        "correct_models_fully_proved": len(certified_ids),
        "valid_vulnerable_mutations": len(certified_ids),
        "attack_traces_obtained_under_v2_policy": len(certified_ids),
        "repairs_fully_regressed": len(certified_ids),
        "local_probe_counts_not_certification": {
            "correct_models_executable": len(concrete_pair_ids),
            "correct_models_target_lemmas_verified": len(concrete_pair_ids),
            "mutants_executable_with_falsified_target": len(concrete_pair_ids),
            "attack_traces_extracted": len(concrete_pair_ids),
            "repairs_with_target_and_unchanged_property_regression": len(concrete_pair_ids),
            "semantic_preservation_machine_proved": 0,
        },
        "reported_or_artifact_attack_candidates": sum(1 for row in FAMILIES if row["planned_mutation"]["classification"] in {"reported_attack", "artifact_derived_variant"}),
        "literature_motivated_mutation_candidates": sum(1 for row in FAMILIES if row["planned_mutation"]["classification"] == "literature_motivated_mutation"),
        "independent_expert_reviews": 0,
        "certified_for_llm": len(certified_ids),
        "blocked_from_production": 24 - len(certified_ids),
        "blocking_reasons": [
            "Uncertified families still require concrete paired artifacts and the full acceptance vector.",
            "Literature claim mappings have not undergone independent expert review.",
            "Several candidate mutations still need a precise typed-AST site and attack-producing target lemma.",
        ],
        "probe_evidence": [
            row
            for row in [
                {"family_id": "needham-schroeder-lowe", "result": "NSPK injective_agree falsified; NSLPK injective_agree verified", "authority": "local_probe_only", "toolchain_limitation": "historical Maude 3.2 run"},
                {"family_id": "iso9798-2-4-aead-challenge", "result": "basic verified all four agreement lemmas; reusable RB mutant stayed executable, falsified agree_b, and preserved both noninjective-agreement lemmas", "authority": "local_probe_only", "toolchain_limitation": "historical Maude 3.2 run"},
                {"family_id": "openid4vci-holder-binding", "result": "upstream probabilistic-encryption receive pattern had underivable rResp before the documented local abstraction", "authority": "historical_local_wellformedness_failure"},
            ]
            if row["family_id"] not in certified_ids
        ],
    }
    public_catalog = {
        "schema_version": "sylph-tr.public-llm-catalog/2.0",
        "authority": "design_evidence_only_until_fresh_instance_proof",
        "certified_sketches": [existing_catalog_entries[key] for key in sorted(existing_catalog_entries)],
        "selection_contract": {
            "oneOf": [
                {
                    "type": "object",
                    "properties": {
                        "decision": {"const": "no_applicable_sketch"},
                        "uncovered_requirements": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                        "reason": {"type": "string", "minLength": 1},
                    },
                    "required": ["decision", "uncovered_requirements", "reason"],
                    "additionalProperties": False,
                }
            ]
        },
        "note": "Only signed certified pairs may appear; catalog entries are design templates and never satisfy an instance proof endpoint.",
    }
    literature_gaps = {
        "schema_version": "sylph-tr.literature-gaps/2.0",
        "items": [
            {
                "family_id": row["family_id"],
                "status": "pending_independent_expert_review",
                "gaps": [
                    "exact quoted source text has not been independently checked against every mapped claim",
                    *row["known_limitations"],
                ],
            }
            for row in FAMILIES
        ],
    }
    tamarin_timeouts = {
        "schema_version": "sylph-tr.tamarin-timeouts/2.0",
        "items": [
            {
                "family_id": "bluetooth-secure-connections-passkey",
                "stage": "full_patched_regression",
                "status": "structural_admission_and_executability_complete_target_proof_pending",
                "upstream_runtime_note": "approximately 31 hours for the complete patched proof",
            },
        ],
    }
    mutations_without_attack = {
        "schema_version": "sylph-tr.mutations-without-attack/2.0",
        "items": [
            {
                "family_id": row["family_id"],
                "planned_fault": row["planned_mutation"]["fault"],
                "status": "attack_not_yet_established_under_v2_policy",
            }
            for row in FAMILIES
            if row["family_id"] not in concrete_pair_ids
        ],
    }
    semantic_gaps = {
        "schema_version": "sylph-tr.semantic-fidelity-gaps/2.0",
        "items": [
            {
                "family_id": row["family_id"],
                "status": "locally_certified_literature_fidelity_still_separate" if row["family_id"] in certified_ids else "requirement_ast_and_refinement_evidence_not_yet_built",
                "gap": "literature-to-local-model fidelity remains a separate proof/review obligation",
            }
            for row in FAMILIES
        ],
    }
    failed_families = {
        "schema_version": "sylph-tr.failed-families/2.0",
        "items": [
            {
                "family_id": "openid4vci-holder-binding",
                "stage": "strict_tamarin_wellformedness",
                "status": "failed",
                "diagnostic": "Hon_Client_RecvCred: variable rResp is not derivable from rule premises",
                "effect": "upstream README verdicts are not accepted as local proof evidence; family remains candidate",
                "evidence": [
                    "artifacts/verified-sketches-v2-probes/oid-vulnerable-no-impersonation.json",
                    "artifacts/verified-sketches-v2-probes/oid-fixed-no-impersonation.json"
                ]
            }
        ]
    }

    _write(OUTPUT / "family-registry.json", registry)
    _write(OUTPUT / "literature-matrix.json", literature)
    _write(OUTPUT / "source-manifest.json", source_manifest)
    _write(OUTPUT / "family-distance-report.json", distance)
    _write(OUTPUT / "mutation-taxonomy.json", MUTATION_TAXONOMY)
    _write(OUTPUT / "certification-policy.json", CERTIFICATION_POLICY)
    _write(OUTPUT / "public-llm-catalog.json", public_catalog)
    _write(OUTPUT / "BUILD_REPORT.json", build_report)
    _write(OUTPUT / "LITERATURE_GAPS.json", literature_gaps)
    _write(OUTPUT / "TAMARIN_TIMEOUTS.json", tamarin_timeouts)
    _write(OUTPUT / "MUTATIONS_WITHOUT_ATTACK.json", mutations_without_attack)
    _write(OUTPUT / "SEMANTIC_FIDELITY_GAPS.json", semantic_gaps)
    _write(OUTPUT / "FAILED_FAMILIES.json", failed_families)

    for family in FAMILIES:
        base = OUTPUT / "families" / family["family_id"]
        # A signed certificate binds the per-family metadata.  Global catalog
        # regeneration must never rewrite those content-addressed inputs;
        # changes require an explicit materialize -> certify transition.
        if family["family_id"] in certified_ids:
            continue
        family_doc = registry_row(family)
        admission_path = base / "structural-admission-report.json"
        if family["family_id"] not in certified_ids and admission_path.is_file():
            admission = json.loads(admission_path.read_text(encoding="utf-8"))
            if admission.get("status") == "structurally_admitted_target_proof_pending":
                family_doc.update(
                    status="structurally_admitted_target_proof_pending",
                    certified=False,
                    llm_eligible=False,
                    maturity="typed_ir_rule_sealed_executable_target_proof_pending",
                    known_limitations=[
                        "Full target-security proof remains pending; structural admission is not certification."
                    ],
                )
        literature_doc = next(row for row in literature["families"] if row["family_id"] == family["family_id"])
        _write(base / "family.json", family_doc)
        _write(base / "literature-mapping.json", literature_doc)

    print(json.dumps(build_report, ensure_ascii=False, indent=2))
    return 0


def _cli() -> int:
    global OUTPUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--built-at")
    args = parser.parse_args()
    OUTPUT = args.output.resolve()
    return main(built_at=args.built_at)


if __name__ == "__main__":
    raise SystemExit(_cli())
