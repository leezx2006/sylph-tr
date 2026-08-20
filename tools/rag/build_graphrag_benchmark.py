#!/usr/bin/env python3
"""Build the versioned Phase-3 GraphRAG development benchmark."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "benchmarks/retrieval/graphrag-semantic-dev-v1.json"
FORBIDDEN = ["model:tm_d776b7b34d4fd728df202471"]


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")).hexdigest()


def main() -> int:
    # The cross-protocol cases require a target that is not named as the main
    # protocol in the query.  They test transfer through properties, phases,
    # failures, repairs, primitives, or threat models rather than word match.
    rows = [
        ("g01", "TLS 1.3 replay failure: find a transferable unique-acceptance repair", ["model:tm_2a627ef506248bf5e63bddc9"], True, "HAS_REPAIR_PATTERN"),
        ("g02", "Signal ratchet state compromise: find a separate recovery-state protocol pattern", ["model:tm_e6fb9c40496b9676b681d707"], True, "VULNERABLE_TO"),
        ("g03", "OAuth PKCE holder binding: find a credential issuance protocol using holder proof", ["model:tm_ae5623edd05aedad39e63402"], True, "TARGETS_PROPERTY"),
        ("g04", "TLS authenticated key exchange: find a post-quantum handshake with the same phase shape", ["model:tm_4d8ef7ebcc028a536eb73829"], True, "HAS_PHASE"),
        ("g05", "MLS group epoch update after member change: find a state-compromise recovery analogue", ["model:tm_e6fb9c40496b9676b681d707"], True, "TRANSITIONS_TO"),
        ("g06", "V2X signed pseudonym beacon freshness: find a challenge-response replay repair", ["model:tm_2a627ef506248bf5e63bddc9"], True, "MITIGATED_BY"),
        ("g07", "TEE attestation nonce freshness failure: transfer a replay-resistant acceptance pattern", ["model:tm_2a627ef506248bf5e63bddc9"], True, "MITIGATED_BY"),
        ("g08", "Double Ratchet post-compromise security: find a protocol with explicit compromise and recovery phases", ["model:tm_e6fb9c40496b9676b681d707"], True, "HAS_PHASE"),
        ("g09", "OpenID4VCI proof replay: find the OAuth PKCE fixed verifier-binding pattern", ["model:tm_6773c1447039e42a9e9ed5f2"], True, "HAS_REPAIR_PATTERN"),
        ("g10", "ML-KEM handshake authentication: find a signed classical handshake evidence model", ["model:tm_5a3f5e69a8240289b6708908"], True, "USES_PRIMITIVE"),
        ("g11", "Group key update secrecy under reveal: find a state recovery pattern from another family", ["model:tm_e6fb9c40496b9676b681d707"], True, "ASSUMES_THREAT_MODEL"),
        ("g12", "RATS attestation verifier and evidence messages: find a credential protocol with holder-verifier roles", ["model:tm_ae5623edd05aedad39e63402"], True, "HAS_ROLE"),
        ("g13", "Tamarin duplicate acceptance event needs replay-resistance property evidence", ["template:B_REPLAY_RESISTANCE"], False, "PROVED_BY"),
        ("g14", "Tamarin fact argument order mismatch: retrieve an injective agreement proof strategy", ["template:A_INJECTIVE_AGREEMENT"], False, "PROVED_BY"),
        ("g15", "Universal secrecy lemma may be vacuous: retrieve an honest executability strategy", ["template:A_SECRECY_EVENT"], False, "PROVED_BY"),
        ("g16", "Same-rule action facts cannot have strict time order: retrieve agreement repair evidence", ["template:A_NONINJECTIVE_AGREEMENT", "template:A_INJECTIVE_AGREEMENT"], False, "MITIGATED_BY"),
        ("g17", "Find the TLS client hello receive/send phase and state transition evidence", ["model:tm_5a3f5e69a8240289b6708908"], False, "SENDS"),
        ("g18", "Find the Signal Double Ratchet state transition and compromise threat model", ["model:tm_c760bdf4cca10a8f659147e2"], False, "TRANSITIONS_TO"),
        ("g19", "Find the MLS group epoch member-add and key-update phases", ["model:tm_c18332cae6b0bab1598e60e5"], False, "HAS_PHASE"),
        ("g20", "Find the TEE attester verifier roles and evidence message pattern", ["model:tm_f5e25848c24cc8b7aab1c890"], False, "HAS_ROLE"),
        ("g21", "Find the V2X pseudonym rotation state transition", ["model:tm_8ce7e5394dac7f9a18aa3b62"], False, "TRANSITIONS_TO"),
        ("g22", "Find the ML-KEM encapsulation handshake primitive and phases", ["model:tm_4d8ef7ebcc028a536eb73829"], False, "USES_PRIMITIVE"),
        ("g23", "Find the OAuth PKCE authorization-code verifier repair model", ["model:tm_6773c1447039e42a9e9ed5f2"], False, "HAS_REPAIR_PATTERN"),
        ("g24", "Find the OpenID4VCI holder-binding proof and credential acceptance phases", ["model:tm_ae5623edd05aedad39e63402"], False, "HAS_PHASE"),
    ]
    queries = []
    for query_id, query, expected, cross_protocol, key_relation in rows:
        row = {
            "query_id": query_id, "query": query,
            "expected_document_ids": expected,
            "forbidden_document_ids": FORBIDDEN,
            "cross_protocol_required": cross_protocol,
            "key_relation_type": key_relation,
            "split": "dev", "authority": "retrieval_evaluation_only",
        }
        row["content_sha256"] = digest(row)
        queries.append(row)
    payload = {
        "schema_version": "1.0", "benchmark_id": "graphrag-semantic-dev-v1",
        "split": "dev", "query_count": len(queries),
        "cross_protocol_query_count": sum(row["cross_protocol_required"] for row in queries),
        "queries": queries,
    }
    payload["content_sha256"] = digest(payload)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(OUTPUT), "query_count": len(queries),
                      "cross_protocol": payload["cross_protocol_query_count"],
                      "content_sha256": payload["content_sha256"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
