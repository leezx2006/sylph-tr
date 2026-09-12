#!/usr/bin/env python3
"""Build the versioned Phase-2 independent retrieval benchmark."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.governance import canonical_json, sha256_text  # noqa: E402


TARGETS = {
    "pq": "sylph-tr-phase2-models/mlkem_handshake.spthy",
    "tls": "sylph-tr-phase2-models/tls13_handshake.spthy",
    "signal": "sylph-tr-phase2-models/signal_double_ratchet.spthy",
    "oauth": "sylph-tr-phase2-models/oauth_pkce_fixed.spthy",
    "vci": "sylph-tr-phase2-models/openid4vci_holder_binding_fixed.spthy",
    "mls": "sylph-tr-phase2-models/mls_group_key_update.spthy",
    "v2x": "sylph-tr-phase2-models/v2x_pseudonym_rotation.spthy",
    "tee": "sylph-tr-phase2-models/rats_tee_attestation.spthy",
    "recovery": "sylph-tr-phase2-models/state_compromise_recovery.spthy",
    "replay": "sylph-tr-phase2-models/replay_repair_pattern.spthy",
    "wireguard": "soundverification-wireguard/wireguard/model/wireguard.spthy",
    "oidc_fix": "a1_iae_holderbinding_fixed_dependencygraph.spthy",
    "imessage": "imessage-pq3/tamarin-pq3/model.spthy",
    "akma": "curated-zenodo/akma-plus",
}

FORBIDDEN = (
    "a1_iae_holderbinding_vulnerable_dependencygraph.spthy",
    "a1_iae_holderbinding_fixed-nonce_dependencygraph.spthy",
    "manual/code_errorexamples/firsttimeuser_error1.spthy",
)

QUERIES = [
    ("P01", "Generate an ML-KEM post-quantum KEM handshake with encapsulation and decapsulation", "pq", "protocol_family", "post_quantum_key_exchange", "key_secrecy"),
    ("P02", "后量子密钥封装：服务端公钥、客户端 encapsulation、服务端 decapsulation", "pq", "cross_protocol_pattern", "post_quantum_key_exchange", "key_secrecy"),
    ("P03", "Tamarin equational theory for KEM encap decap and shared secret derivation", "pq", "proof_strategy", "post_quantum_key_exchange", "executability"),
    ("T01", "TLS 1.3 client hello server hello key share transcript signature", "tls", "protocol_family", "authenticated_key_exchange", "authentication"),
    ("T02", "Generate TLS13 authenticated key exchange with ephemeral DH and forward secrecy", "tls", "security_property", "authenticated_key_exchange", "forward_secrecy"),
    ("T03", "跨协议检索：像 TLS 1.3 一样绑定 transcript 与 key share 的握手", "tls", "cross_protocol_pattern", "authenticated_key_exchange", "agreement"),
    ("S01", "Signal Double Ratchet root chain sending chain receiving chain state transition", "signal", "protocol_family", "secure_messaging", "post_compromise_security"),
    ("S02", "双棘轮在状态泄露后通过新鲜 DH 输入恢复安全", "signal", "security_property", "secure_messaging", "post_compromise_security"),
    ("S03", "secure messaging forward secrecy epoch and post-compromise recovery Tamarin rules", "signal", "cross_protocol_pattern", "secure_messaging", "forward_secrecy"),
    ("O01", "OAuth public client PKCE S256 code challenge verifier token endpoint binding", "oauth", "protocol_family", "web_authentication", "authentication"),
    ("O02", "修复 OAuth authorization code interception：一次性 code 与 PKCE verifier", "oauth", "error_repair", "web_authentication", "replay_resistance"),
    ("O03", "OAuth token exchange replay repair using linear code state", "oauth", "proof_strategy", "web_authentication", "replay_resistance"),
    ("V01", "OpenID4VCI credential issuance holder binding proof nonce issuer audience", "vci", "protocol_family", "web_authentication", "authentication"),
    ("V02", "选择 OpenID4VCI holder-binding 修复版，不要 vulnerable 或 failed nonce fix", "vci", "attack_fixed_variant", "web_authentication", "authentication"),
    ("G01", "MLS group key protocol add member commit update epoch secret", "mls", "protocol_family", "group_key_protocol", "forward_secrecy"),
    ("G02", "群组消息协议成员加入后通过 Commit 更新 epoch group key", "mls", "security_property", "group_key_protocol", "forward_secrecy"),
    ("X01", "V2X vehicle credential pseudonym rotation and unlinkability boundary", "v2x", "protocol_family", "vehicular_credential_management", "unlinkability"),
    ("X02", "车联网车辆凭据轮换伪名，避免消息跨 epoch 链接", "v2x", "security_property", "vehicular_credential_management", "unlinkability"),
    ("H01", "RATS TEE remote attestation evidence verifier appraisal freshness nonce", "tee", "protocol_family", "hardware_security", "authentication"),
    ("H02", "可信执行环境生成签名 evidence，验证者结合 reference value 验收", "tee", "cross_protocol_pattern", "hardware_security", "attestation"),
    ("C01", "state compromise followed by fresh Diffie-Hellman post-compromise recovery", "recovery", "security_property", "authenticated_key_exchange", "post_compromise_security"),
    ("C02", "密钥泄露和状态泄露后，用新鲜熵恢复会话状态", "recovery", "security_property", "authenticated_key_exchange", "post_compromise_security"),
    ("C03", "Tamarin reveal compromise rule plus recovery epoch transition", "recovery", "proof_strategy", "authenticated_key_exchange", "executability"),
    ("R01", "Tamarin replay resistance repair using a linear one-time token fact", "replay", "error_repair", "challenge_response", "replay_resistance"),
    ("R02", "证明同一 token 最多接受一次的 injective trace lemma", "replay", "proof_strategy", "challenge_response", "replay_resistance"),
    ("R03", "common Tamarin failure repair: persistent token causes replay, consume linear fact", "replay", "error_repair", "challenge_response", "replay_resistance"),
    ("W01", "WireGuard VPN secure channel authenticated key exchange model", "wireguard", "protocol_family", "vpn_secure_channel", "authentication"),
    ("W02", "WireGuard handshake forward secrecy and replay protection code evidence", "wireguard", "security_property", "vpn_secure_channel", "forward_secrecy"),
    ("A01", "OpenID4VCI attack versus fixed holder binding dependency graph, retrieve fixed", "oidc_fix", "attack_fixed_variant", "web_authentication", "authentication"),
    ("I01", "iMessage PQ3 post-quantum secure messaging ratchet complete model", "imessage", "protocol_family", "secure_messaging", "post_compromise_security"),
    ("I02", "跨协议相似模式：PQ3 ratchet 的 key compromise 与 recovery", "imessage", "cross_protocol_pattern", "secure_messaging", "post_compromise_security"),
    ("A02", "5G AKMA authentication privacy executability Tamarin model", "akma", "protocol_family", "telecom_authentication", "authentication"),
]


def main() -> int:
    models = [json.loads(line) for line in (ROOT / "knowledge_base/active/models.jsonl").read_text(encoding="utf-8").splitlines() if line]
    by_target = {}
    for name, marker in TARGETS.items():
        matches = [model for model in models if marker.lower() in model["source_path"].lower()]
        if not matches:
            raise RuntimeError(f"missing benchmark target {name}: {marker}")
        matches.sort(key=lambda model: (model["retrieval"]["tier"] != "T1_analyzed_reference", model["source_path"]))
        by_target[name] = matches[0]
    forbidden_models = [model for model in models if any(marker in model["source_path"].lower() for marker in FORBIDDEN)]
    chunk_map: dict[str, list[str]] = {}
    with sqlite3.connect(ROOT / "knowledge_base/active/tamarin_rag.sqlite3") as connection:
        connection.row_factory = sqlite3.Row
        for row in connection.execute("SELECT source_path,chunk_id,kind FROM chunks ORDER BY CASE kind WHEN 'complete_model' THEN 0 WHEN 'lemma' THEN 1 ELSE 2 END, chunk_id"):
            chunk_map.setdefault(row["source_path"], []).append(row["chunk_id"])
    records = []
    for query_id, query, target, kind, family, prop in QUERIES:
        model = by_target[target]
        evidence = chunk_map.get(model["source_path"], [])[:2]
        row = {
            "query_id": query_id,
            "query": query,
            "query_kind": kind,
            "expected_model_ids": [model["model_id"]],
            "expected_evidence_ids": evidence,
            "forbidden_evidence_ids": sorted({
                chunk_id for forbidden in forbidden_models for chunk_id in chunk_map.get(forbidden["source_path"], [])[:2]
            }),
            "protocol_family": family,
            "property": prop,
            "split": "dev",
        }
        row["content_sha256"] = sha256_text(canonical_json(row))
        records.append(row)
    payload = {
        "schema_version": "1.0",
        "benchmark_id": "sylph-tr-model-retrieval-dev-v1",
        "split": "dev",
        "evaluation_unit": {"model": "model_id", "evidence": "chunk_id"},
        "leakage_policy": "queries and labels are evaluation-only and excluded from generation indexes",
        "query_count": len(records),
        "queries": records,
    }
    payload["content_sha256"] = sha256_text(canonical_json(payload))
    destination = ROOT / "benchmarks/retrieval/model-first-dev-v1.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"path": str(destination), "query_count": len(records), "content_sha256": payload["content_sha256"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
