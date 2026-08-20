"""Build the frozen 40-dev/40-test phase-five dataset and leakage report."""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
FAILURES = (
    "parse_error", "well_formedness_error", "unbound_variable",
    "illegal_state_lifecycle", "missing_source", "missing_message_rule",
    "missing_honest_trace", "executability_failure", "authentication_failure",
    "secrecy_failure", "action_fact_mismatch", "lemma_mismatch",
    "hash_binding_failure", "timeout", "unsupported_equational_theory",
)
DEV = (
    ("authenticated_key_exchange", "ephemeral signed AKE", "diffie-hellman and signatures", "initiator,responder"),
    ("web_authentication", "authorization-code web login", "hashing and signed tokens", "browser,client,authorization server"),
    ("group_key_protocol", "epoch-based group key update", "hashing and symmetric encryption", "committer,member,group"),
    ("telecom_authentication", "subscriber network authentication", "MAC and key derivation", "subscriber,serving network,home network"),
    ("vehicular_credential_management", "pseudonym credential rotation", "signatures and hashing", "vehicle,roadside unit,authority"),
    ("secure_messaging", "asynchronous ratcheted messaging", "DH ratchet and symmetric encryption", "sender,receiver,key server"),
    ("public_key_protocol", "certificate-bound challenge response", "public-key encryption and signatures", "claimant,verifier,CA"),
    ("three_party_key_distribution", "ticket-based session key distribution", "symmetric encryption", "client,service,KDC"),
    ("wireless_pairing", "out-of-band device pairing", "hash commitment and nonces", "device A,device B,user channel"),
    ("hardware_security", "remote enclave attestation", "signatures and measured boot hash", "enclave,verifier,manufacturer"),
)
TEST = (
    ("vpn_secure_channel", "rekeying VPN tunnel", "DH and authenticated encryption", "peer A,peer B"),
    ("openid4vci_holder_binding", "holder-bound credential issuance", "signatures,nonce and hashing", "holder,issuer,authorization server"),
    ("challenge_response", "fresh challenge response", "MAC and nonces", "claimant,verifier"),
    ("stateful_access_control", "stateful capability delegation", "hashing and signed capabilities", "owner,delegate,resource server"),
    ("symmetric_key_protocol", "pre-shared-key session setup", "symmetric encryption and MAC", "initiator,responder"),
    ("post_quantum_key_exchange", "post-quantum encapsulation handshake", "KEM encapsulation and KDF", "client,server"),
    ("voting_privacy", "anonymous ballot submission", "blind signatures and commitments", "voter,registrar,tally"),
    ("public_key_authentication", "mutual certificate authentication", "signatures and public keys", "principal A,principal B,CA"),
    ("payment_transaction", "merchant payment authorization", "MAC,signatures and transaction nonce", "payer,merchant,bank"),
    ("business_process_collaboration", "multi-party approval workflow", "signatures and append-only state", "requester,approver,auditor"),
)


def norm(value: str) -> str:
    return " ".join(re.findall(r"[a-z0-9_]+", value.lower()))


def tokens(value: str) -> set[str]:
    return set(re.findall(r"[a-z0-9_]+", value.lower()))


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def canonical(value: Any) -> str:
    return sha(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")))


def governed_models() -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = defaultdict(list)
    path = ROOT / "knowledge_base" / "governance" / "documents.jsonl"
    for line in path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if "generation" in row.get("allowed_capabilities", []) and not row.get("benchmark_or_oracle"):
            grouped[str(row.get("protocol_family"))].append(str(row["document_id"]))
    return {family: sorted(ids) for family, ids in grouped.items()}


def build_tasks() -> list[dict[str, Any]]:
    models = governed_models()
    result: list[dict[str, Any]] = []
    failure_index = 0
    for split, specs in (("dev", DEV), ("test", TEST)):
        for family, title, primitives, roles in specs:
            variants = (
                ("normal_authentication", "normal", ["executability", "authentication"], []),
                ("normal_compromise", "normal", ["executability", "secrecy", "forward_secrecy"], []),
                ("fault_local", "intentional_error", ["executability", "authentication"], [FAILURES[failure_index % len(FAILURES)]]),
                ("fault_property", "intentional_error", ["executability", "secrecy"], [FAILURES[(failure_index + 7) % len(FAILURES)]]),
            )
            failure_index += 2
            for variant_index, (variant, kind, properties, expected_failures) in enumerate(variants, 1):
                flow = (
                    f"{roles.split(',')[0]} creates a fresh session nonce and sends a family-specific request; "
                    f"the next role returns a transcript-bound response; the final role records completion"
                )
                fault = (
                    "The supplied draft intentionally contains " + expected_failures[0]
                    + "; repair it without weakening any property."
                    if expected_failures else
                    "Generate the model from the specification and include a reachable honest trace."
                )
                if split == "dev":
                    prompt = (
                        f"Create a Tamarin model for {title}. Roles: {roles}. Message flow: {flow}. "
                        f"Use {primitives}. Threat model: active Dolev-Yao network with explicitly timed key or state compromise. "
                        f"Required properties: {', '.join(properties)}. {fault} "
                        f"Emit distinct start, send, accept and completion action facts for variant {variant_index}."
                    )
                else:
                    fault_test = (
                        f"A defective draft exhibits {expected_failures[0]}; correct that defect while retaining every claim."
                        if expected_failures else
                        "Construct an executable specification and demonstrate a complete benign run."
                    )
                    prompt = (
                        f"Independent evaluation scenario {variant_index}: formalize the {title} workflow in Tamarin. "
                        f"Participants are {roles}; the cryptographic toolbox is {primitives}. "
                        f"An adversary schedules and rewrites all network traffic and may reveal state only at declared compromise events. "
                        f"The intended exchange is: {flow}. Prove {', '.join(properties)}. {fault_test} "
                        "Use auditable events at initiation, transmission, decision and termination, with no test-oracle assumptions."
                    )
                base = {
                    "task_id": f"p5-{split}-{family}-{variant_index:02d}",
                    "split": split, "protocol_family": family,
                    "protocol_variant": variant, "task_kind": kind,
                    "natural_language": prompt, "roles": roles.split(","),
                    "cryptographic_primitives": primitives,
                    "security_properties": properties,
                    "expected_failure_codes": expected_failures,
                    "expected_model_ids": models.get(family, [])[:3],
                    "expected_evidence_ids": models.get(family, [])[:3],
                    "forbidden_evidence_ids": [],
                    "repetitions": 3,
                }
                base["structural_fingerprint"] = canonical({
                    "family": family, "variant": variant, "roles": base["roles"],
                    "properties": properties, "failures": expected_failures,
                })
                base["content_sha256"] = canonical(base)
                result.append(base)
    return result


def leakage(tasks: list[dict[str, Any]]) -> dict[str, Any]:
    dev = [row for row in tasks if row["split"] == "dev"]
    test = [row for row in tasks if row["split"] == "test"]
    exact = [(a["task_id"], b["task_id"]) for a in dev for b in test if a["content_sha256"] == b["content_sha256"]]
    normalized = [(a["task_id"], b["task_id"]) for a in dev for b in test if norm(a["natural_language"]) == norm(b["natural_language"])]
    structural = [(a["task_id"], b["task_id"]) for a in dev for b in test if a["structural_fingerprint"] == b["structural_fingerprint"]]
    same_family = [(a["task_id"], b["task_id"]) for a in dev for b in test if a["protocol_family"] == b["protocol_family"]]
    semantic: list[dict[str, Any]] = []
    for a in dev:
        at = tokens(a["natural_language"])
        for b in test:
            bt = tokens(b["natural_language"])
            score = len(at & bt) / max(1, len(at | bt))
            if score >= 0.82:
                semantic.append({"dev": a["task_id"], "test": b["task_id"], "jaccard": round(score, 6)})

    document_hashes: set[str] = set()
    normalized_hashes: set[str] = set()
    for line in (ROOT / "knowledge_base" / "governance" / "documents.jsonl").read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        document_hashes.add(str(row.get("content_sha256")))
        normalized_hashes.add(str(row.get("normalized_sha256")))
    kb_exact = [row["task_id"] for row in test if sha(row["natural_language"]) in document_hashes]
    kb_normalized = [row["task_id"] for row in test if sha(norm(row["natural_language"])) in normalized_hashes]

    max_kb_semantic: dict[str, float] = {row["task_id"]: 0.0 for row in test}
    chunk_path = ROOT / "knowledge_base" / "active" / "chunks.jsonl"
    test_tokens = {row["task_id"]: tokens(row["natural_language"]) for row in test}
    for line in chunk_path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        ct = tokens(str(row.get("text", "")))
        if not ct:
            continue
        for task_id, task_tokens in test_tokens.items():
            score = len(ct & task_tokens) / max(1, len(ct | task_tokens))
            if score > max_kb_semantic[task_id]:
                max_kb_semantic[task_id] = score
    kb_semantic = [
        {"task_id": task_id, "max_jaccard": round(score, 6)}
        for task_id, score in max_kb_semantic.items() if score >= 0.90
    ]
    blockers = {
        "cross_split_exact": exact, "cross_split_normalized": normalized,
        "cross_split_structural": structural, "cross_split_semantic": semantic,
        "cross_split_same_family": same_family, "test_kb_exact": kb_exact,
        "test_kb_normalized": kb_normalized, "test_kb_semantic": kb_semantic,
    }
    return {
        "schema_version": "sylph-tr.phase5-leakage/1.0",
        "methods": {
            "exact": "canonical content SHA-256", "normalized": "lowercase alphanumeric normalization",
            "semantic": "token Jaccard threshold 0.82 cross-split / 0.90 test-to-KB",
            "structural": "family+variant+roles+properties+failure canonical fingerprint",
            "same_family_near_duplicate": "protocol families are disjoint across splits",
        },
        "counts": {key: len(value) for key, value in blockers.items()},
        "blockers": blockers,
        "formal_experiment_eligible": not any(blockers.values()),
        "test_max_kb_semantic": {key: round(value, 6) for key, value in max_kb_semantic.items()},
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset-output", type=Path, required=True)
    parser.add_argument("--leakage-output", type=Path, required=True)
    args = parser.parse_args()
    tasks = build_tasks()
    core = {
        "schema_version": "sylph-tr.phase5-dataset/1.0",
        "status": "frozen",
        "split_policy": "protocol-family-disjoint",
        "task_count": len(tasks), "dev_count": 40, "test_count": 40,
        "repetitions": 3, "tasks": tasks,
    }
    core["dataset_sha256"] = canonical(core)
    core["generated_at"] = datetime.now(timezone.utc).isoformat()
    report = leakage(tasks)
    args.dataset_output.resolve().parent.mkdir(parents=True, exist_ok=True)
    args.leakage_output.resolve().parent.mkdir(parents=True, exist_ok=True)
    args.dataset_output.resolve().write_text(json.dumps(core, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    args.leakage_output.resolve().write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"dataset": str(args.dataset_output.resolve()), "dataset_sha256": core["dataset_sha256"], "tasks": len(tasks), "formal_experiment_eligible": report["formal_experiment_eligible"], "leakage_counts": report["counts"]}, ensure_ascii=False))
    return 0 if report["formal_experiment_eligible"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
