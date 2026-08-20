#!/usr/bin/env python3
"""Build the frozen 40-case typed-DSL effectiveness set."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "benchmarks" / "effectiveness" / "typed-dsl-evaluation-v1.json"


FAMILIES = [
    ("symmetric_transport", "dev", "Alice and Bob share Kab. Alice sends a fresh secret encrypted under Kab and Bob accepts only after decryption."),
    ("signature_auth", "dev", "Alice sends a fresh challenge. Bob signs the challenge and both identities; Alice verifies before accepting."),
    ("challenge_response", "test", "Alice and Bob execute a three-message mutual challenge-response protocol with fresh nonces."),
    ("public_key_transport", "test", "Alice encrypts a fresh session secret to Bob's registered public key; Bob decrypts with his private key."),
    ("stateful_ticket", "test", "A client obtains a stateful ticket and later redeems it once; linear state prevents replay."),
    ("compromise_boundary", "test", "Two roles authenticate with a long-term key and the property has an explicit long-term-key compromise exception."),
    ("diffie_hellman", "ood", "Two roles exchange Diffie-Hellman shares, bind identities to the exchange, and derive a session key."),
    ("three_party", "ood", "A client and service use a trusted server to distribute a fresh session key with explicit role and key ownership."),
]


def canonical_hash(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def build_cases() -> list[dict[str, object]]:
    cases: list[dict[str, object]] = []
    for family_index, (family, split, description) in enumerate(FAMILIES, start=1):
        for variant in range(1, 6):
            case_id = f"tdsl-{family_index:02d}-{variant:02d}"
            goals = [
                "A complete honest trace exists.",
                (
                    "The receiver's completion agrees with the sender on the protected session data."
                    if family not in {"diffie_hellman", "three_party"}
                    else "Every completed session agrees on peer identities and the derived session key."
                ),
                "Fresh session secrets remain unknown to the network attacker unless an explicitly modeled compromise occurs.",
            ]
            payload = {
                "id": case_id,
                "protocol_family": family,
                "split": split,
                "variant": variant,
                "input": {
                    "natural_language": f"{description} Variant {variant} changes names and session context but not the intended security semantics.",
                    "threat_model": "Dolev-Yao active network attacker; only explicitly listed compromise capabilities are allowed.",
                    "security_goals": goals,
                    "modeling_notes": "Use typed terms, explicit state liveness, exact action bindings, and no plaintext secret output.",
                },
                "budgets": {
                    "model_calls": 3,
                    "tamarin_calls": 12,
                    "wall_time_seconds": 600,
                    "temperature": 0.0,
                    "max_output_tokens": 12000,
                    "seeds": [17, 29, 43],
                },
                "isolation": {
                    "train_allowed": False,
                    "rag_allowed": False,
                    "benchmark_oracle_allowed": False,
                },
            }
            payload["case_sha256"] = canonical_hash(payload)
            cases.append(payload)
    return cases


def main() -> int:
    cases = build_cases()
    document = {
        "schema_version": "1.0",
        "name": "Sylph-TR Typed DSL Effectiveness v1",
        "status": "frozen_not_yet_executed",
        "case_count": len(cases),
        "conditions": [
            "direct_base",
            "legacy_two_stage",
            "legacy_rag",
            "typed_dsl",
            "typed_dsl_design_rag",
            "typed_dsl_cegis",
            "typed_dsl_adapter",
            "complete_system",
        ],
        "order_randomization_seed": 20260815,
        "cases": cases,
    }
    document["dataset_sha256"] = canonical_hash(document)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(OUTPUT), "case_count": len(cases), "dataset_sha256": document["dataset_sha256"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
