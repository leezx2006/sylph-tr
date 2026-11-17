"""Build an isolated, source-linked RAG development snapshot for RFC pilots.

This deliberately remains an analyst-development artifact. The manifest binds
content for offline retrieval checks; it is not a curator approval, production
host registration, model label, or permission to generate an existing protocol.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
from sylph_tr.rag.public_knowledge import KNOWLEDGE_SCHEMA, knowledge_eligibility
from sylph_tr.generation.search.signature_operator_search import (
    SIGNATURE_TYPED_CONTRACT_VERSION, signature_atomic_operator_catalog,
)


def _card(identity, family, url, section, intent, *, operators, anchors, inputs,
          preconditions, state_effects, negative_conditions, fragment, abstractions):
    source_id = url + "#section-" + section if "rfc-editor.org" in url else url
    return {
        "document_id": identity, "pilot_id": identity, "family_id": family,
        "source_ids": [source_id], "semantic_intent": intent,
        "forbidden_oracle_material_present": False, "proof_authority": "none",
        "knowledge": {
            "schema_version": KNOWLEDGE_SCHEMA, "kind": "modeling_fragment",
            "evidence_level": "reference_only", "proof_scope": "none",
            "allowed_uses": ["generation", "repair", "explanation"],
            "operator_ids": operators, "retrieval_anchors": anchors, "assumptions": {},
            "provenance": {"source_url": url, "section": section,
                           "interpretation_status": "analyst_development_pending_independent_review"},
            "inputs": inputs, "outputs": [], "preconditions": preconditions,
            "state_effects": state_effects, "negative_conditions": negative_conditions,
            "abstractions": abstractions, "reference_fragment": fragment,
            "ir_operations": [], "usage_notes": "Advisory only; check against the reviewed requirement and current host contract.",
        },
    }


def build_snapshot():
    cards = [
        _card(
            "knowledge-jws-key-trust", "generic-jws-key-trust",
            "https://www.rfc-editor.org/rfc/rfc7515.html", "6",
            "JWS signature verification with a received public key; key selection and trust decision are separate from signature validity and identity binding.",
            operators=["verify_signature", "check_equality"], anchors=["JWS", "JWT", "signature", "jwk"],
            inputs=["JWS", "candidate public key", "application trust criterion"],
            preconditions=["The key used for signature verification is identified.",
                           "Identity or authorization requires an independent trusted key association."],
            state_effects=[],
            negative_conditions=["A self-supplied JWK alone is not a registered identity key.",
                                 "A valid signature alone does not establish access-token binding."],
            fragment="RFC 7515 separates key identification, a trust decision about candidate keys, and cryptographic signature or MAC validation. Model those as distinct evidence steps.",
            abstractions=["JWS byte encoding and key policy are outside a symbolic signature check."],
        ),
        _card(
            "knowledge-tamarin-state-resources", "generic-tamarin-state",
            "https://tamarin-prover.com/manual/master/book/005_protocol-specification-rules.html", "linear-versus-persistent-facts",
            "Tamarin linear facts can be consumed; persistent facts remain available. A one-use acceptance ledger needs a scoped linear transition and unique initialization.",
            operators=["create_state", "consume_state", "load_state"],
            anchors=["OTP", "replay", "state", "consume", "one-time"],
            inputs=["declared state resource", "owner or access role", "candidate acceptance"],
            preconditions=["State identity and lifetime are explicit.",
                           "A claimed once-only transition checks and updates the same scoped resource."],
            state_effects=["Consume or replace the linear resource on acceptance."],
            negative_conditions=["A persistent fact alone cannot record one-use consumption.",
                                 "Creating a fresh permission for every attempt does not enforce once-only acceptance."],
            fragment="The Tamarin manual distinguishes consumable linear facts from persistent facts that are never removed. Use a linear state transition when acceptance must consume a capability; separately review initialization and scope.",
            abstractions=["This fact-level pattern does not by itself prove uniqueness, replay resistance, or liveness."],
        ),
        _card(
            "knowledge-hotp-attempt-window", "otp-family",
            "https://www.rfc-editor.org/rfc/rfc4226.html", "7.3",
            "HOTP validation counter and server throttling across login sessions; related OTP-family material requiring target-family exclusion for TOTP evaluation.",
            operators=["create_state", "consume_state"], anchors=["HOTP", "OTP"],
            inputs=["HOTP device", "server validation state", "attempt count"],
            preconditions=["The modeled protocol is counter-based HOTP or the counter semantics were independently confirmed."],
            state_effects=["Server-side counter or attempt state changes according to the selected HOTP validation policy."],
            negative_conditions=["Do not transfer HOTP counter advancement to a TOTP time-step model without a separate source contract.",
                                 "A per-session attempt counter does not implement a cross-session throttling rule."],
            fragment="RFC 4226 describes server-side validation and recommends throttling. Its delay or lockout schemes apply across login sessions; this is HOTP-family guidance, not a TOTP model label.",
            abstractions=["Numeric OTP guessing probability is not captured by an ideal symbolic term."],
        ),
    ]
    operator_ids = {row["operator_id"] for row in
        signature_atomic_operator_catalog(version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]}
    for card in cards:
        knowledge_eligibility(card, None, phase="initial", operator_ids=operator_ids)
    manifest = {
        "schema_version": "sylph-tr.benchmark-rag-policy/1.0",
        "policy_version": "rfc-rag-analyst-development-20260923-v2",
        "family_aliases": {"oauth-dpop-resource-access": "oauth-dpop-family"},
        "tasks": {
            "totp-development": {"target_family_ids": ["otp-family"],
                                 "host_target_skeleton_status": "unverified"},
            "dpop-development": {"target_family_ids": ["oauth-dpop-family"],
                                 "host_target_skeleton_status": "unverified"},
        },
        "documents": [
            {"document_id": row["document_id"], "kind": "protocol_unit",
             "family_ids": [row["family_id"]], "source_ids": list(row["source_ids"]),
             "content_sha256": canonical_sha256(row), "derived_from": []}
            for row in cards
        ],
    }
    for task_id in manifest["tasks"]:
        resolve_benchmark_rag_policy(task_id, host_manifest=manifest)
    body = {"schema_version": "sylph-tr.rfc-rag-development-snapshot/2.0",
            "status": "analyst_development_pending_independent_review",
            "reviewed_public_snapshot": False, "runtime_admission_granted": False,
            "documents": cards, "manifest": manifest,
            "model_calls": 0, "prover_calls": 0,
            "scope": "offline_retrieval_probe_only_not_training_or_protocol_generation"}
    return {**body, "snapshot_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
        default=ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v2.json")
    args = parser.parse_args()
    content = json.dumps(build_snapshot(), ensure_ascii=False, indent=2) + "\n"
    if args.output.exists() and args.output.read_text(encoding="utf8") != content:
        raise ValueError("Existing snapshot differs; choose a new output path")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists():
        args.output.write_text(content, encoding="utf8")
    print(json.dumps({"documents": 3, "status": "analyst_development_pending_independent_review",
                      "model_calls": 0, "prover_calls": 0, "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
