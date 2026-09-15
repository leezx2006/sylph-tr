"""Materialize a scoped one-pass signed-authentication family and mutants."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.verification.repair_patch import PATCH_SCHEMA, replay_exact_replacements, text_sha256  # noqa: E402

FAMILY_ID = "signed-one-pass-authentication"
FAMILY = ROOT / "knowledge_base" / "verified_sketches-v2" / "families" / FAMILY_ID

CORRECT = r'''theory Signed_One_Pass_Authentication
begin

builtins: signing

restriction Equality:
  "All x y #i. Eq(x,y) @i ==> x = y"

rule Register_Signer:
  [ Fr(~sk) ]
  --> [ !SignerKey($A, ~sk), !TrustedSigner($A, pk(~sk)), Out(pk(~sk)) ]

rule Open_Verification_Window:
  [ Fr(~window) ]
  --[ WindowOpened($B, ~window) ]->
  [ VerificationWindow($B, ~window), Out(<$B, ~window>) ]

rule Sign_Authentication_Message:
  let payload = <'one-pass-auth', A, B, window>
  in
  [ !SignerKey(A, sk), In(<B, window>) ]
  --[ Running(A, B, window) ]->
  [ Out(<A, B, window, sign(payload, sk)>) ]

rule Verify_Authentication_Message:
  let payload = <'one-pass-auth', A, B, window>
  in
  [ In(<A, B, window, signature>), !TrustedSigner(A, pkA),
    VerificationWindow(B, window) ]
  --[ Eq(verify(signature, payload, pkA), true), Commit(A, B, window) ]->
  [ ]

lemma executability:
  exists-trace
  "Ex A B window #i. Commit(A, B, window) @i"

lemma recipient_agreement:
  "All A B window #i. Commit(A, B, window) @i
   ==> (Ex #j. Running(A, B, window) @j & #j < #i)"

lemma injective_freshness:
  "All A B window #i. Commit(A, B, window) @i
   ==> (Ex #j. Running(A, B, window) @j & #j < #i
        & (All #i2. Commit(A, B, window) @i2 ==> #i2 = #i))"

end
'''


def _json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def _model(path: Path, source: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8", newline="\n")


def _replace(source: str, before: str, after: str) -> str:
    if source.count(before) != 1:
        raise ValueError(f"mutation site count for {before!r}: {source.count(before)}")
    return source.replace(before, after)


def _contract(variant: str, mutation_id: str | None) -> dict[str, Any]:
    return {
        "schema_version": "sylph-tr.protocol-semantic-contract/1.0",
        "family_id": FAMILY_ID,
        "variant": variant,
        "mutation_id": mutation_id,
        "roles": ["signer", "verifier"],
        "state_lifecycle": ["trusted-key-registration", "bounded-verification-window", "single acceptance"],
        "cryptographic_abstraction": ["symbolic digital signature", "abstract verifier time window"],
        "claim_boundary": "Scoped one-pass entity-authentication abstraction; no clock implementation or complete ISO equivalence is claimed.",
    }


def _variant(path: Path, source: str, variant: str, mutation_id: str | None) -> None:
    _model(path / "model.spthy", source)
    _json(path / "protocol-ir.json", _contract(variant, mutation_id))


def _repair(mutant: str, mutation_id: str, typed_path: list[Any], operations: list[dict[str, Any]]) -> tuple[dict[str, Any], str, dict[str, Any]]:
    patch = {
        "schema_version": PATCH_SCHEMA,
        "patch_id": f"repair-{mutation_id}",
        "repairs_mutation_id": mutation_id,
        "construction_source": "mutant/model.spthy",
        "reference_correct_model_used_as_input": False,
        "mutant_model_sha256": text_sha256(mutant),
        "repair_model_sha256": text_sha256(CORRECT),
        "typed_path": typed_path,
        "operations": operations,
    }
    replayed, evidence = replay_exact_replacements(mutant, patch)
    return patch, replayed, evidence


def main() -> None:
    window_before = "  [ VerificationWindow($B, ~window), Out(<$B, ~window>) ]"
    window_after = "  [ !VerificationWindow($B, ~window), Out(<$B, ~window>) ]"
    consume_before = "    VerificationWindow(B, window) ]"
    consume_after = "    !VerificationWindow(B, window) ]"
    replay_mutant = _replace(_replace(CORRECT, window_before, window_after), consume_before, consume_after)
    replay_ops = [
        {"operation": "replace_exact", "before": window_after, "after": window_before, "expected_occurrences": 1},
        {"operation": "replace_exact", "before": consume_after, "after": consume_before, "expected_occurrences": 1},
    ]
    replay_patch, replay_repair, replay_evidence = _repair(replay_mutant, "verification-window-reuse", ["state_facts", "VerificationWindow", "multiplicity"], replay_ops)

    bind_before = "  let payload = <'one-pass-auth', A, B, window>"
    bind_after = "  let payload = <'one-pass-auth', A, window>"
    binding_mutant = CORRECT.replace(bind_before, bind_after)
    if binding_mutant == CORRECT or CORRECT.count(bind_before) != 2:
        raise ValueError("recipient-binding schema must occur twice")
    binding_ops = [{"operation": "replace_exact", "before": bind_after, "after": bind_before, "expected_occurrences": 2}]
    binding_patch, binding_repair, binding_evidence = _repair(binding_mutant, "recipient-context-omitted", ["messages", "AuthenticationMessage", "signed_payload", "recipient"], binding_ops)

    _variant(FAMILY / "correct", CORRECT, "correct", None)
    _variant(FAMILY / "mutant", replay_mutant, "mutant", "verification-window-reuse")
    _variant(FAMILY / "repair", replay_repair, "repair", "verification-window-reuse")
    _variant(FAMILY / "mutants" / "recipient-context-omitted", binding_mutant, "mutant", "recipient-context-omitted")
    _variant(FAMILY / "repairs" / "recipient-context-omitted", binding_repair, "repair", "recipient-context-omitted")

    primary = {
        "schema_version": "sylph-tr.typed-mutation/3.0", "mutation_id": "verification-window-reuse",
        "classification": "injected_benchmark_fault", "fault_class": "replay_state_lifecycle_error",
        "single_semantic_fault": True, "typed_path": replay_patch["typed_path"],
        "target_lemmas": ["injective_freshness"],
        "expected_properties": {"executability": "verified", "recipient_agreement": "verified", "injective_freshness": "falsified"},
    }
    secondary = {
        "schema_version": "sylph-tr.typed-mutation/3.0", "mutation_id": "recipient-context-omitted",
        "classification": "injected_benchmark_fault", "fault_class": "recipient_identity_binding_missing",
        "single_semantic_fault": True, "typed_path": binding_patch["typed_path"],
        "target_lemmas": ["recipient_agreement", "injective_freshness"],
        "expected_properties": {"executability": "verified", "recipient_agreement": "falsified", "injective_freshness": "falsified"},
    }
    _json(FAMILY / "mutant" / "mutation.json", primary)
    _json(FAMILY / "repair" / "patch.json", replay_patch)
    _json(FAMILY / "repair" / "repair-replay-evidence.json", replay_evidence)
    _json(FAMILY / "mutants" / "recipient-context-omitted" / "mutation.json", secondary)
    _json(FAMILY / "repairs" / "recipient-context-omitted" / "patch.json", binding_patch)
    _json(FAMILY / "repairs" / "recipient-context-omitted" / "repair-replay-evidence.json", binding_evidence)
    _json(FAMILY / "mutation-suite.json", {
        "schema_version": "sylph-tr.mutation-suite/1.0", "family_id": FAMILY_ID, "minimum_distinct_fault_classes": 2,
        "mutations": [
            {"mutation_id": "verification-window-reuse", "mutant_path": "mutant", "repair_path": "repair", "fault_class": "replay_state_lifecycle_error"},
            {"mutation_id": "recipient-context-omitted", "mutant_path": "mutants/recipient-context-omitted", "repair_path": "repairs/recipient-context-omitted", "fault_class": "recipient_identity_binding_missing"},
        ],
    })
    _json(FAMILY / "requirement-ast.json", {
        "schema_version": "sylph-tr.requirement-ast/3.0", "family_id": FAMILY_ID,
        "requirements": [
            {"requirement_id": "onepass-origin", "kind": "authentication", "statement": "The verifier accepts only a message signed by the claimed signer.", "sources": ["iso9798-3-2019"]},
            {"requirement_id": "onepass-recipient", "kind": "context_binding", "statement": "The signed text binds the intended verifier identity.", "sources": ["iso9798-3-2019"]},
            {"requirement_id": "onepass-freshness", "kind": "freshness", "statement": "The bounded verification-window value is accepted at most once.", "sources": ["iso9798-3-2019"]},
        ],
    })
    _json(FAMILY / "threat-model.json", {
        "schema_version": "sylph-tr.threat-model/3.0", "family_id": FAMILY_ID, "network": "Dolev-Yao",
        "compromise": ["No signer private-key compromise in the certified core."],
        "public_values": ["signer public key", "verifier identity", "abstract verification-window value"],
        "excluded": ["clock synchronization", "certificate validation", "implementation side channels"],
    })
    _json(FAMILY / "property-ast.json", {
        "schema_version": "sylph-tr.property-ast/3.0", "family_id": FAMILY_ID,
        "compiler_mode": "link_to_explicit_reviewed_lemmas_no_formula_synthesis",
        "properties": [
            {"property_id": "onepass-exec", "kind": "exists_trace", "tamarin_lemma": "executability", "expected_correct": "verified", "expected_mutant": "verified", "expected_repair": "verified"},
            {"property_id": "onepass-recipient-agreement", "kind": "authentication", "tamarin_lemma": "recipient_agreement", "target": True, "expected_correct": "verified", "expected_mutant": "verified", "expected_repair": "verified"},
            {"property_id": "onepass-injective-freshness", "kind": "injective_authentication", "tamarin_lemma": "injective_freshness", "expected_correct": "verified", "expected_mutant": "falsified", "expected_repair": "verified"},
        ],
    })
    _json(FAMILY / "literature-mapping.json", {
        "family_id": FAMILY_ID,
        "normative_sources": [{"source_id": "iso9798-3-2019", "title": "ISO/IEC 9798-3:2019 Entity authentication using digital signatures", "url": "https://www.iso.org/standard/67115.html", "exact_section": "unilateral authentication mechanisms", "evidence_status": "primary_source_identified_exact_text_requires_licensed_expert_review"}],
        "formal_analysis_sources": [],
        "claim_mapping": [
            {"requirement_id": "onepass-origin", "ir_rules": ["Sign_Authentication_Message", "Verify_Authentication_Message"], "events": ["Running", "Commit"], "property_id": "onepass-recipient-agreement", "tamarin_lemma": "recipient_agreement"},
            {"requirement_id": "onepass-recipient", "ir_fields": ["B"], "property_id": "onepass-recipient-agreement", "tamarin_lemma": "recipient_agreement"},
            {"requirement_id": "onepass-freshness", "ir_facts": ["VerificationWindow"], "property_id": "onepass-injective-freshness", "tamarin_lemma": "injective_freshness"},
        ],
        "modeling_abstractions": ["verification window abstracts timestamp or equivalent freshness mechanism", "certificate path validation omitted", "perfect symbolic signatures"],
        "unsupported_claims": ["complete ISO/IEC 9798-3 conformance", "clock implementation correctness", "computational or implementation security"],
        "independent_expert_review": False,
    })
    _json(FAMILY / "provenance.json", {
        "family_id": FAMILY_ID, "model_origin": "project-authored scoped abstraction from ISO/IEC 9798-3:2019",
        "upstream_model_reused": False, "source_code_license": "project repository license",
        "materializer_path": "tools/generation/materialize_signed_one_pass_v3.py",
        "materializer_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "claim_boundary": "Proofs apply only to this model and threat model; exact standard-text mapping awaits licensed independent review.",
    })
    (FAMILY / "UPSTREAM_LICENSE.txt").write_text("No third-party model code is copied. Normative standard metadata is cited only.\n", encoding="utf-8", newline="\n")
    print(json.dumps({"family_id": FAMILY_ID, "repair_replay_passed": replay_repair == CORRECT and binding_repair == CORRECT}, sort_keys=True))


if __name__ == "__main__":
    main()
