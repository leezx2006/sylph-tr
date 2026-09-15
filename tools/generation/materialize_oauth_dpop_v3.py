"""Materialize a literature-mapped OAuth DPoP abstraction with two mutations.

The model deliberately covers only proof-of-possession request validation with
an authorization-server nonce.  It is not a model of OAuth authorization,
JOSE parsing, HTTP canonicalization, or a concrete implementation.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.verification.repair_patch import (  # noqa: E402
    PATCH_SCHEMA,
    replay_exact_replacements,
    text_sha256,
)


FAMILY_ID = "oauth-dpop-resource-access"
FAMILY = ROOT / "knowledge_base" / "verified_sketches-v2" / "families" / FAMILY_ID


CORRECT = r'''theory OAuth_DPoP_Nonce_Binding
begin

builtins: signing

restriction Equality:
  "All x y #i. Eq(x,y) @i ==> x = y"

rule Register_Client:
  [ Fr(~sk) ]
  --[ ClientRegistered($C, pk(~sk)) ]->
  [ !ClientKey($C, ~sk), !RegisteredKey($C, pk(~sk)), Out(pk(~sk)) ]

rule Issue_Bound_Token:
  [ !RegisteredKey(C, pkC), Fr(~tok) ]
  --[ TokenIssued(C, ~tok, pkC) ]->
  [ !BoundToken(~tok, C, pkC), Out(~tok) ]

rule Resource_Server_Challenge:
  [ In(tok), !BoundToken(tok, C, pkC), Fr(~nonce) ]
  --[ ChallengeIssued(tok, ~nonce) ]->
  [ Challenge(tok, ~nonce), Out(<tok, ~nonce>) ]

rule Client_Create_Proof:
  let payload = <'dpop-proof', tok, nonce, method, uri, ~jti>
  in
  [ !ClientKey(C, sk), !BoundToken(tok, C, pk(sk)),
    In(<tok, nonce, method, uri>), Fr(~jti) ]
  --[ Running(C, tok, nonce, method, uri, ~jti) ]->
  [ Out(<tok, nonce, method, uri, ~jti, sign(payload, sk)>) ]

rule Resource_Server_Accept:
  let payload = <'dpop-proof', tok, nonce, method, uri, jti>
  in
  [ In(<tok, nonce, method, uri, jti, proof>),
    !BoundToken(tok, C, pkC), Challenge(tok, nonce) ]
  --[ Eq(verify(proof, payload, pkC), true),
      Commit(C, tok, nonce, method, uri, jti) ]->
  [ ]

lemma executability:
  exists-trace
  "Ex C tok nonce method uri jti #i.
     Commit(C, tok, nonce, method, uri, jti) @i"

lemma request_binding:
  "All C tok nonce method uri jti #i.
     Commit(C, tok, nonce, method, uri, jti) @i
     ==> (Ex #j. Running(C, tok, nonce, method, uri, jti) @j & #j < #i)"

lemma injective_proof_acceptance:
  "All C tok nonce method uri jti #i.
     Commit(C, tok, nonce, method, uri, jti) @i
     ==> (Ex #j. Running(C, tok, nonce, method, uri, jti) @j & #j < #i
          & (All #i2. Commit(C, tok, nonce, method, uri, jti) @i2 ==> #i2 = #i))"

end
'''


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _write_model(path: Path, source: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8", newline="\n")


def _replace_once(source: str, before: str, after: str) -> str:
    if source.count(before) != 1:
        raise ValueError(f"expected one occurrence, found {source.count(before)}")
    return source.replace(before, after)


def _contract(variant: str, mutation_id: str | None) -> dict[str, Any]:
    return {
        "schema_version": "sylph-tr.protocol-semantic-contract/1.0",
        "family_id": FAMILY_ID,
        "variant": variant,
        "mutation_id": mutation_id,
        "roles": ["client", "authorization-server", "resource-server"],
        "state_lifecycle": ["client-key-registration", "token-binding", "single-use-server-nonce", "request-acceptance"],
        "cryptographic_abstraction": ["symbolic digital signatures", "public-key token binding"],
        "claim_boundary": (
            "Models RFC 9449 proof validation with an authorization-server nonce, "
            "request method/URI binding, and replay rejection. It omits OAuth grants, "
            "JOSE parsing, clocks, URI normalization, and implementation behavior."
        ),
    }


def _variant(path: Path, source: str, variant: str, mutation_id: str | None) -> None:
    _write_model(path / "model.spthy", source)
    _write_json(path / "protocol-ir.json", _contract(variant, mutation_id))


def _patch(
    mutant: str,
    repair: str,
    *,
    mutation_id: str,
    operations: list[dict[str, Any]],
    typed_path: list[Any],
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    doc = {
        "schema_version": PATCH_SCHEMA,
        "patch_id": f"repair-{mutation_id}",
        "repairs_mutation_id": mutation_id,
        "construction_source": "mutant/model.spthy",
        "reference_correct_model_used_as_input": False,
        "mutant_model_sha256": text_sha256(mutant),
        "repair_model_sha256": text_sha256(repair),
        "typed_path": typed_path,
        "operations": operations,
    }
    replayed, evidence = replay_exact_replacements(mutant, doc)
    return doc, replayed, evidence


def main() -> None:
    replay_before = "  [ Challenge(tok, ~nonce), Out(<tok, ~nonce>) ]"
    replay_after = "  [ !Challenge(tok, ~nonce), Out(<tok, ~nonce>) ]"
    consume_before = "    !BoundToken(tok, C, pkC), Challenge(tok, nonce) ]"
    consume_after = "    !BoundToken(tok, C, pkC), !Challenge(tok, nonce) ]"
    replay_mutant = _replace_once(CORRECT, replay_before, replay_after)
    replay_mutant = _replace_once(replay_mutant, consume_before, consume_after)
    replay_ops = [
        {"operation": "replace_exact", "before": replay_after, "after": replay_before, "expected_occurrences": 1},
        {"operation": "replace_exact", "before": consume_after, "after": consume_before, "expected_occurrences": 1},
    ]
    replay_patch, replay_repair, replay_evidence = _patch(
        replay_mutant,
        CORRECT,
        mutation_id="server-nonce-reuse",
        operations=replay_ops,
        typed_path=["state_facts", "Challenge", "multiplicity"],
    )

    bind_before_1 = "  let payload = <'dpop-proof', tok, nonce, method, uri, ~jti>"
    bind_after_1 = "  let payload = <'dpop-proof', tok, nonce, ~jti>"
    bind_before_2 = "  let payload = <'dpop-proof', tok, nonce, method, uri, jti>"
    bind_after_2 = "  let payload = <'dpop-proof', tok, nonce, jti>"
    binding_mutant = _replace_once(CORRECT, bind_before_1, bind_after_1)
    binding_mutant = _replace_once(binding_mutant, bind_before_2, bind_after_2)
    binding_ops = [
        {"operation": "replace_exact", "before": bind_after_1, "after": bind_before_1, "expected_occurrences": 1},
        {"operation": "replace_exact", "before": bind_after_2, "after": bind_before_2, "expected_occurrences": 1},
    ]
    binding_patch, binding_repair, binding_evidence = _patch(
        binding_mutant,
        CORRECT,
        mutation_id="request-target-unbound",
        operations=binding_ops,
        typed_path=["messages", "DPoPProof", "signed_payload", "request_target"],
    )

    _variant(FAMILY / "correct", CORRECT, "correct", None)
    _variant(FAMILY / "mutant", replay_mutant, "mutant", "server-nonce-reuse")
    _variant(FAMILY / "repair", replay_repair, "repair", "server-nonce-reuse")
    _variant(FAMILY / "mutants" / "request-target-unbound", binding_mutant, "mutant", "request-target-unbound")
    _variant(FAMILY / "repairs" / "request-target-unbound", binding_repair, "repair", "request-target-unbound")

    primary_mutation = {
        "schema_version": "sylph-tr.typed-mutation/3.0",
        "mutation_id": "server-nonce-reuse",
        "classification": "injected_benchmark_fault",
        "fault_class": "replay_state_lifecycle_error",
        "single_semantic_fault": True,
        "typed_path": replay_patch["typed_path"],
        "target_lemmas": ["injective_proof_acceptance"],
        "expected_properties": {
            "executability": "verified",
            "request_binding": "verified",
            "injective_proof_acceptance": "falsified",
        },
    }
    secondary_mutation = {
        "schema_version": "sylph-tr.typed-mutation/3.0",
        "mutation_id": "request-target-unbound",
        "classification": "injected_benchmark_fault",
        "fault_class": "request_context_binding_missing",
        "single_semantic_fault": True,
        "typed_path": binding_patch["typed_path"],
        "target_lemmas": ["request_binding", "injective_proof_acceptance"],
        "expected_properties": {
            "executability": "verified",
            "request_binding": "falsified",
            "injective_proof_acceptance": "falsified",
        },
    }
    _write_json(FAMILY / "mutant" / "mutation.json", primary_mutation)
    _write_json(FAMILY / "repair" / "patch.json", replay_patch)
    _write_json(FAMILY / "repair" / "repair-replay-evidence.json", replay_evidence)
    _write_json(FAMILY / "mutants" / "request-target-unbound" / "mutation.json", secondary_mutation)
    _write_json(FAMILY / "repairs" / "request-target-unbound" / "patch.json", binding_patch)
    _write_json(FAMILY / "repairs" / "request-target-unbound" / "repair-replay-evidence.json", binding_evidence)

    _write_json(
        FAMILY / "mutation-suite.json",
        {
            "schema_version": "sylph-tr.mutation-suite/1.0",
            "family_id": FAMILY_ID,
            "minimum_distinct_fault_classes": 2,
            "mutations": [
                {"mutation_id": "server-nonce-reuse", "mutant_path": "mutant", "repair_path": "repair", "fault_class": "replay_state_lifecycle_error"},
                {"mutation_id": "request-target-unbound", "mutant_path": "mutants/request-target-unbound", "repair_path": "repairs/request-target-unbound", "fault_class": "request_context_binding_missing"},
            ],
        },
    )
    _write_json(
        FAMILY / "requirement-ast.json",
        {
            "schema_version": "sylph-tr.requirement-ast/3.0",
            "family_id": FAMILY_ID,
            "requirements": [
                {"requirement_id": "dpop-possession", "kind": "authentication", "statement": "A protected-resource request is accepted only after verification under the key bound to the access token.", "sources": ["rfc9449-4.3", "rfc9449-7"]},
                {"requirement_id": "dpop-target-binding", "kind": "context_binding", "statement": "The signed proof binds the HTTP method and target URI accepted by the resource server.", "sources": ["rfc9449-4.2", "rfc9449-4.3"]},
                {"requirement_id": "dpop-replay", "kind": "freshness", "statement": "A server nonce is single-use in this abstraction, preventing the same proof from being accepted twice.", "sources": ["rfc9449-8", "rfc9449-11.1"]},
            ],
        },
    )
    _write_json(
        FAMILY / "threat-model.json",
        {
            "schema_version": "sylph-tr.threat-model/3.0",
            "family_id": FAMILY_ID,
            "network": "Dolev-Yao",
            "compromise": ["No client signing-key compromise is modeled in the certified core."],
            "public_values": ["bound access token", "client public key", "server nonce", "HTTP method", "HTTP URI"],
            "excluded": ["JOSE parser confusion", "clock skew", "URI normalization disagreement", "authorization-code flow", "implementation side channels"],
        },
    )
    _write_json(
        FAMILY / "property-ast.json",
        {
            "schema_version": "sylph-tr.property-ast/3.0",
            "family_id": FAMILY_ID,
            "compiler_mode": "link_to_explicit_reviewed_lemmas_no_formula_synthesis",
            "properties": [
                {"property_id": "dpop-executability", "kind": "exists_trace", "tamarin_lemma": "executability", "expected_correct": "verified", "expected_mutant": "verified", "expected_repair": "verified"},
                {"property_id": "dpop-request-binding", "kind": "authentication", "tamarin_lemma": "request_binding", "target": True, "expected_correct": "verified", "expected_mutant": "verified", "expected_repair": "verified"},
                {"property_id": "dpop-injective-acceptance", "kind": "injective_authentication", "tamarin_lemma": "injective_proof_acceptance", "expected_correct": "verified", "expected_mutant": "falsified", "expected_repair": "verified"},
            ],
        },
    )
    _write_json(
        FAMILY / "literature-mapping.json",
        {
            "family_id": FAMILY_ID,
            "normative_sources": [{"source_id": "rfc9449", "title": "OAuth 2.0 Demonstrating Proof of Possession (DPoP)", "url": "https://www.rfc-editor.org/rfc/rfc9449", "exact_sections": ["4.2", "4.3", "7", "8", "11.1"], "evidence_status": "primary_normative_source_mapped"}],
            "formal_analysis_sources": [],
            "claim_mapping": [
                {"requirement_id": "dpop-possession", "ir_rules": ["Resource_Server_Accept"], "events": ["Running", "Commit"], "property_id": "dpop-request-binding", "tamarin_lemma": "request_binding"},
                {"requirement_id": "dpop-target-binding", "ir_fields": ["method", "uri"], "events": ["Running", "Commit"], "property_id": "dpop-request-binding", "tamarin_lemma": "request_binding"},
                {"requirement_id": "dpop-replay", "ir_facts": ["Challenge"], "property_id": "dpop-injective-acceptance", "tamarin_lemma": "injective_proof_acceptance"},
            ],
            "modeling_abstractions": ["JWT/JWS represented by perfect symbolic signatures", "authorization-server nonce made mandatory and single-use", "token issuance and HTTP transport abstracted"],
            "unsupported_claims": ["full RFC 9449 conformance", "OAuth authorization correctness", "JOSE or HTTP implementation security", "computational security"],
            "independent_expert_review": False,
        },
    )
    _write_json(
        FAMILY / "provenance.json",
        {
            "family_id": FAMILY_ID,
            "model_origin": "project-authored bounded symbolic abstraction from RFC 9449",
            "upstream_model_reused": False,
            "source_code_license": "project repository license",
            "materializer_path": "tools/generation/materialize_oauth_dpop_v3.py",
            "materializer_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "claim_boundary": "The proof binds only this generated Tamarin model and declared threat model; no equivalence to the full RFC is claimed.",
        },
    )
    (FAMILY / "UPSTREAM_LICENSE.txt").write_text(
        "No third-party model code is copied. Normative text is cited, not redistributed.\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps({"family_id": FAMILY_ID, "repair_replay_passed": replay_repair == CORRECT and binding_repair == CORRECT}, sort_keys=True))


if __name__ == "__main__":
    main()
