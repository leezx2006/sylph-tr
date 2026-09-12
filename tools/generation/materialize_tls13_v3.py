"""Materialize a scoped TLS 1.3 certificate-handshake model and mutations."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.verification.repair_patch import PATCH_SCHEMA, replay_exact_replacements, text_sha256  # noqa: E402

FAMILY_ID = "tls13-certificate-handshake"
FAMILY = ROOT / "knowledge_base" / "verified_sketches-v2" / "families" / FAMILY_ID

CORRECT = r'''theory TLS13_Certificate_Handshake_Scoped
begin

builtins: signing, diffie-hellman, hashing

restriction Equality:
  "All x y #i. Eq(x,y) @i ==> x = y"

rule Register_Server_Certificate:
  [ Fr(~skS) ]
  --> [ !ServerKey($S, ~skS), !TrustedServer($S, pk(~skS)), Out(pk(~skS)) ]

rule Client_Hello:
  [ Fr(~x), Fr(~nc) ]
  --[ ClientHelloSent($C, $S, 'g'^~x, ~nc) ]->
  [ ClientState($C, $S, ~x, ~nc), Out(<$C, $S, 'g'^~x, ~nc>) ]

rule Server_Certificate_Flight:
  let Y = 'g'^~y
      transcript = <'tls13-1rtt', C, S, X, Y, nc, ~ns>
      key = h(<X^~y, transcript>)
      certificate_verify = sign(<'TLS 1.3, server CertificateVerify', transcript>, skS)
      server_finished = h(<key, 'server-finished', transcript>)
  in
  [ In(<C, S, X, nc>), !ServerKey(S, skS), Fr(~y), Fr(~ns) ]
  --[ RunningServer(S, C, key, transcript) ]->
  [ ServerState(S, C, ~y, X, transcript, key),
    Out(<S, C, Y, ~ns, pk(skS), certificate_verify, server_finished>) ]

rule Client_Verify_And_Finish:
  let transcript = <'tls13-1rtt', C, S, 'g'^~x, Y, ~nc, ns>
      key = h(<Y^~x, transcript>)
      signed_content = <'TLS 1.3, server CertificateVerify', transcript>
      expected_finished = h(<key, 'server-finished', transcript>)
      client_finished = h(<key, 'client-finished', transcript>)
  in
  [ ClientState(C, S, ~x, ~nc),
    In(<S, C, Y, ns, pkS, certificate_verify, server_finished>),
    !TrustedServer(S, pkS) ]
  --[ Eq(verify(certificate_verify, signed_content, pkS), true),
      Eq(server_finished, expected_finished),
      RunningClient(C, S, key, transcript), CommitClient(C, S, key, transcript), Secret(key) ]->
  [ Out(client_finished) ]

rule Server_Verify_Client_Finished:
  let expected_finished = h(<key, 'client-finished', transcript>)
  in
  [ ServerState(S, C, y, X, transcript, key), In(client_finished) ]
  --[ Eq(client_finished, expected_finished), CommitServer(S, C, key, transcript) ]->
  [ ]

lemma executability:
  exists-trace
  "Ex C S key transcript #i #j.
     CommitClient(C, S, key, transcript) @i & CommitServer(S, C, key, transcript) @j"

lemma server_authentication:
  "All C S key transcript #i. CommitClient(C, S, key, transcript) @i
   ==> (Ex #j. RunningServer(S, C, key, transcript) @j & #j < #i)"

lemma handshake_key_secrecy:
  "All key #i. Secret(key) @i ==> not (Ex #j. K(key) @j)"

end
'''


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(value, str):
        path.write_text(value, encoding="utf-8", newline="\n")
    else:
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def _contract(variant: str, mutation_id: str | None) -> dict[str, Any]:
    return {"schema_version": "sylph-tr.protocol-semantic-contract/1.0", "family_id": FAMILY_ID,
            "variant": variant, "mutation_id": mutation_id, "roles": ["client", "certificate-authenticated-server"],
            "state_lifecycle": ["client-hello", "server-certificate-flight", "client-finished", "server-confirmation"],
            "cryptographic_abstraction": ["symbolic ephemeral Diffie-Hellman", "certificate signature", "transcript-bound Finished hashes"],
            "claim_boundary": "Covers a scoped full 1-RTT server-certificate handshake only; not full RFC or implementation equivalence."}


def _variant(path: Path, model: str, variant: str, mutation_id: str | None) -> None:
    _write(path / "model.spthy", model)
    _write(path / "protocol-ir.json", _contract(variant, mutation_id))


def _mutate(source: str, before: str, after: str) -> str:
    if source.count(before) != 1:
        raise ValueError(f"expected one site, found {source.count(before)}")
    return source.replace(before, after)


def _repair(mutant: str, mutation_id: str, typed_path: list[Any], operations: list[dict[str, Any]]) -> tuple[dict[str, Any], str, dict[str, Any]]:
    patch = {"schema_version": PATCH_SCHEMA, "patch_id": f"repair-{mutation_id}", "repairs_mutation_id": mutation_id,
             "construction_source": "mutant/model.spthy", "reference_correct_model_used_as_input": False,
             "mutant_model_sha256": text_sha256(mutant), "repair_model_sha256": text_sha256(CORRECT),
             "typed_path": typed_path, "operations": operations}
    repaired, evidence = replay_exact_replacements(mutant, patch)
    return patch, repaired, evidence


def main() -> None:
    trust_before = "    !TrustedServer(S, pkS) ]"
    trust_after = "    In(pkS) ] // MUTATION: attacker-selected certificate key"
    trust_mutant = _mutate(CORRECT, trust_before, trust_after)
    trust_ops = [{"operation": "replace_exact", "before": trust_after, "after": trust_before, "expected_occurrences": 1}]
    trust_patch, trust_repair, trust_evidence = _repair(trust_mutant, "untrusted-server-certificate-key", ["rules", "Client_Verify_And_Finish", "premises", "server_certificate_trust"], trust_ops)

    leak_before = "    Out(<S, C, Y, ~ns, pk(skS), certificate_verify, server_finished>) ]"
    leak_after = "    Out(<S, C, Y, ~ns, pk(skS), certificate_verify, server_finished>), Out(key) ] // MUTATION: handshake key exposed"
    leak_mutant = _mutate(CORRECT, leak_before, leak_after)
    leak_ops = [{"operation": "replace_exact", "before": leak_after, "after": leak_before, "expected_occurrences": 1}]
    leak_patch, leak_repair, leak_evidence = _repair(leak_mutant, "handshake-key-exposure", ["rules", "Server_Certificate_Flight", "conclusions", "handshake_key"], leak_ops)

    _variant(FAMILY / "correct", CORRECT, "correct", None)
    _variant(FAMILY / "mutant", trust_mutant, "mutant", "untrusted-server-certificate-key")
    _variant(FAMILY / "repair", trust_repair, "repair", "untrusted-server-certificate-key")
    _variant(FAMILY / "mutants" / "handshake-key-exposure", leak_mutant, "mutant", "handshake-key-exposure")
    _variant(FAMILY / "repairs" / "handshake-key-exposure", leak_repair, "repair", "handshake-key-exposure")
    primary = {"schema_version": "sylph-tr.typed-mutation/3.0", "mutation_id": "untrusted-server-certificate-key", "classification": "injected_benchmark_fault", "fault_class": "certificate_trust_binding_missing", "single_semantic_fault": True, "typed_path": trust_patch["typed_path"], "target_lemmas": ["server_authentication", "handshake_key_secrecy"], "expected_properties": {"executability": "verified", "server_authentication": "falsified", "handshake_key_secrecy": "falsified"}}
    secondary = {"schema_version": "sylph-tr.typed-mutation/3.0", "mutation_id": "handshake-key-exposure", "classification": "injected_benchmark_fault", "fault_class": "session_key_exposure", "single_semantic_fault": True, "typed_path": leak_patch["typed_path"], "target_lemmas": ["handshake_key_secrecy"], "expected_properties": {"executability": "verified", "server_authentication": "verified", "handshake_key_secrecy": "falsified"}}
    _write(FAMILY / "mutant" / "mutation.json", primary)
    _write(FAMILY / "repair" / "patch.json", trust_patch); _write(FAMILY / "repair" / "repair-replay-evidence.json", trust_evidence)
    _write(FAMILY / "mutants" / "handshake-key-exposure" / "mutation.json", secondary)
    _write(FAMILY / "repairs" / "handshake-key-exposure" / "patch.json", leak_patch); _write(FAMILY / "repairs" / "handshake-key-exposure" / "repair-replay-evidence.json", leak_evidence)
    _write(FAMILY / "mutation-suite.json", {"schema_version": "sylph-tr.mutation-suite/1.0", "family_id": FAMILY_ID, "minimum_distinct_fault_classes": 2, "mutations": [{"mutation_id": "untrusted-server-certificate-key", "mutant_path": "mutant", "repair_path": "repair", "fault_class": "certificate_trust_binding_missing"}, {"mutation_id": "handshake-key-exposure", "mutant_path": "mutants/handshake-key-exposure", "repair_path": "repairs/handshake-key-exposure", "fault_class": "session_key_exposure"}]})
    _write(FAMILY / "requirement-ast.json", {"schema_version": "sylph-tr.requirement-ast/3.0", "family_id": FAMILY_ID, "requirements": [{"requirement_id": "tls13-flow", "kind": "message_flow", "statement": "A full 1-RTT certificate handshake reaches both Finished checks.", "sources": ["rfc8446-4.1"]}, {"requirement_id": "tls13-server-auth", "kind": "authentication", "statement": "The client verifies CertificateVerify under the configured server certificate key over the transcript.", "sources": ["rfc8446-4.4.3"]}, {"requirement_id": "tls13-finished", "kind": "key_confirmation", "statement": "Both Finished values bind the transcript and derived handshake key.", "sources": ["rfc8446-4.4.4"]}, {"requirement_id": "tls13-key-secrecy", "kind": "secrecy", "statement": "The symbolic handshake key is not attacker-known in the uncompromised scoped model.", "sources": ["rfc8446-7.1"]}]})
    _write(FAMILY / "threat-model.json", {"schema_version": "sylph-tr.threat-model/3.0", "family_id": FAMILY_ID, "network": "Dolev-Yao", "compromise": ["No endpoint key compromise in the certified core."], "public_values": ["certificate public key", "ephemeral DH shares", "nonces", "handshake messages"], "excluded": ["0-RTT", "PSK", "HelloRetryRequest", "X.509 parsing and path validation", "algorithm negotiation and downgrade", "record-layer implementation"]})
    _write(FAMILY / "property-ast.json", {"schema_version": "sylph-tr.property-ast/3.0", "family_id": FAMILY_ID, "compiler_mode": "link_to_explicit_reviewed_lemmas_no_formula_synthesis", "properties": [{"property_id": "tls13-exec", "kind": "exists_trace", "tamarin_lemma": "executability", "expected_correct": "verified", "expected_mutant": "verified", "expected_repair": "verified"}, {"property_id": "tls13-server-auth", "kind": "authentication", "tamarin_lemma": "server_authentication", "target": True, "expected_correct": "verified", "expected_mutant": "falsified", "expected_repair": "verified"}, {"property_id": "tls13-key-secrecy", "kind": "secrecy", "tamarin_lemma": "handshake_key_secrecy", "expected_correct": "verified", "expected_mutant": "falsified", "expected_repair": "verified"}]})
    _write(FAMILY / "literature-mapping.json", {"family_id": FAMILY_ID, "normative_sources": [{"source_id": "rfc8446", "title": "The Transport Layer Security (TLS) Protocol Version 1.3", "url": "https://www.rfc-editor.org/rfc/rfc8446", "exact_sections": ["4.1", "4.4.3", "4.4.4", "7.1"], "evidence_status": "primary_normative_source_mapped"}, {"source_id": "rfc8448", "title": "Example Handshake Traces for TLS 1.3", "url": "https://www.rfc-editor.org/rfc/rfc8448", "exact_section": "Section 3", "evidence_status": "primary_trace_source_identified"}], "formal_analysis_sources": [], "claim_mapping": [{"requirement_id": "tls13-flow", "ir_rules": ["Client_Hello", "Server_Certificate_Flight", "Client_Verify_And_Finish", "Server_Verify_Client_Finished"], "property_id": "tls13-exec", "tamarin_lemma": "executability"}, {"requirement_id": "tls13-server-auth", "ir_fields": ["transcript", "certificate_verify", "pkS"], "events": ["RunningServer", "CommitClient"], "property_id": "tls13-server-auth", "tamarin_lemma": "server_authentication"}, {"requirement_id": "tls13-finished", "ir_fields": ["server_finished", "client_finished"], "status": "modeled_for_executability_not_claimed_as_client_identity_authentication"}, {"requirement_id": "tls13-key-secrecy", "events": ["Secret"], "property_id": "tls13-key-secrecy", "tamarin_lemma": "handshake_key_secrecy"}], "modeling_abstractions": ["single fixed ciphersuite", "perfect signatures/hash/DH", "certificate trust as a preconfigured public-key relation", "no record layer", "server-only TLS does not authenticate a client identity"], "unsupported_claims": ["full RFC 8446 conformance", "X.509 or implementation correctness", "client identity authentication", "0-RTT security", "computational security"], "independent_expert_review": False})
    _write(FAMILY / "provenance.json", {"family_id": FAMILY_ID, "model_origin": "project-authored scoped abstraction from RFC 8446", "upstream_model_reused": False, "source_code_license": "project repository license", "materializer_path": "tools/generation/materialize_tls13_v3.py", "materializer_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), "claim_boundary": "Proofs bind this scoped model and threat model only."})
    _write(FAMILY / "UPSTREAM_LICENSE.txt", "No third-party model code is copied. RFC metadata and protocol semantics are cited.\n")
    print(json.dumps({"family_id": FAMILY_ID, "repair_replay_passed": trust_repair == CORRECT and leak_repair == CORRECT}, sort_keys=True))


if __name__ == "__main__": main()
