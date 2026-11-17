# Verified Sketch Library: 15-Family Certification Freeze

Date: 2026-08-30

## Outcome

The verified sketch library contains 24 candidate families, of which 15 are
`certified_pair` entries eligible for the public LLM catalog. The repository
audit reports 15 valid certificates, 15 catalog entries, and zero governance
violations.

This milestone adds three structurally different certified families:

| Family | Certified core | Correct properties | Mutations | Rule seals | Certificate SHA-256 |
|---|---|---|---:|---:|---|
| `5g-aka` | UE / serving network / home network, SN-name binding and linear sequence state | executability, serving-network binding, injective UE freshness, anchor-key secrecy | SNID omitted from AUTN; one-shot cached-vector replay | 21 | `5690653aa56a05fa1fff227a4fe390ab0543fa22503ddabbc8f2f80ae8f4c786` |
| `wpa3-sae` | password-bound DH commit/confirm core | executability, bilateral agreement, SAE-key secrecy | initiator confirm bypass; session-key disclosure | 25 | `934d71fd9dbb291ece22393a3fc77963089f3cbb5be4687b9231ad3ad9063d03` |
| `bluetooth-secure-connections-passkey` | public-key exchange, passkey commitment/reveal and DHKey check | executability, passkey agreement, responder key confirmation, link-key secrecy | commitment bypass; link-key disclosure | 35 | `535a7c23aaaac692f9ce37043b5f687e59f05c033e697e29daf852b5754f257f` |

## Acceptance gates applied

Every new family passed the same v3 certification workflow:

1. typed protocol contract and frozen Property AST;
2. conservative derivability and Tamarin well-formedness checks;
3. per-rule Rule Seal validation;
4. real Tamarin proof of the correct model;
5. two typed, distinct mutations with the expected target attack;
6. preservation of the mutations' non-target properties;
7. deterministic local repair replay without using the correct model as repair input;
8. full repaired-model property regression and semantic-preservation report;
9. tool, source, model, report, and benchmark-isolation hash binding;
10. Ed25519 certificate signing and public-catalog fail-closed audit.

Pinned tools were Tamarin Prover 1.12.0 and Maude 3.2.1. The audit binds the
Tamarin binary hash `9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9`
and Maude binary hash
`9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698`.

## Regression evidence

- `python tools/generation/audit_verified_sketches_v2.py`: passed; 24
  candidates, 15 valid certificates, 15 catalog entries, 0 violations.
- Focused canonical-pipeline, library, certificate, repair, constraint, and
  security tests: 44 passed.
- All three correct models returned `verified` for every declared lemma.
- Each of the six mutants returned a Tamarin attack for its target property;
  non-target properties matched the frozen expected vector.
- All six repairs reproduced the correct model through declared exact IR/model
  edits and passed the complete property regression.

## Scope and non-claims

Certification applies only to the exact symbolic models, threat models, and
property lemmas bound by each certificate. It does not establish computational
security, implementation security, or full conformance to a complete standard.

- The 5G-AKA entry is a scoped SN-name-binding and sequence-state abstraction;
  it does not model all 3GPP signalling, privacy, resynchronization, or compromise
  combinations.
- The WPA3-SAE entry models the password-bound DH and key-confirmation core; it
  excludes hunting-and-pecking, anti-clogging, group-validation details, and
  Dragonfly implementation side channels.
- The Bluetooth entry uses one symbolic commitment to abstract the repeated
  passkey-bit rounds. The previous large upstream-normalized Tamarin artifact is
  retained under `upstream-normalized/`; no trace equivalence between that model,
  the full Bluetooth specification, and the certified scoped core is claimed.
- Literature-to-Requirement-AST mappings remain expert-reviewable evidence, not
  an automatic proof of natural-language specification fidelity.
- Independent expert review has not yet been recorded.

## Reproduction

```powershell
python tools/generation/materialize_5g_aka_v3.py
python tools/generation/materialize_wpa3_sae_v3.py
python tools/generation/materialize_bluetooth_sc_passkey_v3.py

python tools/generation/certify_verified_sketches_v3.py --families 5g-aka wpa3-sae bluetooth-secure-connections-passkey --static-timeout 180 --seal-timeout 240 --proof-timeout 1200
python tools/generation/audit_verified_sketches_v2.py

python -m pytest -q tests/test_verified_sketches_v2.py tests/test_verified_sketches_v3.py tests/test_protocol_sketch_library.py tests/test_protocol_sketch.py tests/test_repair_patch.py tests/test_repair_assurance.py tests/test_canonical_pipeline.py tests/test_constraint_gates.py tests/test_security_pipeline.py
```

## Freeze status

The artifact-level catalog and certificates are frozen by hashes and signatures.
The Git working tree is not clean because it contains extensive pre-existing
project work. No commit was created automatically, so a clean Git release tag
and a full 15-family experiment rerun remain separate release actions.
