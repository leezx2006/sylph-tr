# Semantic Protocol Sketch Library v3.1

This directory upgrades every one of the 15 signed v2 certified protocol families into a compositional semantic-decision profile.

## Current machine-audited scope

- 15 signed protocol families, exactly matching the v2 public LLM catalog;
- 46 typed semantic decisions, with at least three decisions per family;
- 23 evidence-backed single-fault diagnostic profiles;
- 23 deterministic, hash-bound local repair patches replayed from reviewed mutants;
- 15 leave-one-family-out blind tasks and five protocol-family folds;
- Requirement AST, threat model, Property AST, correct model, correct IR, and signed-certificate bindings.

`catalog.json` is generated from the curated `profiles.json` plus signed v2 evidence. `blind-splits.json` is safe benchmark split metadata. `blind-oracle.json`, `diagnostic_profiles`, mutant/repair models, attack traces, and repair patches are host-only and must never enter an LLM prompt.

The LLM-facing response schema contains only the protocol ID, artifact ID, intent, `semantic_choices`, and a proposal-only operator. Message fields, authenticated bindings, transcript, lifecycle, compromise policy, properties, rules, and Tamarin source are host-owned and deterministically filled after the selection passes validation.

## Rebuild and audit

```powershell
python tools/generation/materialize_semantic_v3_repair_patches.py
python tools/generation/build_semantic_sketch_v3_catalog.py
python tools/generation/build_semantic_v3_blind_splits.py
python tools/generation/audit_semantic_sketches_v3.py
python tools/generation/sign_semantic_v3_migration.py
```

The audit checks signed-family coverage, evidence hashes, deterministic elaboration, normal-mode rejection of attack decisions, isolated benchmark admission, exact repair replay, and blind-family isolation. The final signing step binds the catalog, audit, split manifests, repair patch set, compiler, and audit implementation to the existing trusted v2 Ed25519 release key. Any later change fails closed until audit and signing are repeated.

## Claim boundary

The v3 audit does not grant fresh proof authority to a generated instance. A v3 template is design evidence bound to a signed, reviewed symbolic family. Every generated `.spthy` instance must still pass fresh Rule Seal, Tamarin well-formedness, executability, security goals, and independent semantic fidelity before the canonical security endpoint accepts it.

Seven families currently expose one evidence-backed attack pair; their other semantic decisions are online fail-closed constraints rather than additional machine-checked attack models. `AUDIT.json` lists this distinction explicitly.
