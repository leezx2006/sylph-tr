# Paper A machine-checked proof artifact

Version: `0.1.0`
Artifact date: `2026-08-23`
Proof assistant: Lean `4.33.0` (`d8b18978322de05a8f3dba51ef03cf5461676c17`)
Runtime dependencies: Lean distribution only; no Mathlib and no network dependency

## Purpose

This package substantiates the mathematical claims of Paper A,
*Candidate-Independent Certification of Correlated Model--Property Drift in
Generated Protocol Specifications*.  It is organized for paper review and
artifact evaluation: each paper-level claim has a precise statement, explicit
assumptions, a Lean theorem name, a source location, a machine-check result,
and a boundary describing what the result does not establish.

The formal contribution is deliberately contract-relative.  It does not claim
that an arbitrary natural-language requirement has been completely translated
to a contract, that unrestricted Tamarin has been formalized in Lean, or that a
symbolic protocol model refines a deployed implementation.

## One-command evaluation

From the repository root:

```text
python formal/semantic_adequacy/artifact/scripts/verify_artifact.py --mode smoke
```

The smoke test performs an incremental build, then checks the pinned Lean
version, source integrity, absence of proof placeholders and custom axioms, all
87 audited results, the declared axiom-dependency classes, and consistency of
`proof-manifest.json`.  The incremental build also makes the command work from
a freshly extracted archive with no pre-existing `_build` cache.

For a clean rebuild:

```text
python formal/semantic_adequacy/artifact/scripts/verify_artifact.py --mode full
```

The full mode deletes only Lean's generated `_build` directory through
`lake clean`, rebuilds all 16 configured targets, reruns the axiom audit, and
writes a JSON verification record.  Typical runtime on the development machine
is under one minute; reviewers should allow five minutes on a clean VM.

When evaluating inside the full Sylph-TR repository, the deterministic
engineering refinements can also be checked:

```text
python formal/semantic_adequacy/artifact/scripts/verify_artifact.py --mode full --repository-tests
```

The real-Tamarin integration test is intentionally opt-in because it requires
the separately configured local Tamarin VM:

```text
python formal/semantic_adequacy/artifact/scripts/verify_artifact.py --mode full --repository-tests --real-tamarin
```

## Reading order

1. `MATHEMATICAL_APPENDIX.md`: definitions, T1--T9 statements, proof
   arguments, Lean mappings, and failure boundaries.
2. `CLAIM_EVIDENCE_MATRIX.csv`: one-row-per-claim audit ledger.
3. `TRUSTED_COMPUTING_BASE.md`: Lean principles, external assumptions, and
   explicit non-claims.
4. `ARTIFACT_EVALUATION.md`: smoke/full evaluation protocol and expected output.
5. `../proof-manifest.json`: machine-readable theorem-to-obligation map.
6. `../SemanticAdequacyAudit.lean`: kernel dependency audit for every reported
   result.

## Proof architecture

```mermaid
flowchart LR
  SA[SemanticAdequacy\nT1, T2, drift witness, hash, vacuity]
  CS[ContractSemantics\nT3, T5]
  TC[TamarinCore\nstep semantics]
  WR[WitnessReplay\nT6]
  BB[BindingBridge\npayload path]
  SS[SemanticSlots\nT7 four slots + Fr origin]
  RN[Renaming\nT4]
  BU[BoundedUniversal\nfinite completeness]
  CC[CertificateSoundness\nconditional T8]
  CBC[CompleteCertificate\nclosed bounded T8]
  DR[covered drift rejection\nT9]

  TC --> WR --> BB --> SS
  BB --> RN
  WR --> BU --> CBC
  CS --> CC
  BB --> CC
  CC --> CBC
  SA --> DR
```

## Result classes

- `PROVED-LEAN`: proved for the stated abstract definitions.
- `PROVED-LEAN-BOUNDED`: unconditional only for the declared finite reference
  semantics, witness alphabet, and bound.
- `CONDITIONAL-PROVED-LEAN`: Lean proves the implication, but an explicit
  premise represents an external verifier result or semantic bridge.
- `TEST-SUPPORTED`: implementation behavior is checked by executable tests and
  is not promoted to a theorem.
- `OPEN/TCB`: trusted or unfinished boundary that acceptance does not erase.
- `OUT-OF-SCOPE`: claim the paper and artifact do not make.

## Artifact-evaluation readiness

The current package targets the Functional and Reusable criteria: documented,
complete for the listed proof claims, executable, version-pinned, modular, and
equipped with smoke and full checks.  An Available badge additionally requires
a permanent DOI archive.  Public submission also requires the repository owner
to select and add an artifact license; see `LICENSE-STATUS.md`.  This package
does not claim any badge before independent evaluation.
