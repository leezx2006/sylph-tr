# Semantic adequacy Lean artifact

This directory contains the machine-checked theorem core for Paper A.  It uses
only Lean's bundled libraries and has no Mathlib or network dependency.

The reviewer-oriented proof package is under `artifact/`.  Its entry point is
`artifact/README.md`; it includes the paper-level mathematical appendix,
claim/evidence matrix, trusted-computing-base ledger, one-command verifier, and
deterministic ZIP builder.

The proof core is split into:

- `SemanticAdequacy.lean`: observation-relative impossibility, the 2×2 joint
  drift witness, fail-closed certificates, symbolic hash binding, and the
  conditional certificate-composition theorem;
- `ContractSemantics.lean`: an executable finite contract language, its
  semantics-preserving compiler, and a sound compromise-exception containment
  checker;
- `TamarinCore.lean`: a deliberately bounded native-Tamarin reference fragment
  with terms, facts, rules, substitutions, states, and action traces;
- `WitnessReplay.lean`: an independently replayable positive-witness checker
  and its relational soundness theorem;
- `BindingBridge.lean`: a proof-carrying bridge from a receive-side signed term
  path to the emitted commit argument;
- `SemanticSlots.lean`: T7 identity/session/payload bindings plus freshness
  binding, including a realistic cross-rule `Fr` to fresh-origin action bridge;
- `Renaming.lean`: bijective symbolic-name renaming and trace-predicate
  invariance;
- `BoundedUniversal.lean`: execution/replay completeness, finite witness-word
  enumeration, and unconditional bounded universal-check soundness;
- `CertificateSoundness.lean`: executable certificate composition, its one
  explicit universal-verifier soundness premise, and covered-drift rejection;
- `CompleteCertificate.lean`: T8 certificate composition with no external
  verifier premise for the declared finite alphabet and step bound;
- `TraceExceptionSemantics.lean`: timed reveal/corruption exception atoms and
  semantic containment;
- `ObserverExtensionLogic.lean`: directional source/IR trace refinement,
  component-scoped fail-closed support, complete acceptance-producer coverage,
  sound equation normalization, and include-closure binding;
- `ProofExamples.lean`: executable gold, joint-drift, tampering, missing
  evidence, widened-exception, and hash-mismatch examples; and
- `CompleteProofExamples.lean`: executable four-slot T7 and closed bounded T8
  examples; and
- `SemanticAdequacyAudit.lean`: `#print axioms` checks for the publication
  theorems.

From this directory, using the local standalone Lean installation:

```powershell
& 'D:\Lean4\lean\bin\lake.exe' build
```

For a direct single-file check:

```powershell
& 'D:\Lean4\lean\bin\lean.exe' '.\SemanticAdequacy.lean'
```

Successful Lean checking is intentionally silent and returns process exit code
zero.  The audit distinguishes axiom-free results from the small number that
use Lean's standard logical principles (`propext`, and for the timed exception
specialization also `Classical.choice` and `Quot.sound`).  There are no custom
axioms, `sorry`, `admit`, or `unsafe` declarations.

The artifact does **not** formalize unrestricted Tamarin.  Unsupported
equational theories/destructors, parsing a raw `.spthy` file into the reference
fragment, natural-language-to-contract fidelity, SHA-256 collision resistance,
and model-to-implementation refinement remain explicit trusted or out-of-scope
boundaries.  See `docs/research/lean4-semantic-adequacy-verification-report.md`
for the exact theorem-to-claim map.
