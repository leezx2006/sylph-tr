# Sylph-TR Paper B Lean 4 artifact

For conference artifact evaluation, start with [`ARTIFACT.md`](ARTIFACT.md),
then consult [`CLAIMS.md`](CLAIMS.md), [`TRUST_MODEL.md`](TRUST_MODEL.md), and
[`PROOF_COMPENDIUM.md`](PROOF_COMPENDIUM.md). The one-command evaluators are
`scripts/verify.ps1` and `scripts/verify.sh`.

This directory contains a Lean 4 formalization of the theorem schemes used by
Paper B.  It deliberately separates three claims:

1. theorem schemes checked by the Lean kernel;
2. assumptions that the Python implementation must discharge;
3. the still-open DSL-to-Tamarin simulation proof.

The artifact is pinned to `leanprover/lean4:v4.33.0` and has no external
package dependency.

## Reproduce

From this directory:

```powershell
$env:ELAN_HOME = 'D:\Lean4\elan'
lake build
lake env lean Audit.lean
```

`lake build` must finish with `Build completed successfully`. `Audit.lean`
prints the axioms used by all 151 theorem declarations. No file in this artifact
contains `sorry`, `admit`, or a project-defined axiom.

## Modules

- `Core.lean`: typed terms, bijective alpha-renaming, state interfaces,
  access capabilities, and ordered-subsequence witnesses.
- `Incremental.lean`: action-sequence preservation, Finish soundness,
  batch-gated Finish, repair preservation, and lexicographic termination.
- `Search.lean`: ranked bounded prefix tolerance, typed-hole pruning, and a
  finite-beam counterexample.
- `Adequacy.lean`: certificate-relative soundness, requirement-blind gate
  indistinguishability, and unproduced-action vacuity.
- `Compilation.lean`: deterministic rendering, tau projection, the
  forward/reverse simulation interface, and end-to-end conditional safety.
- `TamarinConstruction.lean`: direct partial-Tamarin terms, facts, committed
  extensions, nine executable stable-error certificates, rejection soundness,
  goal-parametric no-false-rejection, atomic rule commitment, fresh-value origin,
  output constructability, linear producer coverage, and executable Finish reflection.
- `TamarinConstructionTests.lean`: kernel-evaluated positive and negative
  witnesses for arity conflicts, unbound variables, fresh-value origin, and
  executable Finish.
- `ProtocolContract.lean`: executable required-action coverage, digest-bound
  external verifier evidence, and final acceptance soundness.
- `ProtocolContractTests.lean`: kernel-evaluated witnesses for covered and
  uncovered contracts, matching evidence, and stale evidence rejection.
- `DirectOnline.lean`: a concrete direct-Tamarin boundary action and incremental
  kernel, with preservation, Finish soundness, generated-run soundness, and beam
  safety theorems.
- `AttackCausality.lean`: dependency reachability, least backwards slices,
  conservative edge overapproximation, direct-trace erasure, finite saturation
  bounds, earliest rollback safety, prefix regeneration, and the explicit hash
  injectivity boundary.

## Boundary

The theorem `observable_trace_equivalence_of_two_simulations` proves that
forward and reverse observable simulations imply trace equivalence.  It does
not claim that the current Python compiler already supplies those simulations.
That compiler-specific proof remains open.

The direct-construction theorems remove the DSL compiler from their statement,
but they currently cover a declared static Tamarin fragment. Python/Lean
refinement, canonical `.spthy` parse/render round-tripping, a concrete Tamarin
adapter satisfying `BoundVerifier.sound`, and the remaining semantic certificate
families remain open.
