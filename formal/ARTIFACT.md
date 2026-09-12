# Sylph-TR Paper B Formal Artifact

## Artifact summary

This artifact mechanizes the mathematical core of an online semantic
constraint generator for direct construction of a declared Tamarin fragment.
It separates unconditional kernel-checked results from conditional integration
theorems and from claims that remain outside the artifact.

The artifact contains 151 Lean theorem declarations in 11 modules. Every theorem
is listed in `Audit.lean`, the project contains no `sorry`, `admit`, or
project-defined `axiom`, and the project has no external Lean package
dependency.

The intended evaluation claims are:

- **Functional:** all modules build with the pinned Lean toolchain and all
  executable witnesses reduce as claimed;
- **Reusable:** the direct-construction calculus, certificate verifier, Finish
  checker, and contract boundary are independent Lean modules;
- **Transparent:** assumptions, conditional results, and unproved integration
  obligations are explicitly documented.

Public availability and archival badges require a separate public repository
or archive deposit and an author-selected distribution license.

## Pinned environment

| Component | Value |
|---|---|
| Lean toolchain | `leanprover/lean4:v4.33.0` |
| External Lean packages | none |
| Network required after toolchain installation | no |
| Tested host | Windows, PowerShell |
| Expected build time | under one minute on a typical workstation |

Lean's `elan` toolchain manager is the recommended installation method. The
toolchain is selected automatically by `lean-toolchain`.

## One-command evaluation

Windows PowerShell:

```powershell
./scripts/verify.ps1
```

Linux or macOS:

```sh
./scripts/verify.sh
```

If `lake` is not on `PATH`, the PowerShell script also checks
`$env:ELAN_HOME\bin\lake.exe`. A specific executable can be supplied with
`-LakePath`.

Successful evaluation must report:

```text
integrity=pass
Build completed successfully
theorems=151
audited=151
placeholders=0
RESULT=PASS
```

The number of parallel build jobs printed by Lake is host-dependent and is not
part of the claim.

## Manual evaluation

From this directory:

```text
lake build
lake env lean Audit.lean
```

`lake build` checks every definition, proof, and executable witness. The second
command prints the axioms used by all 151 theorems. The only reported logical
foundations are Lean's standard `propext` and `Quot.sound`; many constructive
theorems report no axioms.

## Artifact map

| File | Purpose |
|---|---|
| `SylphTRFormal/Core.lean` | typing, alpha-renaming, state interfaces, access, subsequences |
| `SylphTRFormal/Incremental.lean` | invariant preservation, Finish, repair, termination |
| `SylphTRFormal/Search.lean` | bounded prefix tolerance, pruning, holes, finite-beam limit |
| `SylphTRFormal/Adequacy.lean` | certificate relativity and vacuity results |
| `SylphTRFormal/Compilation.lean` | deterministic rendering and conditional trace preservation |
| `SylphTRFormal/TamarinConstruction.lean` | partial Tamarin calculus, executable checks, stable certificates |
| `SylphTRFormal/TamarinConstructionTests.lean` | kernel-evaluated construction witnesses |
| `SylphTRFormal/DirectOnline.lean` | concrete direct boundary step, run preservation, Finish, and beam safety |
| `SylphTRFormal/AttackCausality.lean` | dependency paths, backwards slicing, direct-trace erasure, finite saturation, rollback, and digest boundary |
| `SylphTRFormal/ProtocolContract.lean` | action coverage and bound verifier evidence |
| `SylphTRFormal/ProtocolContractTests.lean` | kernel-evaluated contract/evidence witnesses |
| `Audit.lean` | exhaustive theorem axiom audit |
| `CLAIMS.md` | paper-claim to theorem map |
| `TRUST_MODEL.md` | trusted base, assumptions, and non-claims |
| `PROOF_COMPENDIUM.md` | mathematical definitions and proof architecture |
| `SOURCE_SHA256SUMS` | integrity manifest for source artifact files |

## Recommended reviewer workflow

1. Run the one-command evaluator.
2. Inspect `Audit.lean` and confirm that it contains 151 entries.
3. Read `CLAIMS.md`, beginning with the direct-construction and causal claims C6--C11.
4. Inspect the counterexamples and boundary witnesses in the two `*Tests.lean`
   modules.
5. Read `TRUST_MODEL.md` before interpreting the conditional compilation and
   external-verifier claims.

## Scope warning

This artifact proves results about the formal calculus it defines. It does not
yet prove refinement of the current Python implementation, round-trip parsing
of arbitrary Tamarin syntax, or soundness of the Tamarin prover. In particular,
`BoundVerifier.sound` is an explicit integration obligation supplied by a
concrete verifier adapter; it is not a hidden project axiom.
The attack-causality results prove conservative dependency coverage for the
declared direct fragment; they do not prove that the Python text extractor
reconstructs full Tamarin traces or that a selected node is the unique minimal
counterfactual cause.
