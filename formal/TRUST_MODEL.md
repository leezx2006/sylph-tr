# Trusted Computing Base and Proof Boundary

## Trusted base

The machine-checked claims rely on:

1. the Lean 4.33.0 kernel and compiler toolchain selected by
   `lean-toolchain`;
2. the hardware, operating system, and process environment executing Lean;
3. Lean's standard logical foundations reported by `#print axioms`, principally
   `propext` and `Quot.sound` where finite equality and list machinery use them;
4. correct interpretation of the formal definitions as the paper's intended
   mathematical model.

No third-party Lean package is imported. No project-defined axiom or proof
placeholder is used. `Classical.choice` is not required by the audited results.

## Explicit theorem parameters are not hidden axioms

Several results are intentionally conditional:

- `IncrementalKernel` contains step-preservation and Finish assumptions;
- compiler trace equivalence assumes forward and reverse simulations;
- `BoundVerifier` contains a `sound` field connecting an external check to a
  security goal.

Lean verifies that the conclusions follow from these parameters. The artifact
does not claim that the current Python or Tamarin adapters already construct
all of them. They are interface proof obligations and are visible in theorem
types.

## Direct-construction trusted boundary

The strongest unconditional online-generation results operate over the direct
partial-Tamarin calculus in `TamarinConstruction.lean`:

- committed facts and binders are preserved by completion;
- sealed-rule binder and fact membership is frozen;
- the nine stable certificates are executable and sound;
- Boolean static and Finish checks reflect their logical predicates;
- required-action contract coverage is executable and reflected.
- the concrete direct boundary preserves the invariant across runs, and a
  successful generated Finish is statically good.
- concrete direct-trace dependency edges erase into the declared static attack
  graph, and conservative backwards slicing contains every ancestor represented
  by that fragment;
- earliest mapped rollback precedes every represented cause and suffix
  regeneration preserves the prefix before that boundary.

The external security conclusion in `ProtocolContract.lean` is conditional on
a concrete `BoundVerifier.sound` proof. Digest equality prevents evidence from
being replayed across different formal theory or contract inputs, but collision
resistance of a future concrete SHA-256 encoding and correctness of byte-level
serialization are not proved here.

## Out-of-scope implementation trust

Until refinement is completed, the following components are outside the proved
trusted path:

- Python state mutation and action authorization;
- Python term and `.spthy` rendering;
- JSON serialization between Python and Lean;
- subprocess invocation and parsing of Tamarin output;
- Python construction of attack edges and mapping to the generation ledger;
- the Tamarin prover implementation and its dependencies;
- language-model behavior and beam-search ranking.

These components may be tested by the larger project, but those tests are not a
substitute for the open refinement theorems.

## Threats to validity

- **Model adequacy:** the finite term/fact fragment omits parts of Tamarin.
- **Certificate coverage:** soundness is proved, but semantic completeness is
  not claimed.
- **Integration drift:** application code can diverge from the formal model
  until a shared executable kernel or refinement layer is introduced.
- **External verifier trust:** final security inherits the soundness boundary of
  Tamarin and its adapter.
- **Hash interpretation:** the formal model uses abstract natural-number
  digests; concrete collision resistance is an engineering assumption.
- **Causal minimality:** the proved result is conservative dependency coverage,
  not a unique or counterfactually minimal actual-cause theorem.

These limitations are deliberate and are reflected in `CLAIMS.md`; none is
silently promoted to an unconditional theorem.
