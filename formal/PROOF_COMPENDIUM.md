# Mathematical Proof Compendium

This document gives the proof architecture used by the Lean sources. The Lean
files are the authoritative, kernel-checked proofs; this compendium explains
their mathematical structure and the iterations forced by mechanization.

## 1. Core renaming and access results

An alpha-renaming is a bijection `r` on variable identifiers with a supplied
inverse. Term renaming is structural, and environments are renamed by inverse
lookup:

```text
renameEnv(r, Gamma)(x) = Gamma(r^{-1}(x)).
```

The structural identity and composition lemmas establish that applying `r`
followed by its inverse restores a term. Typing preservation follows by
induction over the typing derivation; the variable case uses inverse lookup.
Applying the same argument to `r.symm` gives reflection, hence typing
invariance. A state interface erases variable identities and therefore remains
unchanged by alpha-renaming. State access is definitionally owner membership or
membership in the explicit authorization list.

## 2. Incremental safety

`Runs step s actions t` is the reflexive transitive execution relation induced
by a partial step function. If every successful step maps invariant states to
invariant states, induction on `Runs` proves invariant preservation for an
arbitrary admitted action sequence. A semantic beam changes only ordering, not
the step relation, so it inherits the same result.

`finishFromBatch` first projects a candidate and then runs an executable batch
predicate. Case analysis on both operations yields an exact characterization of
successful Finish and its soundness. Repair preservation is another induction
over a repair sequence. Termination uses well-foundedness of the lexicographic
product of four natural-number measures.

## 3. Prefix tolerance and pruning

A prefix is viable when it is a prefix of some well-formed complete action
sequence. Mere existence of another viable action does not imply finite
progress: an infinite chain of unfinished viable prefixes is possible. The
mechanized statement therefore uses a natural-number rank and requires every
unfinished viable prefix to have an admitted viable successor with strictly
smaller rank. Induction on fuel constructs a finite suffix ending in a
well-formed state.

For pruning, assume rejecting a domain element implies that no completion with
that element satisfies the global constraint. Given an existing solution,
contradiction proves that its chosen element must be kept. The finite keep
predicate is explicitly decidable, avoiding an undeclared classical
double-negation step.

## 4. Adequacy and vacuity

A certificate checker is sound only when every accepted evaluator predicate is
linked by a contract to the intended requirement. The proof composes accepted
checks with the contract implication. Requirement-blind insufficiency is proved
by constructing two requirements with the same observable gate input but
different correctness labels.

Execution is the concatenation of events emitted by rules. Induction over the
rule list proves that an event absent from every producer rule is absent from
the trace. Any implication whose antecedent requires that event then holds
vacuously, establishing the unproduced-action warning.

## 5. Conditional observable compilation result

Observable projection removes internal `tau` labels. A forward simulation maps
every source trace to a target trace with the same observable projection; a
reverse simulation provides the converse inclusion. Extensionality gives
equality of observable trace sets. The end-to-end theorem then composes explicit
canonicalization, compilation, verification, and adequacy premises. It does not
construct the compiler simulations.

## 6. Direct partial-Tamarin calculus

A partial theory contains committed fact occurrences, binders, sealed rule
identifiers, holes, and open obligations. `Extends S M` preserves committed facts
and binders. For each sealed rule it additionally freezes fact and binder
membership in both directions. Draft data is intentionally outside this order.

`StaticGood M` is the conjunction of:

1. uniform arity for equal fact names;
2. uniform persistence for equal fact names;
3. occurrence argument length equal to signature arity;
4. legal positions for ordinary and special facts;
5. every used variable has a rule-local binder;
6. action facts are ordinary and non-persistent;
7. every fresh-sort variable has a same-rule `Fr` premise origin;
8. every variable used in an action or conclusion is supplied by a same-rule
   premise;
9. `Fr`, `In`, and `Out` occurrences have their fixed Tamarin arity,
   persistence, and (for `Fr`) fresh-variable shape.

Each condition has a finite Boolean checker. For soundness, `List.all = true`
is eliminated to obtain the property for arbitrary list members. For
completeness, the logical universal property is introduced back into
`List.all`. Componentwise composition yields:

```text
staticGoodB M = true <-> StaticGood M.
```

The same construction combines static goodness, zero holes, no open
obligations, sealed ownership of every committed occurrence, and the requirement
that every ordinary linear premise fact name has at least one conclusion
producer:

```text
readyToFinishB S = true <-> ReadyToFinish S.
```

Consequently `finishChecked` is both sound and complete for the declared Finish
predicate.

## 7. Stable-error certificate theorem

Every certificate contains concrete witnesses already present in the committed
state. The proof proceeds by cases on the nine constructors.

- Arity and persistence conflicts contradict the corresponding uniformity
  fields of any `StaticGood` extension.
- Argument mismatch, illegal position, illegal action shape, and malformed
  special-fact shape contradict the corresponding occurrence-local fields.
- A sealed unbound variable would have to be bound in a good completion, but
  sealed binder membership transports that binding back to the partial state,
  contradicting the certificate.
- A sealed missing fresh origin would have an origin occurrence in a good
  completion. Sealed fact membership transports that origin back to the partial
  state, contradicting its certified absence.
- A sealed action/conclusion variable without a same-rule premise provider would
  acquire such a provider in a good completion; frozen fact membership transports
  it back and contradicts the certificate.

Thus:

```text
verifyStableErrorCert S c = true
  -> forall M, Extends S M -> not (StaticGood M).
```

Existentially quantifying `c` gives rejection soundness. Combining it with an
existential good completion gives the no-false-rejection theorem. The proof is
goal-parametric because any additional completion goal only strengthens
viability and is not used to derive the contradiction.

Mechanization exposed an important boundary: an unbound variable, missing fresh
origin, or unconstructible output is not stable while the rule is unsealed,
because a completion may still add a binder or provider premise. Stability
becomes provable only after those memberships are frozen. Conversely, a missing
producer for an already sealed linear premise is repairable by a future rule,
so it is a Finish obligation rather than a stable branch-rejection certificate.

## 8. Contract coverage and final acceptance

A required action is covered when the theory contains an ordinary action
occurrence with the specified name and arity. Finite `List.any` and `List.all`
reflection prove:

```text
contractCoveredB M C = true <-> ContractCovered M C.
```

`BoundVerifier` exposes digest functions, an executable evidence check, and a
soundness field. `finalAcceptB` conjoins Finish readiness, contract coverage, and
the bound verifier result. Eliminating the three Boolean conjuncts and applying
the component soundness theorems constructs `FinalAcceptance`, containing:

- a ready and statically good materialized theory;
- witnesses for every required action;
- an accepted external result;
- exact theory and contract digest equalities;
- the declared security goal.

Because readiness implies static viability and stable rejection excludes static
viability, final acceptance and stable rejection cannot coexist.

## 9. Concrete direct-online kernel

`DirectOnline.lean` instantiates the abstract incremental kernel with one atomic
boundary action: checked rule commitment. `directBoundaryStep_preserves` follows
from `commitRuleChecked_preserves_invariant`. Generic run induction and Finish
soundness are then specialized to this concrete kernel, yielding preservation
for every accepted direct action sequence, sound generated Finish, and safety
under beam reordering.

## 10. Attack dependency, backwards slicing, and rollback

`DependencyPath E u v` is the reflexive transitive dependency relation from a
possible cause `u` to an effect `v`. The backwards slice of sink `t` is
`DependencyPath E v t`. Induction over path evidence proves that the sink is a
member, the slice is predecessor-closed, and it is contained in every other
predecessor-closed predicate containing the sink. Relation monotonicity gives
the central conditional theorem:

```text
actualEdge subset abstractEdge
  -> actual ancestor of violation
  -> member of abstract backwards slice.
```

The direct-fragment model distinguishes timestamped trace-instance nodes from
static rule nodes. Erasing timestamps maps every premise-enabling,
rule-emission, state-flow, attacker-network, rule-case, property-witness, and
knowledge-exposure edge to its static counterpart. Mapping a complete concrete
path then proves direct-fragment ancestor coverage.

`DependencyPathN` records path depth. Every dependency path has a finite depth,
so a fuel-bounded search is complete once supplied with its witness depth and
is monotone in additional fuel. Independently of worklist order, a saturation
run that strictly increases its discovered-vertex measure satisfies:

```text
measure(start) + numberOfGrowthSteps <= measure(final) <= vertexCount.
```

For rollback, `EarliestRollback candidate k` records both candidacy of `k` and
minimality among mapped candidates. It follows that `k` precedes every mapped
actual cause included in the conservative slice. `regenerateSuffix` takes the
old prefix of length `k` and appends a replacement, so taking its first `k`
actions recovers the original prefix. Digest equality identifies evidence only
under an explicit injectivity premise; no collision-free SHA-256 theorem is
asserted.

## 11. Executable boundary witnesses

Closed examples are reduced by Lean to test the intended boundary, including
pre-/post-sealing unbound variables, pre-/post-sealing fresh-origin absence,
pre-/post-sealing constructibility, successful Finish with an explicit origin
and linear producer, action-contract failure, and stale evidence rejection.
These examples complement the universal theorems and guard against accidental
definition changes.

## 12. Mechanization-derived corrections

The formalization forced seven material corrections to informal statements:

1. environment recovery uses the correct inverse direction;
2. pruning exposes decidability instead of silently eliminating double
   negation;
3. prefix tolerance requires a strictly decreasing finite rank;
4. stable sealed-rule errors require freezing facts as well as binders;
5. action/conclusion variables require an explicit same-rule premise provider;
6. missing linear producers must block Finish but cannot soundly prune a prefix.
7. backwards dependency coverage does not imply a unique or minimal actual
   cause without an additional counterfactual intervention theorem.

These are part of the scientific result: each rules out a stronger but invalid
informal claim.
