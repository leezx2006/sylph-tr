# Claim-to-Theorem Map

## Status vocabulary

- **Proved:** checked unconditionally by the Lean kernel for the stated model.
- **Conditional:** Lean proves the conclusion from explicit interface
  assumptions shown in the theorem statement.
- **Executable witness:** a closed instance is reduced and checked by Lean.
- **Open integration obligation:** not discharged by this artifact.

## C1. Alpha-invariance and explicit state access

**Claim.** Bijective renaming preserves and reflects typing; state interfaces
are alpha-insensitive; a role can access a state only as owner or through an
explicit capability.

**Lean results.** `alpha_typing_invariance`,
`state_interface_alpha_invariance`, `explicit_state_access_safety`, and their
supporting lemmas in `Core.lean`.

**Status.** Proved for the finite core term and state calculus.

## C2. Incremental invariant preservation and Finish

**Claim.** A sequence of admitted actions preserves the invariant. Search
reordering does not weaken safety. Finish returns only a complete object passing
the declared final predicate. Repair sequences preserve the invariant and a
strict lexicographic repair measure is well-founded.

**Lean results.** `runs_preserve_invariant`,
`constrained_generation_finish_sound`, `semantic_beam_inherits_safety`,
`finish_from_batch_iff`, `finish_from_batch_sound`,
`repair_invariant_preservation`, and
`strict_lex_repair_measure_well_founded`.

**Status.** Proved for the abstract incremental kernel. A Python refinement is
an open integration obligation.

## C3. Bounded prefix tolerance

**Claim.** If each unfinished viable prefix has a viable admitted successor
with strictly smaller rank, a finite admitted suffix reaches a well-formed
state. Sound forward pruning preserves existing solutions.

**Lean results.** `bounded_prefix_tolerance_with_fuel`,
`bounded_prefix_tolerance`, and `safe_forward_pruning_preserves_solutions`.

**Status.** Proved. The rank and decidability assumptions are explicit.

## C4. Typed-hole soundness and finite-beam limitation

**Claim.** Completing a hole with an element of its finite domain satisfying
the global constraint is sound. A fixed finite beam can discard the only
successful branch.

**Lean results.** `hole_completion_sound` and
`finite_beam_incomplete_counterexample`.

**Status.** Proved, including a constructive counterexample to unqualified beam
completeness.

## C5. Adequacy is requirement-relative

**Claim.** A certificate is sound only relative to a contract tying all checked
predicates to the intended requirement. A requirement-blind gate cannot in
general determine correctness. An unproduced action is absent, so properties
whose antecedent depends on it can become vacuous.

**Lean results.** `bounded_certificate_soundness`,
`requirement_blind_gate_insufficiency`, `unproduced_event_absent`, and
`unproduced_action_vacuity`.

**Status.** Proved for the declared finite execution model.

## C6. Conditional compilation boundary

**Claim.** Forward and reverse observable simulations imply equality of
observable trace sets. When canonicalization, compilation, verification, and
adequacy assumptions all hold, the end-to-end safety conclusion follows.

**Lean results.** `canonical_input_byte_determinism`, `tau_is_unobservable`,
`observable_trace_equivalence_of_two_simulations`, and
`end_to_end_conditional_safety`.

**Status.** Conditional. The artifact proves the implication, not the missing
compiler simulations for the current Python code.

## C7. Stable-error rejection does not remove a static completion

**Claim.** A verified stable-error certificate remains an error under every
completion preserving the committed fragment. Therefore rejection implies
static non-viability, and every statically viable prefix is not rejected. The
result remains valid after adding an arbitrary completion goal.

**Formal statement.** For partial state `S`, certificate `c`, and complete
theory `M`:

```text
verifyStableErrorCert S c = true
  -> forall M, Extends S M -> not (StaticGood M)

Rejects S -> not (StaticViable S)
ViableFor goal S -> not (Rejects S)
```

**Lean results.** `stable_error_certificate_sound`, `rejection_sound`,
`no_false_rejection_prefix_tolerance`, `rejection_sound_for_goal`, and
`no_false_rejection_for_goal`.

**Status.** Proved for nine certificate families: arity conflict, persistence
conflict, argument-arity mismatch, illegal special-fact position, illegal
action shape, sealed unbound variable, sealed missing fresh origin, sealed
unconstructible action/conclusion variable, and malformed special-fact shape.

## C8. Executable static checks and Finish reflect the logical specification

**Claim.** The finite Boolean checker is equivalent to the logical static
well-formedness predicate. The executable Finish readiness checker is equivalent
to `ReadyToFinish`; successful Finish is sound and every ready state is
accepted.

**Formal statement.**

```text
staticGoodB T = true <-> StaticGood T
readyToFinishB S = true <-> ReadyToFinish S
finishChecked S = some T -> StaticGood T
ReadyToFinish S -> finishChecked S = some S.materialize
```

**Lean results.** The component soundness/completeness theorems (including
output-variable constructability and linear-premise producer coverage),
`staticGoodB_iff`, `readyToFinishB_iff`, `finishChecked_sound`, and
`finishChecked_complete`.

**Status.** Proved and exercised by closed executable witnesses.

## C9. Contract coverage and digest-bound final acceptance

**Claim.** Boolean required-action coverage is equivalent to its logical
specification. If final acceptance succeeds, the state is ready and statically
good, all required actions have witnesses, external evidence is accepted and
bound to the exact theory and contract digests, and the verifier's declared
security goal holds. Such an accepted state cannot also be stably rejected.

**Lean results.** `contractCoveredB_iff`,
`action_witness_is_committed_action`, `finalAcceptB_sound`, and
`final_acceptance_cannot_coexist_with_stable_rejection`.

**Status.** The composition theorem is proved. Security of a concrete external
verifier is conditional on its implementation of `BoundVerifier.sound`.

## C10. Concrete direct-online boundary preserves safety

**Claim.** The concrete direct boundary admits only atomically checked rule
commits. Starting from the empty partial theory, every accepted action sequence
preserves the partial invariant. A successful direct Finish returns a statically
good materialized theory, and search reordering cannot weaken this guarantee.

**Lean results.** `directBoundaryStep_preserves`,
`empty_partial_theory_invariant`, `direct_boundary_runs_preserve`,
`direct_boundary_finish_sound`, `direct_generated_finish_sound`, and
`direct_boundary_beam_inherits_safety`.

**Status.** Proved for the direct boundary action and declared Tamarin fragment.
The Python adapter calls the executable Lean predicates at Seal, stable
rejection, and Finish; its numeric projection is differentially tested but is
not itself a Lean refinement proof.

## C11. Conservative attack slicing and auditable rollback

**Claim.** A backwards slice is the least predecessor-closed set containing the
violation sink. Inclusion of a concrete dependency relation in an abstract
relation implies inclusion of all concrete ancestors in the abstract slice.
Every path has finite-depth evidence; a strictly growing finite saturation run
is bounded by the declared vertex universe. For the direct fragment, every
typed concrete trace edge erases to a static dependency edge. An earliest mapped
rollback precedes every represented cause, and rebuilding a suffix preserves the
ledger prefix before the rollback boundary.

**Lean results.** `backward_slice_contains_sink`,
`backward_slice_predecessor_closed`,
`backward_slice_least_predecessor_closed`,
`actual_ancestors_subset_conservative_slice`,
`direct_trace_edge_erases_to_static_dependency`,
`direct_fragment_actual_ancestor_is_in_static_slice`,
`backward_slice_has_sufficient_finite_fuel`,
`finite_backward_saturation_bound`,
`conservative_rollback_precedes_actual_cause`, and
`regenerate_suffix_preserves_prefix`.

**Status.** The graph, direct-fragment erasure, finite-growth, and rollback
statements are kernel-checked. The concrete Python graph extractor and ledger
mapper are not yet proved to refine these definitions. The result is a
conservative dependency theorem, not a unique or counterfactually minimal cause
claim. Concrete SHA-256 integrity additionally requires collision resistance;
`digest_binding_sound_under_injectivity` exposes that premise explicitly.

## Executable regression witnesses

The test modules check concrete positive and negative instances:

- an arity conflict certificate verifies and excludes static completion;
- an unbound variable is not stable before sealing and is stable after sealing;
- a missing fresh origin is not stable before sealing and is stable afterward;
- an unconstructible output variable is not stable before sealing and is stable
  afterward; an explicit premise repairs it;
- an explicit `Fr` premise permits Finish;
- required-action coverage accepts a matching action and rejects a missing one;
- matching digest-bound evidence is accepted and stale evidence is rejected;
- final acceptance cannot coexist with stable rejection.

## Explicit non-claims

The later `AuthenticationOriginV6` / `ChallengeUniquenessV6` /
`AuthenticationFormulaV6` composition proves the **actual public
SignedChallenge formula in the defined core**, for arbitrary finite runs with
repeated registration and an active adversary, under checked complete-rule
profiles. `actualSourceInjectiveAgreement0` uses the existing source simulation
and formula correspondence. This is a candidate-specific core result; official
Tamarin semantics, full JSON translation, independent fidelity and final
acceptance remain open. `AuthenticationInputV6` and `GuardRestrictionV6` add
limited field-evaluation and core guard/trace equivalences, respectively.
They do not close those external connections. Nonempty execution is separate.

`VerificationOriginV6` links a checked actual input/verification/public-key site
to prior signature-bearing knowledge under the unchanged active DY deduction
and the proved private-key invariant. Input pair projections may be re-output:
their exposed names already occur in old knowledge, so the invariant proves
they introduce no new private-key exposure. These results neither associate the
signature with a Running event nor establish injective authentication, official
Tamarin equivalence, JSON correctness or final acceptance. Concrete certificates
must use the actual rule inventory and pass a fresh kernel check.

The 2026-10-25 additions `RepairComparisonV1` and `SourceComparisonV6`
establish exact insertion of a declared comparison (all remaining encoded
operations unchanged), and its local interpretation as an equality guard over
the current bindings with unchanged resources. Actual V6 exports instantiate
these statements from the whole source-operation prefix and require a closed
successful-prefix proof. These are correction-footprint and operation-semantics
results, not parent/child trace equivalence, authentication, or official Tamarin
soundness. See `docs/development/semantic-repair-study.md` for the paired controls
and remaining candidate-specific obligations.

This artifact does not establish:

- equivalence of the current Python online generator and the Lean transition
  system;
- parsing/rendering round-trip for arbitrary `.spthy` syntax;
- completeness of the nine stable certificate families for all Tamarin
  semantic errors;
- constructability beyond same-rule premise provision, full equational
  theories, full linear-resource semantics beyond producer coverage,
  guardedness, or compromise exceptions beyond the encoded fragment;
- soundness or completeness of Tamarin itself;
- unconditional observable trace equivalence for the legacy DSL compiler.
