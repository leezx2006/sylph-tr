# Claim-to-Theorem Map

## First-layer addition, 2026-10-02: C16

`SylphTRFormal/Layer1Interpretation.lean` supplies a separate first-layer
reference/atomic-location projection. `checkReferences_iff` proves equivalence
of its executable check with existence and allowed-kind membership;
`accepted_references_exist_and_have_allowed_kind` exposes soundness for each
accepted reference. `checkReferences_rename` and
`wellFormedReferences_rename` prove and reflect invariant reference judgments
under a bijection of opaque identifiers. `admitted_patch_changes_only_allowed_locations`
proves the frame property by induction on concrete writes, guarded by executable
membership in the authorization set. Seven executable positive/negative
witnesses make admission non-vacuous.

These are kernel-checked results for the declared model. The Python checker,
JSON subtree expansion, schema parsing, reviewer identity, source entailment,
hash collision resistance, and runtime publication are not proved refinements.
The offline correspondence tool checks 32 explicit one-reference cases and
lossless reconstruction of two frozen invalid candidates. These finite
observations are not universal Python refinement or natural-language correctness.
The three first-layer guarantees must not be attributed to C1-C15's later-stage
models. See `docs/development/layer1-theory-rule-guarantees-20261002.md`.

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

## C12. Current semantic-action construction projection

**Model.** `SemanticActionConstruction.lean` gives a concrete executable
construction-time state machine for scope, local binding, verification
capabilities, message-send ordering, state availability/consumption and local
termination. It is a finite projection of the current semantic-action
elaborator, distinct from C10's atomic rule commitments and from the
experimental runtime/target-term models.

**Results.** `step_preserves_invariant` proves that verified capabilities and
local binders remain in scope by cases on concrete updates; `runActions_iff_runs`
connects executable replay to the existing `Runs` relation, and
`replay_preserves_scope` lifts the property to sequences.
`construct_requires_bound_inputs`, `verify_requires_bound_inputs` and
`action_binding_source` expose explicit input/binding conditions.
`action_evidence_source` and `runs_evidence_sources` classify capability sources
as verification or host-state restoration. `receive_never_authorizes`,
`missing_guard_rejected` and `state_write_requires_capability` establish the
local provenance gates. `consume_removes_availability`,
`consecutive_consume_rejected` and `finish_sound` cover the declared construction
resource constraints.

**Status.** Proved for this executable projection. The companion test module
contains 18 closed witnesses. The development exporter and replay tool compare
seven real Python construction traces against independent continuous Lean
execution, including four rejection cases; an intentionally wrong expected
capability is rejected by Lean. Fresh results and input/source identities are
recorded in `artifacts/semantic-action-formalization-20260913/`.

**Boundary.** Scope sets and availability are construction-time symbolic IDs,
not concurrent protocol instances. Fixed field schemas, role/type/key checks,
dependency and equality tracking, scheduler correctness and complete event/goal
coverage are outside this projection. State restoration is explicitly a source
in the theorem: the result does not prove that every capability ultimately
comes from an earlier verification in a validated history. The stronger
experimental `VerifiedStateFlow` model remains separate until a simulation is
established. The exporter is opt-in development tooling, not an acceptance
authority. Finite correspondence is not universal Python refinement,
cryptographic correctness, Tamarin soundness or natural-language adequacy.

Documentation: `docs/research/semantic-action-construction-semantics-20260913.md`
and `docs/research/semantic-action-rule-catalog-20260913.md`.

## C13. Typed signature admission and checked evidence history

**Model.** `experimental/TypedSignatureConstruction.lean` extends the existing
signature terms, blocks and verification-flow model. Two executable static
checkers validate recursive signature payload types, precise key references,
role ownership, trusted public/private pairing, optional advertised keys,
scope/output binding and fixed signature-authentication declarations.

**Results.** `checkSign_spec`, `checkVerify_spec`, `verificationKey_sound`,
`sign_output_declared` and `verify_output_declared` expose their concrete
conditions. The scope preservation results mean all scope IDs remain declared;
they are not full runtime type safety for every action. `recordOK` additionally
evaluates the existing symbolic signature equation before granting capability.
`recordOK_executes_existing_block` and `recordOK_executes_compiled_block` connect
that gate to the existing block compilation proof. Concrete history-step
preservation and induction establish `observed_evidence_has_checked_signature`.

**Boundary.** Static success alone is not runtime verification. The history
starts empty in a fixed environment; external ground snapshots are checked but
their relation to complete state/network executions is still open. The adapter
retains the actual v1 profile and rejects unsupported authentication kinds.
It records authentication order explicitly because shared evidence uses the
Python checker's last matching declaration. Python extraction, all-action
typing, cryptographic computational soundness and protocol authentication are
not established by these results.

## C14. Checked normalized signature program pairs

**Model.** `experimental/SignatureCompilationCertificate.lean` introduces
serializable parameter IDs for the existing machine's input functions and frame
selection. It interprets back into the existing source and target machine
operations. `checkProgram` checks the entire target program against canonical
compilation of the source; it does not compare one execution's final state.

**Results.** `checked_program_execution` quantifies over every access policy,
key-context family, corresponding input family, frame-selection family and
encoded initial machine. It reuses the concrete `run_machine_compilation`
theorem, without assuming an unproved compiler simulation. Source-success
preservation, target-success reflection and failure equivalence follow.

**Boundary.** This is a universal theorem about the supplied normalized program
pair. The real-output adapter checks every extracted block and state/receive
segment, including pure blocks outside those segments. Fixed state literals are
materialized/matched from each side's references. Segment boundaries/order,
source/target extraction, actual Tamarin parsing, MSR atomicity, attacker closure,
fresh-name allocation and cross-segment protocol execution remain unproved.
Canonical structural equality can reject other semantically equivalent outputs.

## C15. Checked step permutations and opt-in result validation

**Model.** `experimental/SemanticScheduleCertificate.lean` checks complete step
records (ID plus body bytes), uniqueness, a supplied permutation and supplied
dependency edges. `check_sound` proves body preservation and strict edge order.
Unproved state-input movement and leading-send splitting are explicitly refused
by this certificate's rewrite flags.

**Boundary.** The Python adapter applies this certificate only to sorting after
the existing normalization passes. It records those earlier transformations
separately; it does not prove their semantics or dependency-extraction
completeness. Construction list order is not Tamarin firing order.

**Implementation checks.** `verification/signature_result_certificate.py` binds
the exact real compilation and renders numeric constructor witnesses for C13–15.
`signature_certificate_runner.py` builds isolated source snapshots and executes
the kernel checks and axiom audits. A successful run is labelled
`checked_fragment`, never full refinement or a production security certificate.
Model and evidence hashes bind identities only. This opt-in tool does not change
production acceptance. Fresh verification is recorded under
`artifacts/signature-layered-certification-20260913/`.

Documentation: `docs/research/signature-layered-certification-20260913.md`.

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
