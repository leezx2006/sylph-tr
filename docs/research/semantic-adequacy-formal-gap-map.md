# Paper A formal proof gap map

This map separates kernel-checked statements, conditional composition,
implementation tests, external trusted components, and claims that Paper A does
not make. “Proved” always means “proved for the definitions and bounded
fragment named in the row,” not unrestricted natural-language or Tamarin
semantics.

| Obligation | Status | Machine evidence | Exact boundary |
|---|---|---|---|
| T1: observation-relative gate indistinguishability | `PROVED-LEAN` | `no_factorized_perfect_classifier`, randomized and requirement-blind variants | Only gates factoring through the declared `E` |
| T2: fail-closed verdict composition | `PROVED-LEAN` | five `*_nonpass_rejected` theorems | Python refinement is test-supported, not formally refined |
| Abstract 2×2 joint payload witness | `PROVED-LEAN` | `factorial_control`, `joint_payload_mutation_is_correlated_drift`, `witness_defeats_every_coarse_perfect_gate` | Minimal arity witness under the declared coarse observation |
| T3: finite contract compilation preservation | `PROVED-LEAN` | `compile_contract_preserves` | Finite Boolean atoms; not arbitrary quantified trace logic |
| T4: consistent renaming invariance | `PROVED-LEAN` | `unrename_rename_term`, `rename_term_injective`, `rename_substitution_commutes`, `trace_predicate_renaming_invariant` | Renames public/fresh symbolic names; tags and variable identifiers are ABI structure |
| T5: compromise-exception containment | `PROVED-LEAN` | `exception_check_sound`, `trace_exception_containment_sound` | Sound, intentionally incomplete DNF containment over timed reveal/corrupt atoms |
| T6: positive witness replay | `PROVED-LEAN` | `perform_step_sound`, `replay_sound`, `positive_witness_sound`, `positive_check_sound` | Bounded reference fragment; no unrestricted Tamarin equations/destructors |
| T7: identity/session/payload/freshness binding | `PROVED-LEAN-BOUNDED` | field execution theorems plus `fresh_generator_check_sound`, `fresh_generator_execution_sound`, `cross_rule_semantic_bindings_check_sound` | Four Commit slots and cross-rule `Fr -> FreshOrigin` are structural; the temporal `FreshOrigin -> Commit` relation and authentic signer remain Tamarin all-traces properties |
| T8a: executable bounded-certificate soundness | `PROVED-LEAN-BOUNDED` | `replay_complete`, two `word_over_alphabet_mem_*` coverage theorems, `bounded_universal_check_sound`, `complete_bounded_certificate_sound` | Unconditional for every witness sequence of at most the declared bound whose steps belong to the finite candidate-independent alphabet |
| T8b: unrestricted Tamarin certificate composition | `CONDITIONAL-PROVED-LEAN` | `executable_certificate_sound` | Universal Tamarin soundness remains an explicit premise; parser/normalizer correctness is an engineering TCB boundary |
| T9: covered correlated-drift rejection | `PROVED-LEAN` | `sound_checker_rejects_inadequate`, `covered_correlated_drift_rejected` | Applicable requirement-breaking mutations under a checker sound for the declared adequacy predicate; not natural-error completeness |
| Symbolic artifact hash mismatch rejection | `PROVED-LEAN` | `candidate_hash_mismatch_not_bound`, executable hash-mismatch example | Concrete collision resistance is external |
| Vacuity from an unproduced event | `PROVED-LEAN` | `unproduced_action_vacuity` | Connecting raw Tamarin action syntax to the premise requires the parser/semantic bridge |
| Candidate-blind contract construction | `PARTIAL` | typed oracle noninterference theorem plus workflow tests | Human blindness, file/prompt isolation, and external-state leakage need provenance audits |
| Full authentication beyond structural binding | `PARTIAL` | all four structural slots and bounded certificate are proved | Peer origin, compromise-sensitive agreement, and unbounded freshness uniqueness need actual Tamarin universal lemmas |
| Raw `.spthy` to reference `Model` preservation | `OPEN/TCB` | none | Requires a verified parser/normalizer or translation validation against actual artifacts |
| Contract fidelity to unrestricted natural language | `OUT-OF-SCOPE` | none | Requires an independent requirement anchor and human/process evidence; it cannot follow from candidate-only data |
| Symbolic model to implementation security | `OUT-OF-SCOPE` | none | Requires separate refinement and cryptographic implementation results |

## Trusted-computing-base ledger

The Lean source contains no custom `axiom`, `sorry`, `admit`, or `unsafe`
declaration. `SemanticAdequacyAudit.lean` records exact dependencies:

1. most core theorems are axiom-free in Lean;
2. term-path/binding composition uses Lean's standard proposition
   extensionality `propext` through generated equality/decidability machinery;
3. the timed exception specialization additionally uses the standard
   `Classical.choice` and `Quot.sound` dependencies of its derived equality and
   list membership infrastructure;
4. the universal Tamarin result is not postulated as a Lean axiom—it is an
   explicit premise of `executable_certificate_sound`;
5. raw Tamarin parsing/normalization into the bounded reference model is not
   currently verified;
6. candidate-independent requirement elicitation and annotation remain a
   provenance-controlled empirical process;
7. concrete hash collision resistance is external; and
8. model-to-implementation refinement is not claimed.

These standard Lean principles are part of Lean's ordinary trusted logical
environment. The report does not describe them as “no axioms,” and it does not
confuse their use with an unproved protocol-security assumption.

## What remains after the theorem core

The remaining work is no longer a missing algebraic proof of the central
impossibility/certificate claims. It is boundary closure and evidence:

1. implement or validate the raw `.spthy` parser-to-reference-model bridge;
2. supply unrestricted Tamarin universal lemmas for signer origin, freshness
   uniqueness, compromise boundaries, and forbidden traces (the bounded
   enumerated alternative is now proved);
3. make unsupported terms, equations, and destructors return `unknown`, which
   the gate treats as rejection;
4. bind requirement, contract, candidate, evidence, prover version, and verdict
   hashes in the production certificate; and
5. execute the frozen natural-candidate, 2×2 mutation, intervention, and OOD
   experiments separately from the formal claims.

The primary path does not introduce a new general protocol DSL. Candidates
remain native Tamarin; only the small candidate-independent contract and
proof-evidence language are formalized.
