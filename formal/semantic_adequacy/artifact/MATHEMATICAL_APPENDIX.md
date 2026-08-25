# Mathematical appendix: candidate-independent semantic adequacy

This appendix is the paper-facing statement of the Lean development.  Symbols
and claims are intentionally scoped so that machine checking is not confused
with natural-language completeness, unrestricted protocol verification, or
implementation security.

## A. Definitions and judgment boundary

Let a jointly generated artifact be

\[
A=(M,\Phi),
\]

where `M` is a protocol model and `Phi` is its generated property set.  Let
`R` be an external requirement and `Adeq_R(A)` the adequacy judgment relative
to that requirement.  For a declared endogenous observation

\[
E:A\to O,
\]

define

\[
A_1\equiv_E A_2 \quad\Longleftrightarrow\quad E(A_1)=E(A_2).
\]

A gate `G : A -> D` factors through `E` when

\[
\operatorname{FactorsThrough}(E,G)
\quad\Longleftrightarrow\quad
\exists g:O\to D.\ \forall A.\ G(A)=g(E(A)).
\]

The candidate-independent contract is

\[
C_R=(T^+,T^-,B,X),
\]

where `T+` denotes required observable traces, `T-` forbidden traces, `B`
identity/session/payload/freshness bindings, and `X` allowed compromise
exceptions.  The Lean definition is contract-relative:

\[
\operatorname{Adeq}_{C_R}(A)
=T^+(A)\land T^-(A)\land B(A)\land X(A).
\]

No theorem below identifies `Adeq_CR` with unrestricted natural-language
adequacy without an additional requirement-to-contract fidelity argument.

## B. T1 -- observation-relative indistinguishability

### Theorem T1.1: factorized-gate indistinguishability

For all types `A`, `O`, and `D`, observations `E : A -> O`, gates
`G : A -> D`, and artifacts `a1`, `a2`,

\[
\operatorname{FactorsThrough}(E,G)\land a_1\equiv_E a_2
\Longrightarrow G(a_1)=G(a_2).
\]

Proof.  Expand factorization to obtain `g` with `G(a)=g(E(a))`.  Substitute
`E(a1)=E(a2)` between the two factorization equalities.  Lean theorem:
`factorized_gate_indistinguishable`.

### Theorem T1.2: no perfect endogenous classifier

Assume `Adeq(a_g)`, `not Adeq(a_d)`, `a_g equiv_E a_d`, and a Boolean gate
`G` factors through `E`.  Then

\[
\neg\forall a.\ G(a)=\mathsf{true}\leftrightarrow\operatorname{Adeq}(a).
\]

Proof.  T1.1 forces the same gate result for `a_g` and `a_d`; perfect
classification requires different results, a contradiction.  Lean theorem:
`no_factorized_perfect_classifier`.

The distribution-valued result replaces `D` by an arbitrary distribution
representation and obtains equality of the complete output distributions.
This does not assume a particular probability library.  Lean theorem:
`factorized_randomized_gate_same_distribution`.

### Theorem T1.3: requirement-blind self-certification is impossible

If the same artifact is adequate for requirement `r1` but inadequate for
requirement `r2`, no gate whose input omits the requirement can be correct for
all requirements.  Lean theorem: `no_requirement_blind_perfect_gate`.

Boundary.  T1 does not quantify over every possible internal gate.  It applies
only to gates that factor through the explicitly declared `E`, or whose typed
input omits `R`.  A gate using an independent requirement anchor is not ruled
out.

## C. Executable 2 by 2 correlated-drift witness

The minimal payload witness records model arity, property arity, and verifier
result.  The coarse observation records schema success, type success, interface
consistency, and verifier result, but not the independently required payload
slot.

| Mutation | Model arity | Property arity | Interface | Verifier | Adequate |
|---|---:|---:|---|---|---|
| none | 3 | 3 | pass | pass | yes |
| model only | 2 | 3 | fail | pass | no |
| property only | 3 | 2 | fail | pass | no |
| joint | 2 | 2 | pass | pass | no |

Lean evaluates the table in `factorial_control`.  It also proves that gold and
joint-mutated artifacts are `E`-equivalent, that the joint artifact is
inadequate while verifier-successful, and that the typed joint mutation is
observation-preserving, verifier-preserving, and requirement-breaking.  The
principal results are `joint_payload_mutation_is_correlated_drift` and
`witness_defeats_every_coarse_perfect_gate`.

Boundary.  This is an existential counterexample family, not a prevalence
estimate and not a completeness claim over natural semantic errors.

## D. T2 -- fail-closed certificate composition

The verdict type is the closed enumeration

\[
V=\{pass,fail,unknown,missing,provenanceError\}.
\]

Acceptance is exact conjunction of five `pass` judgments: required traces,
forbidden traces, bindings, exceptions, and artifact binding.  Therefore any
non-pass component rejects.  This is proved separately by the five
`*_nonpass_rejected` theorems.

### Theorem T2: conditional component composition

Let each component satisfy

\[
e_i(A)=pass\Longrightarrow P_i(A),
\]

and let a passing artifact-binding component imply that all judgments refer to
the same artifact.  Then

\[
\operatorname{CertificateAccepts}(c)
\Longrightarrow
\operatorname{SameArtifact}(c)\land
\bigwedge_i P_i(A).
\]

Proof.  Exact acceptance exposes five equalities to `pass`.  Apply the five
component-soundness implications and introduce the conjunction.  Lean theorem:
`bounded_certificate_soundness`.

Boundary.  T2 is a composition theorem.  It does not manufacture the
soundness of each evaluator; T3--T8 discharge declared components or leave an
explicit premise.

## D.1 T11 -- conditions for extending the native observer

Let `TrS` be the raw-source trace predicate and `TrI` the typed-IR trace
predicate.  Existential positive-witness transfer needs `TrI` contained in
`TrS`; universal safety transfer needs `TrS` contained in `TrI`.  Exact trace
equivalence supplies both directions.  These directional results are proved by
`positive_refinement_lift`, `universal_refinement_lift`, and
`trace_equivalence_supplies_both_directions`.

For component-scoped support, every required component must be supported and
pass.  `modular_certificate_sound` derives every required component predicate,
while `required_unknown_rejected` proves fail-closed handling.  Acceptance
producer analysis uses a universal list checker plus an explicit completeness
condition from actual to observed producers.  `first_producer_is_not_complete`
exhibits a two-producer list whose first producer passes while universal
coverage fails.

Equation normalization has an explicit premise: equal normal forms imply
equality in the source equational profile.  Include closure binding establishes
exact equality of already-computed closure hashes.  Neither theorem proves an
arbitrary custom-equation normalizer or concrete hash collision resistance.

## E. T3 -- finite contract compilation preservation

The source language contains atoms, truth, falsehood, conjunction,
disjunction, negation, and implication.  The checker core removes implication
using `not p or q`.

### Theorem T3

For every Boolean valuation `v` and finite contract formula `f`,

\[
\operatorname{Eval}(\operatorname{compile}(f),v)
=\operatorname{Eval}(f,v).
\]

Proof.  Structural induction on `f`; the implication case follows from the
chosen Boolean definition and the two induction hypotheses.  Lean theorem:
`compile_contract_preserves`.

Boundary.  Atoms may denote bounded trace predicates, but the syntax is not a
formalization of arbitrary quantified Tamarin formulas.

## F. T4 -- consistent symbolic renaming

A `NameBijection` provides mutually inverse forward and backward maps over
symbolic public and fresh names.  Variables and fact/event tags remain
structural identifiers.

### Theorem T4

Renaming is injective, commutes with substitution, and preserves a trace
predicate when the predicate is transported contravariantly:

\[
\widehat P_\rho(\rho(\tau))\leftrightarrow P(\tau),
\qquad
\widehat P_\rho(\tau')=P(\rho^{-1}(\tau')).
\]

Proof.  First show `unrename(rename(t))=t` by structural induction on terms;
injectivity follows by applying `unrename`.  A second induction proves
substitution commutation.  Event and trace inverse lemmas then reduce the final
equivalence by rewriting.  Lean theorems: `unrename_rename_term`,
`rename_term_injective`, `rename_substitution_commutes`, and
`trace_predicate_renaming_invariant`.

Boundary.  This is alpha-like invariance for declared symbolic names.  It does
not permit inconsistent renaming, tag changes, variable-ABI changes, or
semantic changes to cryptographic constructors.

## G. T5 -- compromise-exception containment

An exception clause is a conjunction of atoms and an exception policy is a DNF
of clauses.  The executable checker accepts a candidate clause only when it
syntactically contains every atom of some allowed clause.  Hence the candidate
clause semantically implies that allowed clause.

### Theorem T5

For every valuation `v`, allowed DNF `X`, and candidate DNF `X'`,

\[
\operatorname{exceptionCheck}(X,X')=true
\Longrightarrow
(\llbracket X'\rrbracket_v\Rightarrow\llbracket X\rrbracket_v).
\]

Proof.  Induct over allowed clauses to establish soundness of atom containment,
then over candidate clauses to lift clause implication to DNF implication.
Lean theorems: `clause_implication_sound`, `dnf_implication_sound`, and
`exception_check_sound`.

The timed specialization interprets atoms as `Reveal` or `Corrupt` actions
strictly before a declared commit.  Lean theorem:
`trace_exception_containment_sound`.

Boundary.  The algorithm is sound but intentionally incomplete: a false check
does not imply semantic non-containment.  It covers only declared DNF atoms and
their timed interpretation.

## H. T6 -- positive witness replay

The reference fragment contains first-order terms, facts, rules,
substitutions, multiset-style linear consumption, persistent premises, and
action traces.  `performStep` is executable; `ValidStep` is relational.

### Theorem T6.1: executable-step soundness

\[
\operatorname{performStep}(M,s,w)=some(r)
\Longrightarrow
\operatorname{ValidStep}(M,s,w,r.state,r.actions).
\]

Proof.  Case-split on rule lookup and premise consumption and expose the
successful branch.  Lean theorem: `perform_step_sound`.

### Theorem T6.2: replay and existential-witness soundness

If replay succeeds for witness sequence `ws`, then it denotes a relationally
valid execution.  If a Boolean positive predicate also returns true on the
emitted trace, the replay is a sound existential trace witness:

\[
\operatorname{positiveCheck}(M,s,ws,P)=true
\Longrightarrow
\exists s',\tau.\operatorname{ValidExecution}(M,s,ws,s',\tau)
\land P(\tau)=true.
\]

Proof.  Induction on `ws`, using single-step soundness in the successor case.
Lean theorems: `replay_sound`, `positive_witness_sound`, and
`positive_check_sound`.

Boundary.  The reference semantics excludes unrestricted equational theories,
destructors, processes, and all raw Tamarin surface syntax not accepted by the
translation validator.

## I. T7 -- identity, session, payload, and freshness binding

A `PayloadBridge` selects (1) a receive premise, (2) a signed container path,
(3) a field path within the signed body, and (4) a commit action argument.  The
checker accepts only when the selected signed field and commit argument are
the same term.

### Theorem T7.1: local bridge soundness

\[
\operatorname{payloadBridgeCheck}(M,b)=true
\Longrightarrow
\exists r,d.\operatorname{SignedField}(r,b,d)
\land\operatorname{CommitArgument}(r,b,d).
\]

Path resolution commutes with substitution.  Consequently, when the selected
rule executes, the emitted commit argument is the instantiated selected signed
field.  Lean theorems: `payload_bridge_check_sound`,
`resolved_signed_payload_is_protected`, and
`payload_bridge_execution_sound`.

### Theorem T7.2: four-slot structural soundness

The slot checker applies T7.1 independently to identity, session, payload, and
freshness.  Its conjunction is sound for all four declared witnesses.  Lean
theorems: `semantic_bindings_check_sound` and
`cross_rule_semantic_bindings_check_sound`.

### Theorem T7.3: cross-rule freshness origin

For a generator rule, acceptance requires equality between a linear premise
selected as the fresh source and the argument of a `FreshOrigin` action.  On an
accepted execution, that emitted action contains the instantiated fresh term.
Lean theorems: `fresh_generator_check_sound` and
`fresh_generator_execution_sound`.

The production bridge translation-validates the selected raw premise as
Tamarin's built-in `Fr`.  A separate all-traces Tamarin lemma connects
`FreshOrigin(n)@j` to `Commit(...,n)@i` with `j<i`.

Boundary.  Structural equality of signed and committed fields does not by
itself prove authentic signer origin, injective agreement, freshness
uniqueness, or the global temporal relation.  Those are separate universal
trace obligations.

## J. T8 -- certificate acceptance soundness

### Theorem T8.1: complete bounded universal checking

Let `W` be a finite candidate-independent witness alphabet and `k` a declared
step bound.  `wordsUpTo(W,k)` enumerates every witness sequence of length at
most `k` whose elements belong to `W`.  If every successfully replayed word
satisfies `Safe`, then every relationally valid bounded execution satisfies
`Safe`:

\[
\operatorname{boundedUniversalCheck}(M,s,W,k,Safe)=true
\Longrightarrow
\forall s',\tau.\operatorname{BoundedExecution}(M,s,W,k,s',\tau)
\Rightarrow Safe(\tau)=true.
\]

Proof.  First prove executable replay complete for relational executions by
induction.  Prove word-enumeration coverage by induction on words and bounds.
Membership plus list-wide Boolean acceptance yields safety of the chosen word;
replay completeness rewrites it to the relational trace.  Lean theorems:
`replay_complete`, `word_over_alphabet_mem_exact`,
`word_over_alphabet_mem_up_to`, and `bounded_universal_check_sound`.

### Theorem T8.2: closed bounded certificate

Acceptance of `completeBoundedCertificateCheck` implies a valid positive
witness, valid four-slot bindings, exception containment, safety of every
bounded execution, and artifact-hash equality.  No external verifier premise
is used for this finite universe.  Lean theorem:
`complete_bounded_certificate_sound`.

### Theorem T8.3: conditional unrestricted composition

For unrestricted Tamarin, the certificate carries a Boolean universal-verifier
result and the theorem requires the explicit premise

\[
universalVerified=true\Longrightarrow forbiddenTracesExcluded.
\]

Under that premise, certificate acceptance implies the five certified
obligations.  Lean theorem: `executable_certificate_sound`.

Boundary.  T8.2 is unconditional only inside the finite reference universe.
T8.3 does not prove Tamarin itself sound and does not verify the complete raw
`.spthy` parser or normalization semantics.

## K. T9 -- rejection of covered correlated drift

A typed mutation is correlated drift when it is joint,
observation-preserving, verifier-preserving, and requirement-breaking.  A
checker is sound when acceptance implies the declared adequacy predicate.

### Theorem T9

For an applicable correlated mutation `mu : a -> a'`,

\[
\operatorname{CheckerSound}(Adeq,Accept)
\land\operatorname{CorrelatedDrift}(\mu,E,V,Adeq)
\land Adeq(a)
\Longrightarrow Accept(a')\ne true.
\]

Proof.  Requirement breaking gives `not Adeq(a')`; checker soundness makes
acceptance contradictory.  Lean theorems:
`sound_checker_rejects_inadequate` and
`covered_correlated_drift_rejected`.

Boundary.  The theorem quantifies over applicable members of a declared
mutation family.  It does not prove that the mutation family is complete for
natural errors.

## L. Supporting results

### Hash mismatch rejection

`HashBound` is conjunction of symbolic equality for requirement, contract,
candidate, compiler, prover, and verdict hashes.  Candidate-hash inequality
therefore implies failure of `HashBound`.  Lean theorem:
`candidate_hash_mismatch_not_bound`.  Collision resistance of SHA-256 remains
an external cryptographic assumption.

### Unproduced-action vacuity

If no generated trace contains event `e`, then every trace implication guarded
by occurrence of `e` holds, regardless of its consequent.  Lean theorem:
`unproduced_action_vacuity`.  The raw bridge must establish that an action is
indeed unproduced; token-name similarity is insufficient.

### Candidate-blind typed interface

`CandidateBlindOracle` has type `Requirement -> Contract`; its constructor has
no candidate argument.  `candidate_blind_extensional_noninterference` captures
this extensional fact.  It does not prove human blindness, process isolation,
or absence of external-state leakage.

`InterpretationCorrect` separately relates a candidate-blind oracle to an
external gold interpretation. The axiom-free theorem
`candidate_blind_not_error_independent` constructs two candidate-blind oracles
that agree on every requirement yet are both wrong. Thus candidate blindness,
inter-annotator agreement, interpretation correctness, and error independence
are four distinct notions.

### Final bounded production guarantee

`supported_valid_accept_implies_bounded_adequacy` states the exact public
guarantee:

```text
Supported_F(A) and ValidEvidence(A) and Accept(Cert)
  -> Adeq_bounded_CR(A).
```

The theorem assumes the documented per-evaluator refinement implications.
The concrete Python canonical-IR builder, source witnesses, registered equation
profile, and real-Tamarin attestation discharge or expose those premises at the
engineering boundary; they are not silently proved by the theorem.

## M. Proof-status summary

| Obligation | Status | Principal Lean evidence | Exact boundary |
|---|---|---|---|
| T1 | `PROVED-LEAN` | factorized and requirement-blind impossibility | relative to declared observation/input |
| T2 | `PROVED-LEAN` | fail-closed and component composition | component soundness premises explicit |
| T3 | `PROVED-LEAN` | compiler preservation | finite Boolean formula language |
| T4 | `PROVED-LEAN` | bijective renaming invariance | structural tags and variables fixed |
| T5 | `PROVED-LEAN` | DNF exception containment | sound, incomplete declared atoms |
| T6 | `PROVED-LEAN-BOUNDED` | replay and positive witness | reference fragment only |
| T7 | `PROVED-LEAN-BOUNDED` | four-slot and fresh-origin bridges | global authentication remains universal |
| T8a | `PROVED-LEAN-BOUNDED` | complete bounded certificate | finite alphabet and bound |
| T8b | `CONDITIONAL-PROVED-LEAN` | unrestricted composition | Tamarin soundness premise |
| T9 | `PROVED-LEAN` | covered-drift rejection | declared applicable mutation family |
| T10 | `CONDITIONAL-PROVED-LEAN` | final three-antecedent bounded guarantee | concrete parser/evaluator refinement and TCB |

The authoritative machine-readable mapping is `../proof-manifest.json`; the
authoritative kernel audit is `../SemanticAdequacyAudit.lean`.
