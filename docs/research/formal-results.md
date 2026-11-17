# Formal core of semantic adequacy certification

This note states the claims that the implementation can support without
overstating natural-language equivalence.

The single end-to-end conclusion is:

\[
Supported_F(A)\land ValidEvidence(A)\land Accept(Cert)
\Longrightarrow Adeq^{bounded}_{C_R}(A).
\]

`Supported_F` is not a Python-parser-success bit: it additionally requires
hash-valid source witnesses, a registered equational profile, and a
source-bound passing Tamarin parse/wellformedness attestation. `ValidEvidence`
contains the remaining artifact and oracle bindings. `Accept(Cert)` is the
conjunction of exact `PASS` verdicts. No theorem identifies the conclusion with
unrestricted natural-language meaning, full Tamarin semantics, or implementation
security.

The implementation publishes three disjoint claim records: (i) the Lean
impossibility result for gates factoring through the declared `E`; (ii) measured
bypass for concrete named baselines; and (iii) conditional bounded soundness of
the independent certificate. Evidence for one record is not substituted for
another.

## Setting

Let a generated artifact be (A=(M,\Phi)), where (M) is a symbolic
transition system and (\Phi) is the set of generated security properties.
Let (R) be the source requirement. An independently authored finite
observation basis is

\[
B_R=\{o_1,\ldots,o_n\}.
\]

Each (o_i) is a decidable predicate over a bounded representation of (A):
roles, message/session bindings, fresh origins, state linearity,
cryptographic checks, action observations, property strength, positive traces,
and compromise scope. Define

\[
\operatorname{Adeq}_{B_R}(A) \triangleq
\bigwedge_{o\in B_R} o(A).
\]

This is contract-relative adequacy. It is deliberately not equivalence between
arbitrary natural language and Tamarin semantics.

## Proposition 1: prover success does not imply contract adequacy

There exist (R,M,\Phi,B_R) such that

\[
M\models\Phi \quad\land\quad \neg\operatorname{Adeq}_{B_R}(M,\Phi).
\]

### Witness

In the persisted natural `Minimal_HashChain` generation, (M) emits no action
facts. Every generated property is an all-traces implication over `Check`,
`FinalKey`, `Key`, or `Success` at trace timepoints. Tamarin verifies all six
properties. The independent contract contains action-producer coverage and a
verified positive trace; both fail. The source, verifier log, requirement, and
reference model are hash-bound by `natural-retrospective-v1-manifest.json`.

This proposition is existential. It makes no claim about prevalence.

## Lemma 1: unproduced-action vacuity

Let (E) be an action fact symbol. If no rule of (M) emits (E(\bar{x})) in
its action list, then for every trace (\tau\) of (M), every tuple
(\bar{v}), and every timepoint (i),

\[
\tau\not\models E(\bar{v})@i.
\]

Consequently, every formula of the form

\[
\forall\bar{x},i.\ E(\bar{x})@i \Rightarrow \psi
\]

is true in (M), independent of (\psi).

### Proof

Tamarin trace events are generated only by facts in a rule's
`--[ ... ]->` action list. Premise and conclusion facts describe multiset
state and do not create timestamped trace actions. With no producer for (E),
induction over rule applications shows that no trace position contains an
(E)-event. Therefore the implication antecedent is false for every valuation,
and the implication is true. ∎

### Corollary

Action-name consistency is insufficient. A candidate may reuse the same token
in model state and property actions while changing its semantic channel. A
sound bounded gate must check producer location, not only spelling and arity.

## Proposition 2: correlated deletion preserves an interface relation

Let an action interface require a fact (F(r_1,r_2,d)) in (M), and let a
generated property reference the same arity-three fact. Let (C(M,\Phi))
denote the ordinary consistency check that every property action has a model
producer of matching name and arity.

Define:

- (\mu_M): replace (F(r_1,r_2,d)) by (F(r_1,r_2)) in the model only;
- (\mu_\Phi): make the same replacement in the property only;
- (\mu_J=(\mu_M,\mu_\Phi)): apply both replacements.

Then

\[
\neg C(\mu_M(M),\Phi),\qquad
\neg C(M,\mu_\Phi(\Phi)),\qquad
C(\mu_M(M),\mu_\Phi(\Phi)).
\]

### Proof

Either one-sided mutation creates an arity mismatch between producer and use.
The joint mutation restores equal name and arity. It does not restore the
requirement-relevant binding (d), so a contract obligation requiring the same
semantic slot in both observations fails. ∎

The development experiment instantiates this construction in symmetric,
signature, and public-key families. All six one-sided controls are rejected by
the Typed DSL; all three joint mutations pass the static interface; two of the
three are fully verified by Tamarin; all three fail the independent contract.

## Theorem 1: bounded certificate soundness

Assume:

1. the candidate representation consumed by each obligation evaluator is the
   same hash-bound representation compiled and verified;
2. every obligation evaluator (e_o) is sound for its documented bounded
   predicate (o), i.e., (e_o(A)=\textsf{pass}\Rightarrow o(A));
3. the certificate accepts iff all evaluators pass.

Then certificate acceptance implies

\[
\operatorname{Cert}_{B_R}(A)=\textsf{accept}
\Rightarrow
\operatorname{Adeq}_{B_R}(A).
\]

### Proof

Acceptance implies (e_o(A)=\textsf{pass}) for every (o\in B_R). By
assumption 2, every (o(A)) holds. Conjunction introduction gives
(\bigwedge_{o\in B_R}o(A)). Hash binding in assumption 1 prevents the proof,
certificate, and compiled model from referring to different candidates. ∎

### What the theorem does not say

- It does not prove that (B_R) is complete for (R).
- It does not prove computational cryptographic security.
- It does not transfer from the symbolic model to an implementation without a
  separate refinement argument.
- It does not make a candidate-informed or single-annotator (B_R) a valid
  publication oracle.

## Mutation-relative adequacy

For a declared applicable mutation family (\mathcal{F}_R), define

\[
\operatorname{Disc}_{\mathcal{F}_R}(B_R)
=
\bigwedge_{\mu\in\mathcal{F}_R}
\neg\operatorname{Adeq}_{B_R}(\mu(A_R)),
\]

where (A_R) is an independently checked gold artifact. A contract that
accepts (A_R) and satisfies this formula distinguishes the declared faults.
This is mutation adequacy, not completeness over all possible semantic errors.

## Oracle independence

Let (G) denote access to a generated candidate. The confirmatory oracle
condition is

\[
B_R \perp G \mid R,
\]

operationalized as two candidate-blind annotations, locked hashes, and
candidate-blind adjudication. The implementation records this provenance
separately from substantive contract pass. Candidate-informed retrospective
contracts may support debugging and existence case studies but are excluded
from confirmatory rates.

This conditional-independence expression is a study-design target, not a
consequence of packet blindness alone. The executable workflow enforces a
packet allowlist plus separate attestations for candidate, generator-context,
other-annotation access, and direct coordination. Protocol-family templates
constrain the obligation ontology and force explicit dispositions for `T+`,
`T-`, `B`, and `X`. Lean's `candidate_blind_not_error_independent` shows that
two candidate-blind oracles can agree perfectly while sharing the same wrong
interpretation. Agreement therefore measures reproducibility, not correctness.

## Native-observer extension conditions

The proposed typed-IR observer expansion is sound only under directional
translation-validation obligations.  Let `Tr_S` be raw-source Tamarin traces
and `Tr_I` the observer IR traces.

- Positive witness transfer requires `Tr_I subseteq Tr_S`: an IR witness must
  denote a real source execution.
- Universal forbidden-trace, binding, and exception transfer requires
  `Tr_S subseteq Tr_I`: every relevant source execution must be covered by the
  checked IR semantics.
- Exact trace equivalence is sufficient for both directions but is stronger
  than necessary.

The Lean theorems `positive_refinement_lift`, `universal_refinement_lift`, and
`trace_equivalence_supplies_both_directions` prove these claims.  The modular
support theorem additionally proves that a required `unknown`, unsupported, or
provenance-invalid component cannot be hidden by unrelated components.  For
acceptance actions, local binding soundness composes only when the enumerated
producer set covers every actual producer; `first_producer_is_not_complete`
is a machine-checked two-producer counterexample to first-match evaluation.

Candidate compromise exceptions must refine the external allowance in the
direction `CandidateExceptions subseteq AllowedExceptions`.  A trace admitted
only by the candidate is a widening witness and rejects containment.  Equality
after equation normalization is sound only under a `NormalizerSound` premise
for the exact versioned Tamarin equation profile.  Include closure equality is
machine-checked as exact hash equality; collision resistance remains external.

These results validate the architecture, not a not-yet-implemented unrestricted
raw `.spthy` parser.  The concrete parser, include resolver, normalizer, and
producer enumeration must emit replayable witnesses discharging these premises.
