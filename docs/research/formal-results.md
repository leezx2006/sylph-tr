# Formal core of semantic adequacy certification

This note states the claims that the implementation can support without
overstating natural-language equivalence.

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

## Theorem E1: indistinguishability under a declared endogenous abstraction

Fix a requirement (R), an artifact domain `\mathcal A`, and a declared
observation abstraction

\[
E:\mathcal A\rightarrow\mathcal O,
\qquad
E(A)=(Schema(A),Types(A),Interface(A),Verify(A)).
\]

Define (A_1\equiv_E A_2) iff (E(A_1)=E(A_2)). Let a deterministic
acceptance gate (G) factor only through this abstraction: there exists a
function `g:\mathcal O\rightarrow\{accept,reject\}` such that

\[
G=g\circ E.
\]

If there are (A_1,A_2\in\mathcal A) with

\[
A_1\equiv_E A_2
\quad\land\quad
Adeq_R(A_1)\ne Adeq_R(A_2),
\]

then (G) cannot correctly classify both artifacts with respect to
(Adeq_R).

### Proof

From (A_1\equiv_E A_2), (E(A_1)=E(A_2)). Applying the same deterministic
function (g) to equal inputs gives

\[
G(A_1)=g(E(A_1))=g(E(A_2))=G(A_2).
\]

But the required adequacy labels differ. A single common gate output therefore
disagrees with at least one label. ∎

### Scope and failure boundary

This is an information-limitation result for the named (E), not a claim that
joint drift defeats every internal gate. It does not apply when a gate observes
additional binding-sensitive structure, consumes an independently authored
requirement contract, or does not factor through (E). A randomized gate needs
a separate distributional error statement. `Verify(A)` is the declared verdict
summary, not the complete proof object or unrestricted source semantics.

The executable abstraction is versioned as
`sylph-tr.paper-a.endogenous-observation/1.0` in
`src/sylph_tr/adequacy/observations.py`.

### Executable witness W1

`correlated_same_type_binding_witness` starts from a symmetric transport model
that carries two fresh same-typed messages, required payload `M` and `Decoy`.
The adequate artifact emits and specifies `Sent(Alice,Bob,M)` and
`Delivered(Alice,Bob,M)`. The drifted artifact jointly substitutes `Decoy` in
the model action observations and generated properties while leaving the
encrypted tuple, declarations, action names, arities, argument types, property
kinds, and transition shapes unchanged.

For both artifacts, Tamarin 1.12.0 verifies the `executable` and
`delivery_authentication` lemmas. Under the versioned (E), their observations
are equal. The independent payload-binding contract accepts the first artifact
and rejects the second. The sources, raw verifier logs, projections,
certificates, and hashes are stored under
`artifacts/research/e-equivalence-witness-v1/`.

This witness is existential development evidence. It does not estimate natural
frequency, and its conclusion is limited to the declared (E).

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

This arity-changing construction illustrates correlated repair of one interface
relation, but it is not the (E)-equivalent witness used by Theorem E1. W1
above preserves the declared schema/type/interface projection.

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
