# Trusted computing base and non-claims

## Kernel-checked layer

The proof sources are checked by Lean 4.33.0.  No source file contains a custom
`axiom`, `sorry`, `admit`, `unsafe` declaration, or `native_decide`.  The audit
contains 90 reported results:

- 54 do not depend on any axioms;
- 31 use Lean's standard `propext` only;
- 4 use `propext` and `Quot.sound`;
- 1 timed-exception specialization uses `propext`, `Classical.choice`, and
  `Quot.sound`;
- 0 use a project-defined axiom or proof placeholder.

These dependency counts are checked from the actual output of
`#print axioms`, not inferred from proof scripts.

## Explicit trusted components

1. Lean's kernel, code generator used to run Lean, and the pinned Lean
   distribution.
2. The ordinary Lean logical principles listed above.
3. For the conditional unrestricted theorem only, the premise that a successful
   Tamarin universal proof implies the represented trace property.
4. The Python NativeFragment parser, canonical-IR constructor, source-witness
   validator, and their per-evaluator refinement obligations.
5. The Tamarin parser/wellformedness checker and the exact registered built-in
   equational profile bound into the canonical observation.
6. Correct computation and collision resistance of concrete SHA-256 hashes;
   Lean proves equality/mismatch consequences for already computed values.
7. Candidate-independent requirement elicitation, dual annotation,
   adjudication, and provenance isolation.

## Fail-closed engineering boundary

The production bridge accepts only the supported syntax, hash-valid source
witnesses, a registered equation profile, and source-bound real-Tamarin
front-end evidence. Custom equations without a registered profile, unresolved
includes, process syntax, missing evidence,
truncated prover output, hash mismatch, an unrecognized proof transcript, or an
unsupported term returns `unknown`, `missing`, `fail`, or `provenance_error`.
None is coerced to pass.

This behavior is implementation-test evidence.  A full semantic-preservation
proof for the Python parser and all Tamarin surface syntax is not claimed.

## Claims explicitly not made

- all internal gates are vulnerable;
- mutation testing is complete for natural semantic errors;
- verifier success implies requirement adequacy;
- the independent contract completely captures unrestricted natural language;
- candidate blindness or annotator agreement implies error independence;
- the bounded reference semantics is unrestricted Tamarin;
- the local four-slot bridge alone proves injective agreement, authentic peer
  origin, freshness uniqueness, or compromise-sensitive security;
- a Tamarin proof establishes implementation or computational cryptographic
  security;
- tests or successful examples are mathematical proofs;
- empirical prevalence, generalization, or intervention effectiveness follows
  from the formal development.

## Boundary-reduction roadmap

The strongest next formal steps are: prove or translation-validate a larger raw
Tamarin fragment; add independent all-traces lemmas for signer origin,
agreement, freshness uniqueness, replay, and compromise scope; and formally
relate the production evaluator schema to the Lean certificate types.  Natural
language fidelity and natural-error prevalence remain empirical/process
questions even after these steps.
