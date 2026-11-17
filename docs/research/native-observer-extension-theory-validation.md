# Native Tamarin observer extension: theory validation

Status: Lean-checked architectural conditions; concrete parser/refinement implementation pending.

## Result

The proposed structural refactor is theoretically valid, but only after adding
four explicit conditions that were implicit in the engineering sketch:

1. Positive and universal obligations require opposite trace-refinement
   directions.
2. A component may be `not_required` only under a sound dependency judgment;
   every required `unknown` or provenance error rejects.
3. Acceptance binding is universal over all actual producer rules; checking a
   first match is unsound.
4. Equation normalization is trusted only through a versioned soundness
   premise, and candidate exceptions must be contained in the contract's
   allowed exceptions.

## Machine-checked theorem map

| Design decision | Formal statement | Lean theorem | Result |
|---|---|---|---|
| Positive witness | `Tr_IR subseteq Tr_source` transfers existence | `positive_refinement_lift` | PASS |
| Universal checks | `Tr_source subseteq Tr_IR` transfers safety | `universal_refinement_lift` | PASS |
| Exact preservation | trace equivalence supplies both inclusions | `trace_equivalence_supplies_both_directions` | PASS |
| Component UNKNOWN | required UNKNOWN cannot accept | `required_unknown_rejected` | PASS |
| Modular composition | acceptance implies all required predicates | `modular_certificate_sound` | PASS |
| Multiple producers | all enumerated passing producers are bound | `producer_coverage_check_sound` | PASS |
| Enumeration | complete observed set covers actual producers | `complete_producer_enumeration_lifts` | PASS |
| First-match defect | first producer can pass while another fails | `first_producer_is_not_complete` | PASS |
| Exception direction | a candidate-only trace refutes containment | `widened_exception_refutes_containment` | PASS |
| Equation profile | equal normal forms imply source equality | `normalized_equality_sound` | PASS, conditional on normalizer soundness |
| Include closure | passing closure check implies exact hash equality | `closure_binding_check_sound` | PASS, collision resistance external |

All eleven T11 results are axiom-free under Lean's audit.  The complete proof
package now audits 87 results: 53 axiom-free, 29 using `propext`, four using
`propext` plus `Quot.sound`, and one timed-exception specialization additionally
using `Classical.choice`.  There are no custom axioms or proof placeholders.

## Consequences for implementation

- Parse terms and formulas into an AST; a successful parse alone must never be
  treated as a trace-refinement proof.
- For positive traces, replay a source-bound witness or prove IR-to-source step
  simulation.
- For universal obligations, either rely on the exact hash-bound Tamarin lemma
  or prove source-to-IR coverage for the declared finite fragment.
- Enumerate every syntactic producer of each acceptance action.  This is a safe
  over-approximation; optional reachability pruning requires its own completeness
  argument.
- Treat `not_required` like a proof-relevant status: it needs a dependency
  witness showing that unsupported syntax cannot affect the obligation.
- Admit custom equations only through a registered, hash-bound normalizer with
  `NormalizerSound`; otherwise return `UNKNOWN`.
- Compare exception semantics as `candidate subseteq allowed`, never in the
  reverse direction.

## Remaining unproved boundary

The new Lean theorems validate the logical architecture but do not prove that a
future Python/Haskell parser correctly translates unrestricted Tamarin.  Full
soundness still needs, for each accepted source, a source/IR translation
witness, include-closure binding, equation-profile binding, complete producer
enumeration, and local evaluator refinement.  Arbitrary equations, process
syntax, unrestricted Tamarin semantics, natural-language-to-contract fidelity,
and symbolic-model-to-implementation security remain outside this theorem.
