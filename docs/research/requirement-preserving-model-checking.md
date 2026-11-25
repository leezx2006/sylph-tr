# Requirement-preserving model checking: questions and evidence plan

The [six-workpackage implementation](research-workpackages-v1.md) adds actual
current-v3 benign controls, two-error correction replay, local V13 transcript
semantics and mandatory candidate-instance declarations. Its scope remains
smaller than a whole-contract checker or arbitrary repair soundness theorem.

The research object is the relation between a frozen source contract, its actual
action plan and an actual model candidate. A correction restores a declaration
already required by that source. Strengthening an unsafe source protocol is a
separate, explicitly authorized redesign problem.

## Falsifiable questions

| Question | Candidate contribution to test | Formal part | Empirical part | Evidence that would refute the useful claim |
|---|---|---|---|---|
| RQ1: Does source-based independent checking detect modeling deviations while retaining valid representations? | Complete finite source/actual-target obligations, checked representation mappings and candidate-bound evidence | Existing scoped V6 run simulation/reflection and formula correspondence; new local sorted-alpha/whole-indexed-inventory equalities | Same actual model bytes across parser/metadata/source/kernel arms; benign variations and preregistered deviations; historical real failures and independent public tasks separately | High legitimate rejection, deviations missed by all checks, or no useful additional discrimination beyond the parser on independent tasks |
| RQ2: Does contract correction recover actual failures without changing the requested protocol? | Three host-owned edit templates driven by structured failure evidence and independently checked actual deltas | Scoped edit-footprint/comparison lemmas and complete post-check; no equivalence demanded with an erroneous parent | Identical parent and first feedback under no repair/generic feedback/contract repair, equal total call budgets | Few applicable failures, increased false acceptance, no recovery advantage, or latency/clarification cost exceeding saved work |

These are candidate contributions, not novelty conclusions. Integration of RAG,
LoRA, Lean or Tamarin and counts of tests are not measures of research impact.
Natural-language entailment, arbitrary protocol repair and search completeness
are not established. Unmeasured human effort remains `null/not_measured`.

## Closely related primary sources

Checked on 2026-10-26. This is a scoped comparison, not a systematic literature
review and does not support a “first” or “state of the art” claim.

| Primary work | What it establishes/addresses | Relation and remaining comparison |
|---|---|---|
| [Alive2, PLDI 2021](https://web.ist.utl.pt/nuno.lopes/pubs/alive2-pldi21.pdf) | Bounded translation validation of LLVM IR transformations | Validation per candidate is established technique. Our distinct proposed object is preservation of frozen protocol obligations; Alive2's semantics/proofs/results do not transfer to our parser or DSL. |
| [Interactive Program Synthesis, Le et al.](https://arxiv.org/abs/1703.03539) | Incremental synthesis, step-based formulation and feedback-driven intent refinement | Typed clarification and source-bound proposals fit this established setting. User effort requires a new measured task study. |
| [Combinatorial sketching, ASPLOS 2006](https://people.eecs.berkeley.edu/~sseshia/pubs/b2hd-solar-asplos06.html) and [PSKETCH, PLDI 2008](https://people.csail.mit.edu/asolar/papers/Solar-LezamaJB08.pdf) | Sketch completion and counterexample-guided candidate refinement | Failure-guided template iteration is a restricted engineering use. The current loop is not a general CEGIS solver with complete counterexample learning. |
| [SAPIC, Kremer–Künnemann](https://members.loria.fr/skremer/files/Papers/KK-sp14.pdf) and [official SAPIC+ documentation](https://tamarin-prover.com/manual/master/book/006_protocol-specification-processes.html) | Stateful high-level protocol processes and translation to MSR | This is a close semantic-translation baseline. Our independent actual-artifact checks do not inherit SAPIC's proof, and full source/official-Tamarin correspondence remains open. |
| [Knowledge-Based Automated Repair of Authentication Protocols, FM 2014](https://www.cse.msu.edu/tart/sites/default/files/publications/files/2023-10/fm14.pdf) | Protocol repair against epistemic authentication properties while preserving healthy behavior | That work changes a faulty protocol to satisfy a property. Our correction restores missing frozen modeling obligations; do not conflate the two repair contracts. |
| [Provably Repairing ISO/IEC 9798, author manuscript](https://people.cispa.io/cas.cremers/downloads/papers/BCM2013-iso9798-JCS.pdf) | Analysis, design corrections and machine-checked results for standard authentication protocols | Motivates useful public tasks and a real-security comparison. Current development variants do not reproduce those results or establish standard compliance. |
| [Sound Verification: Design to Interoperable Implementations](https://arxiv.org/abs/2212.04171) | Tamarin models connected to implementation proofs through generated I/O specifications | A stronger downstream semantic connection than our current claim; a kernel-checked encoded model does not imply implementation security. |
| [RFC-driven attack synthesis](https://arxiv.org/abs/2202.09470) | Extracting protocol state machines from specification documents for attack synthesis | Relevant upstream specification problem; successful attack analysis must be counted separately from successful secure-protocol generation. |

Tool-native executability checks matter: the [Tamarin modeling guide](https://tamarin-prover.com/manual/master/book/010_modeling-issues.html)
demonstrates vacuous safety when an intended receive state is unreachable.
Our positive criteria therefore require both executability and all frozen goals,
plus source correspondence and independent fidelity for strict acceptance.

## Experiment separation and analysis

1. Controlled representation/fault interventions test mechanisms. Renaming,
   derived variants and cross-role compositions of SignedChallenge are one
   exposed ancestor, not independent protocols.
2. Historical real outputs retain original model, prompt, source and logs. A
   current checker replay measures classification under the new checker; it is
   not a fresh model run or current generation success rate.
3. Independent public tasks require sufficient source, explicit threat/goals,
   lineage/exposure review and confirmed input before the complete pipeline.
   Missing prerequisites stay in the reported funnel.

Register the task/parent as statistical unit, fixed seeds and budgets, first
attempt/retry distinction and every exclusion before dispatch. Keep unsupported,
invalid input, timeout, unknown, cancellation and tool failure in the registered
denominator as separate outcomes. Descriptive paired counts are appropriate for
the present small sample; no significance, generalization or speedup claim is
justified. Independent labels cannot be generated solely by the checker being
evaluated. Human task time and decisions need a later prospective user study.

The generation comparison fixes the same source/model/RAG/budget and changes
only output representation. Repair arms share the exact erroneous parent and
initial diagnostic. Contract-only ablations execute in isolated experiments;
they do not disable the production strict verdict. Generic feedback/model arms
remain unexecuted until specifically authorized with an identified provider.

## Remaining proof and execution obligations

V6 already contains forward finite-run simulation, reverse reflection when
every actual rule is covered, and recursive property correspondence. To transfer
target safety to source safety, all source behaviors must be covered and the
actual target-safety premise must hold. Neither an encoded equality nor a
nonempty example supplies that premise. JSON/schema-to-named AST correctness,
official Tamarin semantics, unsupported feature coverage, concrete authentication
and independent natural-language fidelity remain explicit obligations.

The canonical search path still checks draft/sealed prefixes after materializing
the full candidate. Earlier partial-plan pruning requires an immutable committed
block/completion relation and sound impossibility evidence for every permitted
completion. Missing future producers remain open. This iteration does not claim
early-pruning speedup or complete search; current certified pruning is retained.

The TCB includes Python parsing, normalization and binding, shared types and
symbol allocation, independent obligation implementation, Lean kernel/runtime,
host process supervision, external tool semantics and independent reviewers.
Shared parser/type code is a common-mode failure risk. Hashes provide identity;
test doubles, `#eval` results, process receipts and Lean proof terms have different
authority. A V6 inventory/execution receipt must never alone clear refinement.

## Paper argument and next falsification steps

The paper should proceed from a real modeling failure and frozen intent, to the
source language and check relation, then local correction contract, formal
scope, actual-artifact binding, fair evaluations and failure analysis. Put scope
tables, rejected representations, negative results, latency and source gaps in
the main evaluation, not only the appendix. Include a replayable artifact with
exact input/checker/tool identities and failure logs.

Current offline work can establish mechanism behavior and auditability. A
claim of practical reduction in modeling labor still needs complete independent
public tasks, budget-matched real generation/repair comparisons, real Tamarin
executability/security on the actual models and a prospective user study.
If those show little applicability or benefit, narrow or reject the practical
claim rather than lowering the success criteria.
