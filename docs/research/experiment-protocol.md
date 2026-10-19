# Prospective experiment protocol

Status: **design and preparation; no new real model or Tamarin experiment is
reported here**. The immediate public smoke protocol and result template are
already frozen in `benchmarks/public-trace-pilot-v3/`. Keep their identities and
budgets; never mark an unconfirmed draft as accepted.

## Questions and comparison units

Measure requirement fidelity, supported compilation, executable models, security
outcomes and strict acceptance separately. The main unit is a frozen protocol
requirement and threat/goal contract, paired across conditions. An unsafe input
is correctly analyzed when the required attack is found; that is not successful
generation of a safe protocol. Report unsupported inputs in the denominator and
as a separate coverage measure, rather than silently removing difficult cases.

Proposed comparisons include closed-book versus explicit Hybrid RAG, candidate
search with versus without checked pruning, and repair with versus without the
host correction templates. Before any ablation, implement and test its switch,
freeze all other budgets and goals, and verify the switch actually changes
execution. These are planned controls, not claims that every switch already
exists. Never disable the strict acceptance gate as an experimental advantage.

The historical 51-pair RAG comparison supplied default Hybrid context to both
arms; it is an augmentation comparison, not a valid closed-book control. Keep
its original record and label. Public SignedChallenge fixtures are development
cases, not independent evidence of generalization.

## Freeze before running

Record source commit plus dirty tree hash, export manifest, split/case hashes,
provider/model revision, prompt/operator versions, trusted catalogue identity,
Lean/Tamarin/Maude versions, proof-runtime enforcement, seeds where supported,
sampling settings, request limits, output-token estimates, monetary cap and wall
time. Do not promise deterministic model replay when the provider does not.

Separate development, validation and held-out families before tuning. Enforce
both identifier and source/protocol-family contamination checks at retrieval and
generation boundaries. Private answers, reviewer keys and sealed holdouts stay
outside the public repository and model context. Publish the split procedure
and permissible hashes without leaking the answers.

## Outcomes and reporting

Preserve one row per case/condition/repeat, including failure and cancellation.
Record source fidelity and user confirmation; support/admission; compilation and
refinement; actual tool status; executability; each required property; independent
fidelity; final acceptance; request/tool counts; measured elapsed/resource usage;
provider-reported usage when available; and the exact reason for each failure.
Use the public pilot result template for the two-case pilot, then freeze a
versioned extension before a larger study.

Publish paired differences and uncertainty intervals at the case level. For
repeated stochastic trials, report both case-level aggregation and within-case
variation; avoid treating correlated trials as independent protocols. Choose
repeat counts and the analysis method before observing results. Do not select
the best run after the fact. Report timeout/unknown/tool-error separately and
never relabel them as attacks or successes.

## Real-run prerequisites

Require renewed user confirmation of source-bound requirements, available
independent fidelity reviewers/trust roots, a configured provider account and
explicit total cost cap, supported bounded Tamarin execution, fresh tool identity,
and the exact admitted refinement scope. Missing prerequisites remain blockers.
The current offline pilot cannot issue model requests, real prover runs or final
acceptance. Keep its intended failure layer distinct from an actual protocol
counterexample observed by Tamarin.
