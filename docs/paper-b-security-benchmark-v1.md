# Paper-B Security Benchmark v1

## Scope and release status

This release replaces model well-formedness as the primary endpoint with
proof-backed protocol security. It is a calibrated seed release, not yet a
conference-ready frozen dataset. The six generation tasks and six paired repair
mutations are mechanically sealed and Tamarin-calibrated. Independent expert
review is still pending for every scored task. A Needham–Schroeder–Lowe task is
kept as a non-primary stress case because its hidden automatic authentication
proof does not converge under the fixed 120-second budget.

## A. Protocol generation subset

The model receives only the record in `generation/public/tasks.jsonl`:

- natural-language requirements;
- roles and message flow;
- allowed cryptographic operations;
- visible compromise conditions;
- the event interface that a result must implement.

The evaluator alone can read `generation/private/<task-id>/`, containing the
hidden threat model, hidden property oracle, hidden Tamarin lemmas, semantic
contract, expert-review state, and reference Tamarin model. Prompt construction
must fail closed if a private key such as `property_ast`, `reference_model`,
`expected_verdict`, or `oracle` appears anywhere in a public record.

The primary endpoint for a generated model is the conjunction:

1. the honest trace is reachable;
2. every mandatory hidden security lemma is proved by Tamarin;
3. candidate-bound semantic-fidelity checks pass.

Parse success, well-formedness, and event presence are diagnostics, not success
criteria.

## B. Vulnerability repair subset

Each repair task exposes the same requirements plus one defective Tamarin
model. Its private record binds:

- the mutation class;
- the exact changed rule or rules and their source spans;
- expected Tamarin verdicts;
- the Tamarin counterexample evidence;
- a complete correct reference model and unified repair patch;
- the review state.

The seed mutations cover reusable state/replay, direct password disclosure,
private-key disclosure, plaintext leakage, identity misbinding, and incomplete
signed-DH transcript binding.

A repair succeeds only if the repaired model proves executability and all
security goals while preserving the public protocol requirements. Merely
removing a failing event or making the honest trace unreachable is counted as
an invalid repair.

### Bounded semantic-preservation certificate

Repair acceptance now requires a hash-bound certificate over the same frozen
requirement packet before and after intervention. The certificate re-evaluates
every mandatory semantic-contract obligation, preserves every obligation that
was already satisfied before repair, retains the visible event interface, and
re-runs all hidden executability and security lemmas. Formally, the implemented
endpoint establishes only:

```text
Preserve_C(before, after)
  = no previously satisfied C-obligation regresses
  and after satisfies every mandatory C-obligation
  and the visible action interface remains present
  and hidden executability is re-proved
  and hidden security goals are re-proved.
```

This is contract-relative preservation over the benchmark's finite AST-lite
fragment. It is not unrestricted equivalence with natural language.

## Causal localization endpoints

Attack-graph output is compared against hidden mutated-rule ground truth. The
reported endpoints are rule precision, rule recall, F1, exact rule-set match,
Top-1/3/5 fault hit, and whether the selected rollback occurs no later than the
known fault-introduction action. The backwards graph remains a conservative
may-slice: high recall does not imply a unique or minimal root cause.

For mutations that alter multiple coordinated rules, all changed rules form the
ground-truth set. This prevents a broad slice from receiving full credit merely
because it contains one relevant rule.

The slice is named a **conservative attack-relevance range**, never a root
cause. Tamarin's textual proof script can omit an instantiated trigger rule and
can expose derived names such as `Send_case_2`; the evaluator therefore binds
formula-named action events to their producer rules and normalizes derived case
names to declared rules. A causal record is emitted only when an actual scoped
intervention lies inside the relevance range, changes the hidden mutation
footprint, turns every observed falsified lemma into `verified`, and passes the
bounded semantic-preservation certificate. This establishes mutation-relative
sufficiency, not necessity, uniqueness, or minimality.

## Experimental protocol

- Freeze the benchmark manifest before model evaluation.
- Give the generator only public records; retain private paths in a separate
  evaluator process or access-controlled filesystem.
- Use repeated runs and report task-level paired outcomes, not individual lemma
  rows as independent samples.
- Compare post-hoc generation, online constraints, and post-hoc plus online
  Tamarin-guided repair under equal model and tool budgets.
- Report pass@1, pass@k, verifier calls, wall time, token usage when available,
  repair iterations, and causal-localization metrics.
- Treat timeout and unknown as inconclusive failures, never as verified.
- Publish both aggregate results and per-task verdicts, including failed and
  excluded cases.

## Publication gates

Before a security-conference submission, the seed release must be extended and
then frozen only after: two independent protocol experts review each task and
oracle; real TLS/Noise/SIGMA/holder-binding/stateful-authorization families are
added with independently authored references; exact and near-duplicate
contamination checks are run against training/RAG sources; mutation operators
are stratified by vulnerability class; and a second verifier or manual proof
audit checks a sample of Tamarin outcomes.
