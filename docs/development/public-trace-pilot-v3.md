# Public trace pilot v3: offline preparation

This package prepares two **public development candidates of one proposed
SignedChallenge protocol**. It runs the actual requirement elaborator,
canonical compiler and independent source/target gate. It does not invoke a
model, Lean, Tamarin, a network service, or a runtime capability subprocess.
It never confirms a requirement or grants final acceptance.

The source fixture comes from the existing public structured-review and
existing-protocol handoff tests. The new package is under
`benchmarks/public-trace-pilot-v3/`; it does not modify those tests or historical
experiment data. The complete prose, structured requirement draft, action
plan, expected outcomes, proposed budgets and blank observation format are
stored there. Both candidates are public development data, excluded from
hidden benchmark evaluation and unsuitable as evidence of generalization.

## Frozen proposed protocol

The source names Alice and Bob, a fresh Bob challenge, an ordered transcript
containing both identities and that challenge, registered symbolic signature
verification, owner-only linear PendingChallenge state, Running/Commit events,
an executable run, and injective agreement. The source explicitly retains an
active Dolev–Yao network, no private-key compromise, repeatable key registration
and concurrent repeated protocol executions. There is no added session bound,
single-registration restriction or network scheduling assumption.

The requirement draft explicitly declares Bob's local reconstructed transcript.
The action plan compares that transcript with the received transcript before
acceptance. This is the current public model-existing fixture's local binding;
it does not assert natural-language entailment or substitute for human review.
All drafts and reports have `user_confirmed=false`.

## Candidates and observations

| Candidate | Actual offline execution | Expected discovery layer | What remains unobserved |
| --- | --- | --- | --- |
| `signed-challenge-positive` | Elaborate the draft, compile the supplied public plan, parse actual target, independently check source/target obligations | The finite source/target gate passes | Real Lean evaluation in this preparation command, Tamarin execution/security proofs, independent fidelity and strict acceptance |
| `signed-challenge-persistent-target-fault` | Reuse exactly the same source/environment/plan; change both actual `State_PendingChallenge` target facts to persistent facts | `source.event_compilation`, with `event_compilation.state_routes`, before the proof queue | A Tamarin replay counterexample; no negative proof is submitted after the gate rejects |

The fault changes one semantic property: the target no longer consumes the
pending challenge on acceptance. Under ordinary multiset semantics this permits
reusing state and a recorded response for another Commit. That explanation is
a replay hypothesis, **not an observed Tamarin attack trace**. The frozen
injective-agreement goal, requirement environment, source operations, equality
restriction and no-compromise threat model remain unchanged.

The negative is a deliberate lowerer fault injection, not a newly registered
source protocol and not a claimed natural failure of the canonical compiler.
The command first preserves the complete unmodified compiler output. It then
recomputes the mutated model hash and rebuilds codegen units by parsing the
actual mutated text. Both the finite syntax parser and metadata crosscheck
pass. Rejection therefore tests actual source/target state persistence, rather
than a missing hash or stale codegen metadata. Other intermediate compiler
records (`rule_ast`, `scoped_ir`, reports) remain visibly pre-fault records;
they are not claimed to describe the mutated target or used as proof authority.

Pure lowering is neither a Lean theorem instance nor a trace proof. Existing
refinement obligations remain subject to the production strict policy. The
command does not clear blockers, construct confirmation/proof receipts, or
issue an execution-ready workflow. `all_offline_expectations_met=true` means
only that the two specified gate observations matched; `ready` and `accepted`
remain false.

## Read-only preflight

The preflight mirrors the host's process, `.env`, `.env.local`, and explicit
`SYLPH_TR_ENV_FILE` set-if-absent order using only allowlisted non-secret keys.
It does not mutate the process environment. Remote configuration locations
are not inspected. It records presence of configured public catalog/manifest
paths but never loads their contents or a legacy corpus. With missing public
configuration the effective pilot scope is `atomic_only`. Even present files
remain unvalidated and do not enable retrieval.

On Windows, WSL distribution versions are read from the current user's
registration database without starting WSL. WSL1 is explicitly not accepted as
an approved hard-bound proof runtime. WSL2 registration alone also does not
prove working memory enforcement, executable identity, or runtime readiness.
An existing resource-limit log is inventoried by hash as historical evidence
only. A fresh bounded-runtime/memory capability check is still required before
real proof execution. The preflight does not run that probe or assume the
previous machine configuration is still current.

Model account readiness, paid cost caps, fresh proof-runtime checks and human
confirmation are unresolved by design. No model weights are downloaded,
services restarted, distributions converted, or experiments resumed.

## Reproduce the preparation

From the repository root, choose an output directory that does not exist:

```powershell
$env:PYTHONUTF8 = '1'
D:\sylph-tr\.venv\Scripts\python.exe tools/evaluation/prepare_public_trace_pilot.py --output D:\sylph-tr\.local\public-trace-pilot-v3-dry-run-NEW
D:\sylph-tr\.venv\Scripts\python.exe -m pytest tests/unit/test_public_trace_pilot.py -q
```

The CLI has no `--execute` mode and returns a nonzero exit if either offline
gate differs from the declared expectation. Existing output directories are
rejected. It writes the full preparation report, original compiler projection,
elaborated requirement draft, both actual target models and a file-hash index.
The report binds source/plan/environment/model identities and current source
and Lean-definition files; it cannot inherit old experiment results. The
official Core entry is `tests.unit.test_public_trace_pilot`.

The regression uses forbidden network, subprocess, Lean-discovery and prover
substitutes while exercising the actual compiler and independent checker. It
also checks the identical frozen source and safety goal, updated target hashes
and metadata, unexpected-gate failure, environment precedence, missing trust,
WSL readiness boundaries, output preservation and path confinement.

## Future real experiment plan — not executable through this command

Use the ordinary source-bound, user-confirmed HTTP workflow after a separate
authorization. No new standalone real-experiment runner is supplied here.
Before launching, obtain a fresh approved tool/runtime identity and enforced
memory capability, validate the selected provider/account, set an actual cost
cap, and confirm the drafted requirement. If public RAG is used, configure and
validate its trusted catalog and manifest; otherwise explicitly choose atomic
assistance and record that condition. Revalidate kernel/refinement support for
the current exact source and model; do not assume this fixture clears it.

The manifest proposes at most 3 model requests per case / 6 total, 90 seconds
per request; at most 2 Tamarin calls per case / 4 total, 120 seconds each,
concurrency 1 and an enforced 4096 MiB limit; and at most 3 Lean calls per case,
30 seconds each. Those are **unauthorized planning limits**, not incurred costs.
The 4500 output-token target is not a provider-exact or monetary cap unless
the selected provider enforces it. The source/target-rejected negative must
stop before Lean/prover dispatch, so the maximum budgets are not targets to
consume. No automatic retries or requirement-changing repairs are planned.

For a future model-based run, do not supply the hand-authored answer plan as
generation context. It is a public reference preparation fixture. Record the
actual newly generated plan and its hashes, run the positive candidate through
all normal gates, and derive the negative target fault from that exact admitted
output only if the planned fault's preconditions still hold. Otherwise report
the candidate incompatible; do not rewrite the experiment silently. Source
changes require renewed review and confirmation.

Record per-stage fidelity/support/compilation/refinement/execution/security/
strict-acceptance statuses in `result-template.json`, with actual runtime and
artifact identities, requests, timings, resources and failure reason. Preserve
unknown, timeout, cancelled, unsupported, mismatch, missing-authority and budget
outcomes as failures or unresolved results. A raw positive Tamarin result does
not discharge unfinished refinement or independent fidelity. Lexical source
coverage is not a natural-language entailment proof.
