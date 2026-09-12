# Paper B development status

Updated: 2026-08-23

## Isolated development baseline

- Worktree: `C:\Users\Leezx\Documents\ChatGPT\论文B\sylph-tr-paper-b`
- Branch: `codex/paper-b-semantic-core`
- Baseline commit: `ee995ffc586b4285ce21f389110e5274317d7ff2`
- Source worktree `D:\sylph-tr` remains untouched and dirty user changes were not staged, reset, or overwritten.

The isolated worktree keeps the full repository so imports, compiler behavior,
search code, and API tests remain executable.  The following small local
research inputs were also copied from the current source worktree:

- `docs/research/`
- `benchmarks/semantic-drift/`
- `knowledge_base/sources/sylph-tr-phase2-models/`

The unrelated 276 MB CrypFormBench upstream snapshot was intentionally not
copied.  Tests whose sole input is that ignored snapshot remain an environment
exception, not a Paper B regression.

## Implemented vertical slice

### Shared semantic core

`src/sylph_tr/generation/semantic_core.py` now owns pure judgments for:

- state owner plus explicit `access_roles`;
- state declaration capability/lifecycle metadata;
- state produce/consume authorization;
- terminal versus dangling-linear lifecycle endings;
- state interface signatures based on declared field positions and types;
- ordered-subsequence witness checks;
- transport-independent structured semantic diagnostics.

The module has no dependency on JSON Schema, an LLM SDK, online persistence,
or Tamarin rendering.

### Batch validator integration

The Protocol DSL now uses the shared core for state declarations, access,
lifecycle endings, interface signatures, and witness subsequences.  It also:

- preserves explicit terminal states instead of deleting them as unobservable;
- permits actionless internal transitions;
- requires at least one canonical honest-trace witness;
- permits additional focused witnesses that are ordered subsequences;
- rejects unauthorized state access and consumption after terminal state.

### Online kernel integration

`AddState` now carries explicit `access_roles` and `terminal` fields.  The same
metadata is preserved in `Sigma` and independently recomputed from `A`.
`AddTransition` and `FillStatePayload` call the shared capability judgment and
reject terminal consumption immediately.

### Sound completion boundary

The online operation language now contains `Finish`.  Supporting APIs are:

- `can_finish(state)`;
- `diagnose_stuck(state)`;
- `Finish` authorization and application.

`Finish` is exposed only when:

1. all static generation obligations are closed;
2. the projected complete Protocol DSL passes the batch validator;
3. the state has not already finished.

The finished state is immutable through normal online actions and records:

- the validated Protocol DSL hash;
- the complete batch-validation hash;
- the Finish action signature.

Security obligations that require the external verifier are recorded as
deferred verifier obligations; they are not falsely closed by static Finish.

## Verification status

All commands were run with this worktree's `src` first on `PYTHONPATH`, because
the machine also has an editable import pointing at `D:\sylph-tr\src`.

- Focused online/DSL/codegen suite: 43/43 passed.
- Search group after copying the relevant phase-2 model sources: 108/108 passed.
- API group: 59/59 passed.
- Core group: 193 passed; 5 failed only because the intentionally omitted
  CrypFormBench upstream snapshot was absent.
- Online Finish ledger replay and state-integrity checks pass.

## Remaining P0 work

1. Replace global `Gamma.variables[name]` with stable transition-local binder
   identities and add alpha-renaming property tests.
2. Extract typed-term and constructability judgments so batch `_type_of` and
   online `_validate_typed_term` no longer duplicate rules.
3. Return parameterized typed actions/holes, not only operation kinds.
4. Deterministically linearize gold DSL fixtures into action sequences and
   measure false pruning at every prefix.
5. Add a production closed-API typed-hole adapter; the current production path
   still generates a whole DSL before batch validation.
6. Make beam/backtracking consume the online action kernel rather than whole
   candidate patches.

The next safest slice is local binder identity plus alpha-renaming invariance,
because it removes a known semantic mismatch before production integration.

## Lean 4 mechanical verification

A dependency-free Lean 4.33.0 project now lives in `formal/`.  Its clean build
checks 30 theorem declarations across five modules.  The main results cover
alpha-renaming for the finite typed-term fragment, state-interface invariance,
incremental and repair preservation, batch-gated Finish soundness, ranked
bounded prefix tolerance, decidable typed-hole pruning, adequacy boundaries,
lexicographic repair termination, and the conditional trace/end-to-end chains.

The source contains no `sorry`, `admit`, or project-defined axiom.  This does
not close the Python refinement or actual DSL-to-Tamarin simulation proof.
Detailed theorem mapping and formula iterations are recorded in
`docs/research/lean4-formal-verification-report.md`.
