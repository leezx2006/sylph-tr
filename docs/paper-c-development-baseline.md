# Paper C development baseline

This worktree isolates the model-to-implementation refinement work from the
dirty primary checkout.

## Workspace

- branch: `codex/paper-c-refinement`
- baseline commit: `ee995ffc586b4285ce21f389110e5274317d7ff2`
- primary checkout: `D:\sylph-tr`
- imported local areas: refinement integration, semantic adequacy support,
  current Protocol DSL/compiler files, research notes, and focused tests

The ignored 236 MB pinned upstream cache was not duplicated. For local audit
or generator experiments, use the verified cache at:

```text
D:\sylph-tr\third_party\protocol-verification-refinement\upstream
```

The source-controlled provenance and acquisition code remain in this
worktree, so a clean environment can materialize its own cache later.

## First development increment

`tamigloo-v1.0.0-structural-v0` replaces the previous name-only regular
expression check with a machine-readable, content-addressed profile and a
conservative structural inspector. It mirrors the upstream rule categories
that are directly visible in `TamarinToTamigloo.hs`:

- setup rules have one `Setup_<Role>` conclusion, no actions, no state
  premise, and literal conclusion terms;
- state rules consume setup/state and produce `St_<Role>_<Step>`;
- state rules use one role;
- all used roles have a valid setup rule;
- setup/state facts contain a first run identifier term.

The report deliberately lists dimensions that are not enforced yet. Passing
this profile is not equivalent to upstream generator success.

## Baseline validation

- refinement tests before increment: 11 passed
- Protocol DSL tests: 38 passed
- semantic adequacy tests: 18 passed
- pinned upstream DH model: structural profile passed during the local audit
- canonical Sylph-TR challenge/response model: profile rejected as expected
  because it uses backend-independent `State_*` facts

Real Stack, Tamarin, Gobra, and VeriFast execution remains blocked until the
toolchain is installed or containerized.
