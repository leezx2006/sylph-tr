# Direct LLM Generator Capability Report

Date: 2026-08-23

## Evaluated system

The evaluated path is the direct, action-level Tamarin generator:

1. the host fixes a natural-language request and a required-action contract;
2. the model receives one state-dependent, closed JSON Schema per turn;
3. the model proposes exactly one structured AST action;
4. local schema validation and the online semantic engine accept or reject it;
5. rejected proposals leave the state unchanged and their diagnostics are fed into the next turn;
6. `SealRule`, `Finish`, and stable branch rejection cross the Lean 4 boundary;
7. only a completed typed state is rendered into canonical `.spthy` source.

The model cannot emit raw Tamarin source into the trusted path and cannot call `RequireAction`. The host registers matching required actions after an accepted declaration and hides `Finish` until the external contract has been registered.

## Results

| Capability | Result | Evidence |
|---|---:|---|
| Valid bounded action sequence reaches canonical output | PASS | 5 model actions, 5 accepted proposals, completed state |
| Real Lean 4 boundary in the full loop | PASS | 2 kernel checks: `SealRule` and `Finish` |
| Invalid raw term recovery | PASS | proposal rejected, identical before/after state hash, diagnostic supplied on next turn |
| Host-owned contract cannot be weakened by the model | PASS | model-side `RequireAction` absent from schema and locally rejected |
| Premature `Finish` prevention | PASS | hidden until the required fact is declared and registered |
| Bounded failure | PASS | model-call and rejected-proposal budgets terminate without completing state |
| Nine stable error certificates agree with Lean | PASS | all nine certificate classes checked by the existing direct-engine suite |
| HTTP asynchronous workflow | PASS | POST, polling, progress snapshots, persistence, cancellation contract, canonical result |
| Existing benchmark API regression suite | PASS | 60 tests in the suite after isolating asynchronous provider mocks |
| Web build and server-rendered contract tests | PASS | production build; 4/4 rendered tests |
| Browser interaction and responsive layout | PASS | 1440x1000 and 390x844; no horizontal overflow; no console warnings/errors |
| Real DeepSeek minimal closed-fragment generation | PASS | 5 provider calls, 0 rejected proposals, 2 real Lean checks, canonical output |

## Commands used

```text
python -m unittest tests.test_direct_tamarin_generator tests.test_direct_tamarin_online
python -m unittest tests.test_benchmark_server
pnpm run build
pnpm run test:rendered
pnpm run lint
```

Lean was executed from `D:\Lean4\elan\bin\lake.exe` against the repository `formal` project.

The real provider evaluation reused `D:\sylph-tr\.env` through `SYLPH_TR_ENV_FILE`; the key was neither copied into the paper repository nor printed. The successful run used 8,598 total tokens (8,421 prompt, 177 completion, 896 cached) and produced source SHA-256 `115b308e07eb7af57967722c0394d21a626f2d88dce22c127b83e7e0ac685d1b`.

Two failed development runs are retained as negative evidence. Without embedding the closed schema in the fallback JSON prompt, DeepSeek returned a simplified nonconforming envelope. After receiving the schema, it declared the required fact but repeatedly selected the first declaration branch. Adding a state-derived recommended operation and ordering that branch first yielded the successful five-call trace. The recommendation does not bypass schema validation or Lean.

## Objective conclusion

The generator is operational as an engineering system: the loop, failure feedback, proof boundary, persistence, API, and user interface work together. The strongest currently justified claim is **proof-backed structural and semantic safety for the implemented direct-Tamarin fragment**.

This evaluation does **not** establish that a real LLM can reliably synthesize complex protocols from arbitrary natural language. The successful provider run covers a minimal closed-fragment theory. A held-out benchmark is still required to measure completion rate, proposal rejection rate, model calls, latency, token cost, Tamarin acceptance, and security-goal proof rate. It also does not turn Lean's structural theorems into a proof that the natural-language interpretation or security goals are complete.
