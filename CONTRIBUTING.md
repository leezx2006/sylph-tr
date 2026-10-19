# Contributing and reviewing

Read [REPRODUCING.md](REPRODUCING.md) and the [claim ledger](docs/research/claims.md).
The current licensing status is in [NOTICE.md](NOTICE.md); this document does
not grant a separate license or imply a contributor agreement.

Preserve unrelated working changes. Keep production code under `src/sylph_tr`,
tests in their current categories, public fixtures in `examples/` or explicit
public benchmark packages, and generated evidence under ignored `.local/` or
`artifacts/` directories. Do not edit frozen historical inputs or signed bytes
to make a test pass. Register each new test module in
`tools/testing/test-groups.json` and run `run_test_group.py check`.

For behavioral changes, add a reproducer that fails before the fix, exercise the
actual compiler/workflow when relevant, then run affected formal test groups.
Use `unknown`, `timeout`, cancellation and missing-resource outcomes honestly.
Do not relax attacker capabilities, goals, independent fidelity checks, user
confirmation, evidence identity, hidden-evaluation isolation or strict acceptance.

A review should include the problem, final behavior, exact validation commands,
source identity, resource assumptions and remaining limitations. Protocol
redesign requires a new confirmed requirement contract. A local pass or a
recomputed hash cannot promote stale proof/fidelity evidence.

Before upload, run the release preflight and inspect the changed file list.
Keep credentials and private benchmark answers out of issues, logs and commits.
Run real model/prover experiments only under explicit resource/cost authorization.
