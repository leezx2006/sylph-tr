# Bounded signed authentication examples

These are newly authored development fixtures, not LLM generations, blind-test
tasks, full standards models, or certified protocols. They share the same
noninjective authentication goal and explicit signer/verifier identities.

- `normal`: Bob generates a fresh challenge and stores it in linear state.
  Alice signs both identities and the challenge; Bob consumes state, verifies,
  and commits. The expected machine results are executability, agreement, and
  actual-trigger reachability all verified.
- `unbound-challenge`: the declared and implemented transcript deliberately
  omits the challenge while the authentication events still observe it. The
  expected result is an authentication attack, with both reachability goals
  still verified. No repair or goal weakening is performed by the runner.

Both cases explicitly select at-most-once key initialization and an exact key
pair. Existing compiler-refinement blockers remain active. No reviewer or
certificate is created; strict acceptance is expected to remain false.

From the repository directory, use a **new output directory on each execution**:

```powershell
python -B tools/evaluation/verify_bounded_signature_profile.py --requirement examples/bounded-signature-v1/normal/requirement.json --plan examples/bounded-signature-v1/normal/plan.json --output artifacts/bounded-signature-v1-20260907/repro-normal --expect-security verified --timeout 60
python -B tools/evaluation/verify_bounded_signature_profile.py --requirement examples/bounded-signature-v1/unbound-challenge/requirement.json --plan examples/bounded-signature-v1/unbound-challenge/plan.json --output artifacts/bounded-signature-v1-20260907/repro-unbound-challenge --expect-security falsified --timeout 60
```

The runner reuses the existing Tamarin 1.12.0 / Maude 3.2.1 launcher and canonical
pipeline, with an independent proof store. An expected falsified security goal
is a successful **negative control**, never a successful secure protocol.
