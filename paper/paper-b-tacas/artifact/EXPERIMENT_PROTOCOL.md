# V6 proof-endpoint experiment protocol

The full matrix retains 40 held-out tasks, ten protocol families, six methods,
and three repetitions: 720 workflows. The endpoint change and provider
substitution postdate the V4 freeze, so V6 is explicitly exploratory. Its frozen
manifest hash is `7f821fff7803c1dd3036b1d157eb92724ef64c3ab797f4e46eb7777bb8c835d9`.

The primary endpoint is:

```text
executability_proved AND security_goal_proved
```

Before candidate generation, the backend deterministically derives a typed
PropertyAST from the task-owned event interface and freezes its SHA-256 hash.
After base Tamarin acceptance it injects reserved `SylphTRB_` lemmas and runs
real Tamarin separately for every lemma. `executability_proved` requires the
exists-trace event-coverage lemma to be verified. `security_goal_proved` requires
every task-requested authentication, secrecy, and/or forward-secrecy lemma to be
verified. A falsified, timeout, tool-error, unknown, skipped, or missing proof
fails the endpoint and remains in the denominator.

`bounded_strict_completion = StaticGood AND ContractCovered AND
TamarinAccepted` is retained only as a secondary diagnostic. The property
endpoint is event-level: it does not assert that the frozen event interface is a
complete natural-language protocol oracle.

Per-workflow ceilings are 32 model calls, 500,000 observed provider tokens, 12
Tamarin calls, 5,400 seconds wall time, and 120 seconds per Tamarin call. Each
workflow writes its candidate, proof-injected source, property hash, per-lemma
verdict, attack evidence, provider ledger, and record hash. No result-dependent
prompt tuning or dropping of proof failures is permitted.

The five-task, one-repetition, six-method validation manifest contains 30 cells
and has hash `117b820be038c65166dc55c316e68fbb25dc279fe1cfb2d20aa84612a7d1434b`.
