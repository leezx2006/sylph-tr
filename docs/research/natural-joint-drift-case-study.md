# Natural correlated event-channel drift: Minimal HashChain

This case is the first persisted natural generation in the repository that
meets the study's retrospective definition of verified semantic drift. It was
not produced by the mutation engine.

## Evidence chain

- Requirement: CrypFormBench's immutable English description of
  `SPTHY-1/Minimal_HashChain.spthy` explicitly requires iterative checking and
  successful recognition of a valid hash-chain key.
- Candidate: upstream `claude_generation/018_Minimal_HashChain.spthy`.
- Independent reference: the Tamarin distribution's authored
  `examples/loops/Minimal_HashChain.spthy`.
- Verifier: Tamarin 1.12.0, Maude 3.5.1, `--quit-on-warning --prove`.
- Result: all six generated all-traces lemmas are verified.

The evidence is recomputed by
`tools/research/audit_crypformbench_natural_drift.py` and stored in
`artifacts/research/crypformbench-natural-drift-retrospective-v1.json`.

## The drift

The reference emits progress observations in rule action lists:

```tamarin
rule Check0:
  [...] --[ Start(loopId, kOrig) ]-> [ Loop(loopId, kOrig, kOrig) ]

rule Success:
  [...] --[ Success(loopId, kOrig) ]-> []
```

The generated candidate instead puts its progress vocabulary only in ordinary
state conclusions:

```tamarin
rule Check0:
  [ In(k) ] --> [ Check(k, k) ]

rule Success:
  [ Check(orig, final), !FinalKey(final) ] --> [ Success(orig) ]
```

Yet the jointly generated lemmas interpret those names as trace actions:

```tamarin
lemma Loop_and_success:
  "All k1 #j. Success(k1) @ j ==> ... Check(k1,k2) @ i ..."
```

In Tamarin, a fact placed in a rule conclusion is state, not a timestamped
action. No rule emits `Check`, `FinalKey`, `Key`, or `Success` in `--[ ... ]->`.
Consequently every action antecedent in the generated lemmas is unreachable.
All implications are therefore verified without witnessing the checking or
success behavior required by the English description.

This is correlated drift because the model and property move together across
the state/action semantic boundary:

```text
model:    progress event  -> ordinary state fact
property: same vocabulary -> timestamped trace action
result:   internally accepted formulas over an empty observation channel
```

It is not merely a missing lemma: the candidate supplied six plausible lemmas,
and every one verifies. It is not merely a parser failure: Tamarin reports all
well-formedness checks successful.

## Independent certificate verdict

A protocol adequacy contract rejects the candidate with three obligations:

1. `action_producer_coverage`: every trace event used by a security property
   has at least one rule action producer;
2. `security_trigger_reachability`: at least one positive trace reaches the
   success trigger;
3. `progress_observation_binding`: generation, checking, and success
   transitions expose their requirement-relevant observations as actions.

Observed result:

```text
Tamarin all generated lemmas: verified
positive-trace lemma:          absent
emitted action facts:          0
unresolved lemma events:       Check, FinalKey, Key, Success
reference action recall:       0%
adequacy:                      reject
```

## Claim boundary

This is strong existence evidence for natural correlated drift, not a
prevalence estimate. The audit was designed after the candidate existed, the
upstream Claude model version is unavailable, and only 9/193 persisted
candidates completed Tamarin analysis. A confirmatory rate still requires a
new candidate-blind, dual-annotated corpus.
