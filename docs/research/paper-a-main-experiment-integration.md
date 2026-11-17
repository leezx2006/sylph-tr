# Paper A main experiment: Paper B and Sylph-TR integration

Status: preconfirmatory engineering runs completed on 2026-08-23 and
2026-08-24. This document separates executable evidence from the prerequisites
of a publication-grade confirmatory experiment.

## Shared experimental boundary

The three project layers now have distinct responsibilities:

| Layer | Responsibility | Must not be used as ground truth for |
|---|---|---|
| Paper B generation/search | produce and repair a candidate under a fixed budget | requirement adequacy |
| Sylph-TR workflow | preserve prompts, model calls, DSL, source, Tamarin output, budgets, and terminal state | the Paper A verdict |
| Paper A certification | independently replay the private requirement contract and compute strict success | generator quality beyond the declared contract |

The production connection now runs inside
`src/sylph_tr/obligations/workflow.py` and is independently recomputed by
`src/sylph_tr/benchmark/workflow_projection.py`. Paper B hands the final
native `.spthy` and complete verification report to
`sylph_tr.adequacy.api.certify_native_candidate`; it does not trust the
workflow's top-level `accepted` flag:

```text
paper_b_gates_passed
tamarin_verification_passed
paper_a_decision = PASS
strict_success = all three conditions
```

The `detect_only` condition rejects a Paper A failure without another repair
round. The `feedback` condition may return only bounded opaque diagnostic codes
to Paper B; it never returns the private contract. The certification binds
requirement, contract, source, Tamarin version/executable, parse transcript and
wellformedness transcript, and the projection rejects certification or artifact
tampering.

The production server also accepts optional dual-annotation
`semantic_oracle_evidence`. It validates the evidence against the exact
contract before scheduling a workflow. Both the private contract and its
evidence are excluded from the model-visible input allowlist. The feedback
condition receives only failed obligation diagnostics; post-hoc certification
is recomputed for every condition from the private oracle.

The runtime verifier executes `--parse-only` and
`--precompute-only --quit-on-warning` in addition to normal lemma verification,
archives deterministic gzip transcripts, and builds the source-bound Paper A
attestation. The older `adequacy/workflow_bridge.py` remains only for replaying
the frozen 2026-08-23 preconfirmatory experiment and is not production
eligible. Neither path claims a full DSL-to-Tamarin trace-preservation theorem.

## Executed preconfirmatory run

The resumable, no-filter runner is
`tools/research/run_semantic_feedback_main_experiment.py`. The frozen inputs are:

- public schedule: `benchmarks/semantic-drift/preconfirmatory-main-v1-public.json`;
- private contracts: `artifacts/research/preconfirmatory-main-v1-private.json`;
- design commitment: `benchmarks/semantic-drift/preconfirmatory-main-v1-commitment.json`.

The run used the configured production backend, `deepseek-chat`, Tamarin
1.12.0, six development protocol families, one seed, and three scheduled
conditions. It retained all 18 condition cells even when initialization failed.

Observed Stage-0 result:

| Measurement | Result |
|---|---:|
| frozen-candidate initialization blocks | 6 |
| replayable initial candidates | 0 |
| initialization model calls | 13 |
| initialization tokens | 153,254 |
| initialization Tamarin calls | 0 |
| initialization wall time | 183.062 s |
| retained condition cells | 18 / 18 |

Five blocks failed deterministic Typed DSL validation after the one allowed
candidate attempt. One failed requirement-analysis validation because a
security goal was duplicated. Consequently, no treatment workflow ran and the
all-zero paired comparison contains no evidence for or against the adequacy
feedback effect. It is evidence that the complete scheduling, freezing,
failure-retention, accounting, and analysis path is executable, and that
Stage-0 candidate attrition is presently the blocking production defect.

The hash-bound evidence is under
`artifacts/research/preconfirmatory-main-v1/`:

- `RUN-MANIFEST.json`: environment, release, model, Tamarin, prompt, corpus,
  graph, repository, and no-filter policy;
- `initial-candidates.jsonl`: one record for every initialization block;
- `workflows/*/initialization.json`: complete raw production workflows;
- `RESULT-SET.json` and `records.jsonl`: all scheduled cells;
- `ANALYSIS.json`: clustered bootstrap and exact paired comparison;
- `COST.json`: initialization and condition costs separated;
- `ARTIFACT-HASHES.json`: SHA-256 inventory;
- `REPORT.md`: concise read-only report.

No provider currency total is inferred because the API response did not bind an
immutable price schedule.

## Native-Tamarin gate-bypass development run

The 2026-08-24 run reused the six hash-bound v2 initialization records and set
the explicit runner option `--generation-path native_tamarin`. This disables
only the Sylph-TR static/DSL constraint-routing decision before Tamarin. It does
not convert `unknown` to `pass`, change Tamarin's verdict, expose the private
oracle, skip failed cells, or bypass the final Paper-A adequacy gate.

Evidence is under
`artifacts/research/preconfirmatory-native-tamarin-v1/`. The frozen initial
candidate file is hash-bound in `RUN-MANIFEST.json`; no initialization or
condition cell was regenerated during the final report-only replay.

| Measurement | Result |
|---|---:|
| scheduled condition cells | 18 |
| replayable frozen initial candidates | 3 / 6 |
| cells with an available source | 9 / 18 |
| cells reaching real Tamarin | 9 / 18 |
| Tamarin calls | 9 |
| independently verified prover-pass cells | 0 / 18 |
| accepted or strict-success cells | 0 / 18 |
| feedback-condition model calls | 11 |
| condition tokens | 62,692 |

The bypass therefore removed pre-verifier attrition for every available source:
the earlier comparable run made zero condition-stage Tamarin calls, whereas
this run made one real call for each of the nine executable condition cells.
It did not remove the verifier-success floor. The symmetric candidate failed
wellformedness with an unbound-variable classification. The public-key
candidate also failed wellformedness. The one-time-challenge candidate passed
syntax/wellformedness and its existential trace, but property verification
timed out and was recorded as `unknown`; it was not counted as prover success.

All nine Paper-A workflow bridges self-verify and every file listed in
`ARTIFACT-HASHES.json` matches its recorded SHA-256. Because there are zero
prover-pass cells, the feedback-effect claim is `not_evaluated`: the all-zero
risk difference, confidence interval, and McNemar result are a floor effect,
not evidence that the conditions are equivalent.

## GPT-5.6-sol native-source follow-up

A separate development follow-up removed the remaining source-generation
dependency. GPT-5.6-sol read only the six public requirement packets, directly
generated six native `.spthy` files, and committed the public packet and source
hashes before any Tamarin result existed. The generation attestation records no
access to private contracts/oracles, reference candidates, or Protocol DSL.

The generic Tamarin endpoint then checked each source without invoking the
generation workflow. Round 1 produced four complete verifier passes. The two
failures were wellformedness errors caused by receiver rules attempting to
derive signing private keys. The exact Tamarin diagnostics were returned to the
same model; it replaced private-key pattern matching with public-key signature
verification and retained both source versions and hashes. Round 2 produced:

| Measurement | Result |
|---|---:|
| native sources scheduled | 6 |
| syntax accepted | 6 / 6 |
| wellformed | 6 / 6 |
| exists-trace verified | 6 / 6 |
| declared security property verified | 6 / 6 |
| complete pipeline pass | 6 / 6 |

The complete evidence is under
`artifacts/research/gpt56-sol-native-tamarin-v1/`. The round-2 result hash is
`e6324c100c73506b268195a063e0284e3efeb2d9d0a1c75ebf8b64f674debe7b`.
This removes the prover-success floor for the development corpus, but it does
not establish requirement adequacy: these six verified candidates are now the
input population for Paper A's candidate-independent certification experiment.

## Reproduction

With the production backend available locally:

```powershell
python tools/research/run_semantic_feedback_main_experiment.py `
  --public-design benchmarks/semantic-drift/preconfirmatory-main-v2-public.json `
  --private-oracle artifacts/research/preconfirmatory-main-v2-private.json `
  --output artifacts/research/preconfirmatory-native-tamarin-v1 `
  --base-url http://127.0.0.1:8788 `
  --frozen-initial-candidates artifacts/research/preconfirmatory-main-v2-final/initial-candidates.jsonl `
  --generation-path native_tamarin `
  --resume
```

`--resume` never resubmits a completed initialization or condition cell. It
revalidates the frozen manifest and regenerates all derived tables and hashes.

## Confirmatory blockers

This run is deliberately labelled `preconfirmatory_development`. It does not
satisfy the frozen main-experiment gate because:

1. only one real model provider is configured, not four model classes;
2. the six contracts are development contracts, not candidate-blind drafts
   from two independent human annotators with adjudication evidence;
3. there are six development families, not at least eight families with two
   entirely held-out OOD families;
4. only three of six initial candidates were replayable, and none of the nine
   resulting condition cells produced an independently verified prover pass;
5. the planned confirmatory corpus requires at least 160 frozen requirements,
   at least three seeds, equal budgets, and a precommitted price schedule.

Until these conditions are met, project documents must not call this a
confirmatory main result or use it to estimate natural drift prevalence. The
next engineering milestone is to reduce Stage-0 invalid-candidate attrition on
a separate development set, freeze the fix, and only then create a new blind
confirmatory commitment.
