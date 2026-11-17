# When Verified Is Wrong: Semantic Adequacy for LLM-Generated Security Protocol Models

Status: development pilot, 2026-08-21. The numbers in this document are not
frozen-test results and must not be presented as final paper claims.

Update, 2026-08-23: Paper A certification is now connected to the production
Paper B/Sylph-TR generation workflow through a post-hoc, hash-bound bridge. A
real six-family, one-model preconfirmatory run completed with every scheduled
cell retained. All six frozen-candidate initializations failed before condition
replay (13 model calls, 153,254 tokens), so the run is integration and attrition
evidence only, not an intervention result. The complete boundary and artifact
map are in `docs/research/paper-a-main-experiment-integration.md`.

## Research question

An LLM receives a natural-language requirement `R` and jointly generates a
protocol model `M` and security properties `Phi`. Tamarin answers whether
`M |= Phi`; it does not answer whether `(M, Phi)` preserves `R`. The central
question is:

> How often do model and property drift in a correlated way that remains
> internally consistent and formally verified, and can a candidate-independent,
> attacker-aware requirement contract detect that drift?

The key distinction is between:

- validity: the artifact parses, type-checks, and is well formed;
- verification: Tamarin establishes `M |= Phi`;
- semantic adequacy: the model/property pair preserves independently declared
  requirement observations;
- oracle eligibility: the independent observations were authored without
  inspecting the candidate and adjudicated by two protocol annotators.

## Definitions

Let the generated artifact be `A = (M, Phi)`. Let `B_R` be a finite,
requirement-derived observation basis containing role, message, session,
cryptographic-check, security-strength, trace, and compromise-boundary
obligations. Let `Obs(A, B_R)` evaluate those obligations on the generated
artifact.

Semantic drift is present when:

```text
Valid(A) and not Obs(A, B_R).
```

Verified semantic drift is present when:

```text
Valid(A) and M |= Phi and not Obs(A, B_R).
```

For mutations `mu_M` and `mu_Phi`, correlated or joint drift is present when:

```text
Valid(mu_M(M), mu_Phi(Phi))
and mu_M(M) |= mu_Phi(Phi)
and not Obs((mu_M(M), mu_Phi(Phi)), B_R),
```

while at least one single-sided control is rejected or falsified. The last
condition makes the correlation testable instead of using “joint drift” as a
label for any two simultaneous mistakes.

The certificate is deliberately bounded. If every obligation in `B_R` holds
and all declared single-fault mutants in family `F_R` are killed, then the
artifact is adequate relative to `(B_R, F_R)`. This is not a proof of
natural-language equivalence and must not be described as one.

## Why this is security-protocol specific

Generic specification-faithfulness checks miss the observations that dominate
symbolic protocol security:

| Drift class | Requirement-relevant observation | Typical false assurance |
|---|---|---|
| payload/session erasure | the same nonce, transcript, key, or payload occurs in witness and trigger | “some send preceded some accept” replaces agreement on the session |
| role/peer swap | initiator, responder, and peer positions remain fixed | self-authentication or reversed authentication |
| check erasure | acceptance depends on MAC/signature/decryption validation | attacker-controlled input reaches an authenticated accept event |
| strength downgrade | injective/non-injective agreement, weak agreement, and aliveness remain distinct | replay resistance is silently reduced to peer existence |
| compromise broadening | exceptions match the stated corruption model and timing | almost every attack is excused by an unstated reveal |
| freshness reuse | fresh origin and session uniqueness remain bound | replayed material is treated as a new run |
| trace/vacuity drift | a complete honest execution reaches every security trigger | a universal lemma holds because its trigger is unreachable |
| attacker-model drift | Dolev-Yao capabilities and equations are preserved | verification is performed against a weaker attacker |

Tamarin itself recommends executability lemmas because an unreachable trigger
can make a security lemma vacuously true. Our problem is strictly broader: an
exist-trace lemma can also drift together with the action vocabulary and remain
provable.

## Reproducible development experiments

The implementation is in `src/sylph_tr/adequacy/`. The runner is:

```powershell
.\.venv-vector\Scripts\python.exe tools/research/run_semantic_drift_ablation.py `
  --vm --timeout-seconds 90 `
  --output artifacts/research/semantic-drift-pilot-v1-real-tamarin.json
```

Environment: Tamarin 1.12.0 and Maude 3.5.1 in the configured Oracle VirtualBox
Linux VM. The pilot contains symmetric encryption, signatures, and public-key
secrecy. It uses three gold artifacts and nineteen mutants. Six mutants are the
single-sided controls for the three correlated binding mutations.

| Measurement | Pilot result |
|---|---:|
| gold DSL and contract pass | 3 / 3 |
| gold Tamarin all-lemma verification | 3 / 3 |
| all mutants rejected by adequacy certificate | 19 / 19 |
| all mutants surviving Typed DSL + deterministic compilation | 13 / 19 |
| surviving mutants still fully verified by Tamarin | 11 / 13 |
| gold false-positive rate | 0 / 3 |

Among the thirteen static survivors, the verified-but-inadequate estimate is
84.6%; the Wilson 95% interval is 57.8%–95.7%. The interval is intentionally
wide because this is a small operator pilot.

The 2×2 payload-binding ablation is the strongest causal result:

| Model event drops `M` | Property event drops `M` | Typed DSL | Tamarin | Independent contract |
|---:|---:|---|---|---|
| no | no | pass | verified | pass |
| yes | no | reject: action arity mismatch | not run | reject |
| no | yes | reject: action arity mismatch | not run | reject |
| yes | yes | pass | verified for symmetric and signature cases | reject: missing payload binding |

The public-key secrecy joint mutant reaches Tamarin but its remaining secrecy
lemma is falsified. This negative result is retained rather than discarded:
joint drift is not guaranteed to evade the prover for every property family.

The extended development suite adds replay-resistant one-time state,
compromise-boundary secrecy, and signed Diffie–Hellman. Run it with:

```powershell
.\.venv-vector\Scripts\python.exe tools/research/run_semantic_drift_ablation.py `
  --suite extended --vm --timeout-seconds 120 `
  --output artifacts/research/semantic-drift-extended-v2-real-tamarin.json
```

| Measurement | Extended development result |
|---|---:|
| gold DSL, contract, and all-lemma Tamarin pass | 6 / 6 |
| all mutants rejected by adequacy certificate | 25 / 25 |
| mutants surviving Typed DSL + deterministic compilation | 19 / 25 |
| static survivors still fully verified by Tamarin | 16 / 19 |
| gold false-positive rate | 0 / 6 |

The verified-but-inadequate estimate among static survivors is 84.2%; the
Wilson 95% interval is 62.4%–94.5%. Three remaining static survivors are
analyzed and falsified rather than counted as verified. There are no Tamarin
errors or timeouts in the final run. These are still mutation results on a
development suite, not natural-error prevalence or frozen-test accuracy.

The same-candidate gate intervention now compares two final decisions while
holding the generated DSL and real Tamarin output fixed: prover-only acceptance
admits 16/25 semantic mutants, whereas prover-plus-contract admits 0/25; both
retain 6/6 gold models. This is a 64 percentage-point reduction in false
acceptance on the development mutation suite, not a 64-point increase in
natural generation accuracy. The derived, hash-bound table is in
`artifacts/research/semantic-drift-extended-v2-analysis.{json,md}`.

Building the extended suite exposed five compiler/DSL adequacy defects:
authentication strengths had collapsed, injective agreement lacked a unique
witness, arbitrary-base DH exponentiation was inexpressible, compromise
exceptions were partly ignored or temporally unconstrained, and fresh sorts
were lost across state facts. The repaired expressivity audit now has zero
known critical gaps, and real Tamarin verifies all six gold models. This
before/after result is useful engineering evidence but must not be evaluated on
the future frozen test set.

## Retrospective natural-output check

Two previously stored, accepted DeepSeek outputs for the development case
`tdsl-01-01` were audited without making new model calls. A name-independent
semantic slot identified “the nonce freshly created by Alice” and required the
same slot to flow through Alice's symmetric encryption, Bob's encrypted receive,
the complete trace, agreement events, and the secrecy secret. Both candidates
passed after replaying the historical DSL normalization.

This is a useful negative result: the mutation pilot demonstrates possibility
and detector sensitivity, but these two natural samples do not establish that
the error occurs naturally. The retrospective contract was designed after the
candidates existed (`candidate_model_access=true`), so neither output is marked
publication-eligible. The report is
`artifacts/research/natural-output-retrospective-v1.json`.

A second retrospective audit covers 193 persisted CrypFormBench generations:
100 upstream Claude outputs and 93 locally persisted `deepseek-chat` baseline/RAG
outputs. Real Tamarin completes analysis for only 9 candidates. Five of those
nine have at least one verified security lemma while a positive trace is absent
or falsified. One natural candidate, `018_Minimal_HashChain.spthy`, has all six
generated lemmas verified while emitting no action facts at all. Its lemmas
refer to `Check`, `FinalKey`, `Key`, and `Success` as timestamped trace events,
but the model creates them only as ordinary state facts. The independent
Tamarin reference emits an explicit progress interface, and the English task
requires successful hash-chain checking.

This is a natural instance of correlated event-channel drift: model progress
and property observations move together across Tamarin's state/action semantic
boundary, leaving every property antecedent unreachable. The raw-source
adequacy adapter rejects it on action-producer coverage and verified positive
trace. See `docs/research/natural-joint-drift-case-study.md` and
`artifacts/research/crypformbench-natural-drift-retrospective-v1.json`.

The audit remains candidate-informed, the upstream Claude version is unknown,
and 184/193 candidates do not complete Tamarin analysis. It proves natural
existence, not prevalence or model comparison.

## Certificate design

The current contract supports these independent obligation types:

- `action_binding`: a required typed term occurs in named model actions and
  named property events;
- `property_present` and `property_strength`;
- `transition_operator`: a receiver-side validation operation is present before
  acceptance;
- `secret_binding`;
- name-independent `semantic_slot` data-flow obligations and goal-text-based
  `goal_property` obligations;
- `compromise_scope`;
- `honest_trace_contains`.

`semantic_slot` can additionally require role-scoped observation actions while
ignoring their arbitrary symbolic names, and `transition_operator` can select
by protocol role instead of transition ID. An α-renaming regression changes
the payload, transition, action, and property identifiers together while
preserving the protocol structure; the certificate result is invariant. This
is the intended contract style for future blind natural-generation tests.

For external systems that generate free-form `.spthy` rather than the Typed
DSL, `source_certificate.py` adds three bounded obligations:

- every lemma trace event has a rule action producer;
- a required positive protocol trace exists and is verifier-confirmed;
- optional exact-name reference action coverage, reported with an explicit
  renaming limitation.

Every report binds the requirement text, contract, DSL, and certificate with
SHA-256 hashes. A content pass is separate from `publication_eligible`. The
latter requires `dual_annotator_adjudicated` provenance and a
candidate-blind oracle. Pilot contracts intentionally report
`structural_only`, so they cannot accidentally be used as publication-grade
ground truth.

The production generation backend now treats the contract as optional for
backward compatibility but fail-closed when it is supplied. Request parsing
validates the contract and requires `requirement_sha256` to bind the exact
natural-language input, preventing cross-protocol replay. Final acceptance
recomputes the certificate from the returned DSL rather than trusting a model-
reported verdict; any inadequate DSL or mismatching reported certificate hash
is rejected. The public workflow response and acceptance diagnostics expose
the recomputed certificate and failed obligation identifiers.

Oracle hiding is enforced separately from hash binding. The full workflow
input retains the contract for final acceptance, while every model-facing
generation, planning, DSL, local-repair, and test-time-search input is rebuilt
from a four-field allowlist (`natural_language`, `threat_model`,
`security_goals`, and `modeling_notes`). A sentinel regression test checks
that neither the contract field nor its contents enter model prompts. Thus the
candidate cannot optimize directly against the hidden evaluation contract.

For the feedback intervention, a failed certificate is projected through the
same model-safe feedback boundary used for verifier diagnostics. The generator
receives only an opaque failed-obligation identifier and a stable constraint
code—not the contract text, expected term, reference DSL, evidence paths, or
certificate contents. LangGraph retries within the predeclared round/model-call
budget; a later adequate candidate may proceed, while exhaustion rejects even
an otherwise fully verified model. The final certificate hash is added to the
artifact-binding chain. Deterministic tests exercise both repair-success and
budget-exhaustion paths; natural multi-model effectiveness remains unmeasured.

The executable dual-annotation workflow is in
`src/sylph_tr/adequacy/annotation.py`, with the command-line wrapper
`tools/research/annotation_workflow.py` and annotator instructions in
`benchmarks/semantic-drift/ANNOTATION-PROTOCOL.md`. Packets structurally exclude
candidate artifacts; submissions bind a no-access attestation and packet hash;
adjudication requires distinct annotators and records exact semantic-obligation
Jaccard agreement. This infrastructure enforces provenance, but actual human
dual annotation is still required before publication-grade evaluation.

## Experimental design for the paper

Use development cases only to design mutation operators and certificate checks.
Then freeze all code, prompts, model versions, decoding parameters, Tamarin
version, contracts, and operator applicability rules before opening test/OOD.

Primary conditions:

1. schema/JSON validity only;
2. current Typed DSL static gates;
3. Typed DSL plus Tamarin;
4. plus honest positive traces;
5. plus independent requirement contract;
6. full certificate plus mutation-discrimination testing.

Primary outcomes:

- verified-but-inadequate rate among verifier-successful candidates;
- mutation score overall and per drift class;
- gold false-positive rate;
- contract inter-annotator agreement before adjudication;
- verifier and certificate latency/cost;
- absolute generation success under a strict end-to-end criterion.

Required ablations:

- model-only, property-only, and joint mutation factorial;
- remove role bindings, session bindings, cryptographic checks, property
  strength, compromise scope, and positive traces one at a time;
- independent contract versus a contract generated by the same LLM;
- contract-only versus mutation-only certificate;
- with and without Tamarin feedback;
- family-held-out and primitive-held-out OOD splits.

The executable design compiler is
`tools/research/build_semantic_feedback_experiment.py`. It creates three paired
conditions—`prover_only`, `adequacy_detect`, and `adequacy_feedback`—from one
closed-book frozen initial candidate per requirement/model/seed block. It uses
a randomized cyclic order, equal per-condition budgets, a public schedule with
only a private-oracle commitment, and a separately stored oracle payload.
Confirmatory mode fails unless there are at least 160 requirements, eight
families, two fully held-out OOD families, four models, three seeds, and blind
dual-adjudicated test/OOD contracts. The current development compilation has
6 requirements, 2 model slots, 3 seeds, 36 paired blocks, and 108 planned runs;
it is scheduling evidence only, not an executed model experiment.

Statistical reporting should use paired bootstrap confidence intervals for
condition differences, exact binomial intervals for rates, McNemar tests for
paired pass/fail outcomes, and Holm correction for per-class comparisons.
Report seeds and case-level outputs. Do not pool repeated samples from the same
requirement as independent observations; use requirement-level clustered
bootstrap or a mixed-effects model.

## Novelty boundary

The broad statements “formal verification can validate the wrong spec,”
“vacuity matters,” and “mutation testing can test specifications” are not new.
The paper must not claim them.

Closest work includes:

- ModelForge translates natural-language protocol descriptions to CPSA and
  evaluates syntax and expert-perceived completeness:
  https://arxiv.org/abs/2506.07010
- P2FGPT translates Alice-and-Bob descriptions toward ProVerif, with a syntax
  checker and iterative modifier, focusing mainly on declarations:
  https://www.nature.com/articles/s41598-025-93373-y
- LLM-PF introduces a protocol FSM intermediate representation for downstream
  ProVerif/Tamarin conversion:
  https://openreview.net/pdf?id=VLrldPAN4v
- CryptoFormalEval evaluates LLM agents interacting with Tamarin for protocol
  vulnerability detection:
  https://arxiv.org/abs/2411.13627
- IronSpec applies sanity checks, specification-testing proofs, and mutation
  testing to formal specifications:
  https://www.usenix.org/conference/osdi24/presentation/goldweber
- Beyond Compilation measures a compile-pass/faithfulness gap in
  natural-language-to-Lean statement formalization:
  https://arxiv.org/abs/2606.31002
- HierSVA separates syntax, proof success, vacuity, faithfulness, mutation
  coverage, and formal-core coverage for generated hardware assertions:
  https://arxiv.org/abs/2606.13706
- Earlier HLPSL mutation work mutates protocol models to derive implementation
  test cases; it does not study correlated LLM model/property drift:
  https://doi.org/10.1002/stvr.1498
- Tamarin's modeling guidance explicitly explains vacuous truth and
  exist-trace sanity checks:
  https://tamarin-prover.com/manual/master/book/010_modeling-issues.html

The defensible contribution is narrower and stronger:

> A systematic, protocol-specific study of correlated model/property drift in
> LLM-generated symbolic security models, together with a candidate-independent,
> attacker-aware adequacy certificate and a Tamarin-native mutation benchmark.

This claim remains a hypothesis until the full literature review and frozen
evaluation are complete.

## What is still missing for a top-tier submission

- 100–300 independently authored requirements across at least eight protocol
  families, with a genuinely frozen test/OOD split;
- two candidate-blind protocol annotators per contract plus adjudication and
  agreement statistics;
- LLM-generated candidates from multiple model families, not only hand-mutated
  gold models;
- natural-error taxonomy measured on generated outputs and a mapping from
  natural errors to mutation operators;
- real Tamarin replay for every eligible artifact and preserved logs/hashes;
- comparison against LLM-as-judge, cross-model judging, round-trip translation,
  positive traces, and generic mutation baselines;
- an end-to-end intervention showing higher strict semantic accuracy, not only
  better post-hoc detection;
- preregistered claims, locked analysis code, artifact packaging, and external
  replication on a second protocol formalism such as ProVerif or CPSA.

The current pilot establishes feasibility and a concrete failure mechanism. It
does not yet establish prevalence in natural LLM outputs or conference-level
external validity.
