# ICSE paper framework for Paper A

## Submission positioning

Working title:

> **When Verified Is Wrong: Candidate-Independent Certification of Semantic Drift in LLM-Generated Protocol Specifications**

Shorter alternative:

> **Beyond Prover Success: Detecting Correlated Drift in LLM-Generated Protocol Specifications**

Target: the next available ICSE Research Track. ICSE 2027 used a 10-page main
text limit plus two reference-only pages and evaluated novelty, rigor,
relevance, verifiability/transparency, and presentation. Its June 2026 deadline
has passed, so the exact next-cycle call must be checked before submission.

Recommended primary area: **AI for Software Engineering**.

Recommended secondary area: **Requirements and Modeling**. Use **Testing and
Analysis** instead if the final paper emphasizes mutation methodology more than
requirements traceability.

The paper must be positioned as a software-engineering assurance and evaluation
paper, not as a new protocol DSL and not as a claim that Tamarin is unsound.
The central engineering failure is a broken traceability link:

```text
natural-language requirement R
          |
          | generation
          v
joint candidate A = (model M, properties Phi)
          |
          | internal consistency and proof
          v
      M satisfies Phi

The missing edge is: does A still preserve R?
```

The paper's answer is a generator-independent certification firewall whose
oracle is derived from the requirement without viewing the candidate.

## One-sentence thesis

When an LLM jointly generates a formal model and the properties used to verify
it, correlated mistakes can preserve internal proof success; requirement
adequacy therefore needs an independently authored, provenance-bound,
fail-closed certification layer.

## Claim hierarchy

The paper should make four levels of claims and keep them separate.

1. **Existence and mechanism.** There are model/property pairs that share the
   declared internal observation `E` but differ in requirement adequacy.
2. **Detector validity on a declared fault model.** The certificate rejects
   applicable requirement-breaking mutants while retaining gold artifacts on
   the declared development suite.
3. **Natural occurrence and prevalence.** Candidate-blind annotation on a
   frozen natural-generation corpus measures how often verified outputs are
   inadequate. This claim is still pending.
4. **Engineering intervention.** Under equal budgets and the same frozen
   initial candidate, adequacy feedback improves strict success. This claim is
   still pending because the first preconfirmatory run produced no replayable
   candidates.

Claims 1 and 2 are currently supported. A strong ICSE submission requires a
credible version of Claim 3 and preferably Claim 4.

## Non-negotiable guarantee boundary

Every theorem statement, abstract claim, result table, and artifact description
must use the same final guarantee:

```text
Supported_F(A) and ValidEvidence(A) and Accept(Cert)
  implies Adeq_bounded_CR(A).
```

`Supported_F` means the candidate is inside the declared native fragment, all
source witnesses validate, and a source-bound real-Tamarin parse/wellformedness
attestation passes. `ValidEvidence` includes requirement, contract, candidate,
equational-profile, tool, transcript, oracle, and verdict bindings. `Accept`
means every required obligation verdict is exactly `PASS`.

The conclusion is only adequacy relative to the finite obligations in the
candidate-independent contract. It is not natural-language completeness,
semantic correctness of unrestricted Tamarin, computational cryptographic
security, or implementation security.

Three claims must never be merged:

| Claim | Evidence | Scope |
|---|---|---|
| all `E`-measurable gates are constant on an `E`-class | mathematical/Lean | exact declared `E` and factorization `G=g o E` |
| named internal baselines survive a mutation | empirical | frozen baseline implementations and retained cells |
| the independent certificate is sound | conditional formal | declared fragment, valid evidence, and documented evaluator refinements |

Candidate blindness is also only an information-flow property. The annotation
packet excludes candidate source, properties, proof output, generator context,
and the other annotation; access attestations and hashes make violations
auditable. Nevertheless, `CandidateBlind` does not imply `ErrorIndependent`:
two annotators may agree on the same mistaken interpretation. Agreement is
reported as reproducibility, never as correctness.

## Draft abstract

The bracketed fields must be filled only from the frozen confirmatory result.

> Large language models are increasingly used to generate formal system
> specifications, but conventional validation creates a circular assurance
> problem when the same generation process produces both a model and the
> properties used to verify it. We study *correlated semantic drift*: matching
> model- and property-side errors that preserve parsing, type checking,
> interfaces, or prover success while violating an external requirement. We
> introduce a generator-independent semantic certification firewall for
> security-protocol specifications. Requirements are translated, without
> access to generated candidates, into adjudicated contracts over required and
> forbidden traces, identity/session/payload/freshness bindings, and compromise
> boundaries. The firewall binds requirements, contracts, candidates, prover
> evidence, tool versions, and verdicts into a fail-closed certificate. We
> formalize why gates restricted to a declared internal observation cannot
> distinguish all adequacy-different candidates and mechanically check the
> bounded certificate core in Lean 4. We evaluate the approach using natural
> generations and controlled mutations across [N] requirements, [F] protocol
> families, [K] models, and held-out families. Among prover-successful natural
> candidates, [P%] were contract-inadequate. The firewall detected [R%] of
> inadequate candidates at [G%] gold false rejection, and correlated mutants
> bypassed internal gates [D] more often than matched single-sided controls.
> Under equal generation and verification budgets, adequacy feedback changed
> strict semantic success by [E percentage points]. These results show that
> formal proof success and requirement traceability are distinct engineering
> obligations and that independently anchored certification can expose false
> assurance that self-consistent validation misses.

If the natural prevalence estimate is too small or too uncertain, replace the
prevalence sentence with an assurance claim:

> Across the declared adversarial mutation family, the firewall reduced
> verified false acceptance by [D] while retaining [G] gold candidates.

If feedback does not improve strict success, remove the intervention sentence
and present feedback only as a negative or diagnostic result.

## Expected contributions

Use at most four contribution bullets in the submitted introduction.

1. **Fault model.** A precise definition and protocol-specific taxonomy of
   correlated model-property drift, with matched model-only, property-only,
   and joint controls.
2. **Certification system.** A candidate-independent, provenance-bound,
   fail-closed semantic adequacy firewall for native Tamarin workflows,
   including actionable diagnostics and a generator-independent post-hoc
   decision bridge.
3. **Theory and checked artifact.** Observation-relative indistinguishability,
   bounded contract/certificate soundness, renaming invariance, replay and
   binding results, with their assumptions and unsupported boundaries recorded
   in a Lean 4 claim-evidence matrix.
4. **Empirical evidence.** A candidate-blind, family-separated multi-model
   study combining natural generations, a 2x2 mutation experiment, component
   ablations, and an equal-budget feedback intervention.

Do not list the preconfirmatory runner itself as a research contribution. It is
artifact and rigor evidence supporting Contributions 2 and 4.

## Research questions and hypotheses

### RQ1: Natural false assurance

Among naturally generated candidates for which Tamarin reports proof success,
what proportion is inadequate relative to a candidate-blind requirement
contract?

Primary outcome:

```text
prover-pass-but-inadequate rate
= count(prover_pass and not contract_adequate)
  / count(prover_pass)
```

Report raw denominators and requirement-family clustered confidence intervals.
Do not condition away parsing, compilation, provider, timeout, or unknown
outcomes; show the complete attrition funnel separately.

### RQ2: Effect of correlation

Do joint model/property mutations evade internal validation more often than
matched single-sided mutations?

Use a balanced 2x2 design:

| Model mutation | Property mutation | Interpretation |
|---:|---:|---|
| 0 | 0 | gold control |
| 1 | 0 | model-only drift |
| 0 | 1 | property-only drift |
| 1 | 1 | correlated joint drift |

Primary test: paired exact comparison within requirement/operator block.
Secondary model: mixed-effects logistic regression with requirement family and
mutation operator as grouping factors, only if sample size supports it.

### RQ3: Detector contribution

How much do `T+`, `T-`, `B`, and `X` contribute to inadequate-candidate recall
at a fixed gold false-rejection level?

Report:

- full certificate recall;
- one-component-removed ablations;
- gold false rejection;
- unknown and unsupported rates;
- natural-error versus synthetic-mutation coverage separately.

### RQ4: Generalization

Does performance transfer to unseen protocol families, primitives, threat
models, and, if feasible, a second formal language?

The primary OOD test must hold out complete protocol families. Renaming a
protocol or changing identifiers is not OOD evidence.

### RQ5: Repair utility

Under equal model-call, token, Tamarin-call, and wall-clock budgets, does
adequacy feedback improve strict success relative to detection-only and
prover-only workflows?

```text
strict_success = prover_pass and contract_adequate
```

The same frozen initial candidate must be replayed across all three conditions.
The primary contrast is `adequacy_feedback - adequacy_detect`; prover-only is
needed to quantify false acceptance, not merely completion rate.

## Ten-page paper structure

The page allocation is a writing budget, not an instruction to compress
methodological details out of the artifact.

### 1. Introduction — 1.0 page

Paragraph 1: establish the use of LLMs to generate formal artifacts and why
parser/prover success is an attractive engineering gate.

Paragraph 2: explain the circularity when the generator produces both `M` and
`Phi`. State clearly that Tamarin correctly proves `M |= Phi`; the failure is
requirements traceability, not prover soundness.

Paragraph 3: give the payload-erasure example. The model stops authenticating
payload `d`; the property simultaneously stops mentioning `d`; schema,
interface, and proof may remain successful.

Paragraph 4: explain why same-model judges and candidate-visible requirement
summaries are not independent anchors.

Paragraph 5: introduce the candidate-independent contract and certification
firewall.

Paragraph 6: summarize only frozen results and list four contributions.

Suggested opening sentence:

> A proof can be correct about the wrong specification.

### 2. Background and motivating example — 0.8 page

Explain Tamarin rules, action facts, trace lemmas, and exist-trace checks at the
minimum level needed by an ICSE reader.

Use one running protocol requirement:

```text
Alice signs fresh payload d for Bob. If Bob commits, Bob agrees with Alice on
the same session and payload; compromise exceptions apply only to a declared
key reveal before the commit.
```

Show three artifacts side by side:

1. adequate model/property pair;
2. model-only erasure, caught by arity/interface consistency;
3. correlated erasure, internally verified but contract-inadequate.

End with the distinction:

```text
validity != prover success != requirement adequacy
```

### 3. Correlated semantic drift — 1.0 page

Define:

```text
A = (M, Phi)
E(A) = (Schema(A), Types(A), Interface(A), Verify(A))
A1 equivalent_E A2 iff E(A1) = E(A2)
```

Define requirement-relative adequacy `Adeq_R(A)` and joint mutation
`mu=(mu_M,mu_Phi)`.

State the observation-relative theorem:

> If two candidates are `E`-equivalent but have different adequacy labels,
> every deterministic gate that factors only through `E` gives them the same
> answer and therefore misclassifies at least one.

Immediately state its boundary: it does not defeat gates that use an
independent requirement anchor, richer observations, human review, or an
unrestricted semantic oracle.

Present the mutation algebra by affected requirement dimension and preserved
observation. Include payload, identity, session, freshness, validation checks,
authentication strength, compromise scope, and attacker-model mutations.

### 4. Candidate-independent certification firewall — 1.5 pages

#### 4.1 Contract acquisition

Define:

```text
C_R = (T+, T-, B, X)
```

- `T+`: required observable executions;
- `T-`: forbidden executions;
- `B`: identity, session, payload, and freshness bindings;
- `X`: compromise exceptions and their subject/time scope.

Describe two candidate-blind annotations, protocol-family templates, explicit
`T+`, `T-`, `B`, and `X` dispositions, disagreement measurement, independent
adjudication, and separate candidate/generator-context/other-annotation access
attestations. The candidate generator must not receive the private contract or
evidence. State explicitly that blindness mitigates candidate-conditioned
correlation but cannot establish error independence.

#### 4.2 Evidence and evaluators

Map each evaluator to a trace or structural predicate. Distinguish:

- proven bounded evaluator;
- conditional evaluator relying on Tamarin/prover evidence;
- supported-surface translation validator;
- heuristic diagnostic.

Unsupported syntax, missing evidence, and unknown outcomes must not become
passes.

#### 4.3 Certificate and decision

Show hash bindings for requirement, contract, candidate, compiler, Tamarin
binary, proof transcript, oracle evidence, and final verdict.

```text
Accept(Cert) iff every required component has verdict pass
```

Explain `PASS`, `FAIL`, `UNKNOWN`, and `PROVENANCE_ERROR`. A diagnostic contains
`code`, `path`, `actual`, `expected`, and `semantic_impact`.

#### 4.4 Sylph-TR and Paper B connection

Paper B produces or repairs candidates. Sylph-TR stores workflow evidence.
Paper A independently recomputes strict success. The integration must never use
the Paper B acceptance flag as Paper A ground truth.

Clarify two evidence paths:

- typed-workflow bridge: certifies stored Protocol DSL and consumes the
  structured Tamarin summary;
- raw `.spthy` firewall: stronger evidence binding and real transcript checks
  on the supported native fragment.

Do not claim full DSL-to-Tamarin trace preservation.

### 5. Formal guarantees and limits — 0.8 page

Use one compact theorem table in the main paper:

| Result | Status | Meaning | Boundary |
|---|---|---|---|
| observation-relative indistinguishability | Lean checked | an `E`-factorized gate cannot separate an adequacy-different witness pair | fixed declared `E` |
| bounded certificate soundness | Lean checked | accepted bounded certificate implies declared bounded obligations | finite witness universe and bound |
| consistent renaming invariance | Lean checked | symbolic identifier changes preserve transported predicates | bijective consistent renaming |
| replay/binding checks | Lean checked on fragment | passing checks yield declared execution/path witnesses | supported Tamarin fragment |
| executable certificate composition | conditional Lean theorem | component soundness composes into adequacy | Tamarin/parser soundness external |

Put proof statements, assumptions, theorem names, and axiom audit in the
artifact/appendix. State explicitly that machine checking does not prove that a
human contract completely captures natural language.

### 6. Study design — 1.5 pages

#### 6.1 Corpus and splits

Confirmatory minimum:

- at least 160 frozen requirements;
- at least eight protocol families;
- at least two entirely held-out OOD families;
- symmetric transport, public-key transport, signatures,
  challenge-response, authenticated DH, compromise, three-party key
  distribution, replay defense, and stateful/group behavior where possible;
- development, retrospective, confirmatory, and OOD sets stored separately.

#### 6.2 Models

Use at least:

- one frontier proprietary general model;
- one strong open-weight model;
- one code/formalization-oriented model;
- the deployed Sylph-TR production model.

Freeze provider, exact model/version, prompt, decoding parameters, seed,
budget, Tamarin version, and release hash. Provider failures remain outcomes.

#### 6.3 Baselines

1. schema/Typed DSL only;
2. Tamarin plus exist-trace;
3. vacuity/action-producer check;
4. generic mutation testing;
5. round-trip natural-language comparison;
6. same-model LLM judge;
7. cross-model LLM judge;
8. independent contract without mutation discrimination;
9. full firewall.

#### 6.4 Experimental procedure

Natural-generation study:

1. freeze requirements and public schedule;
2. complete candidate-blind annotation and adjudication;
3. hash-commit private contracts;
4. generate candidates without private oracle access;
5. preserve every output and failure;
6. run parser/compiler/Tamarin;
7. independently certify;
8. adjudicate ambiguous natural errors without revealing experimental
   condition.

Mutation study:

1. establish mutation preconditions;
2. generate all four 2x2 cells;
3. retain non-applicable mutations as non-applicable, not killed;
4. report internal-gate survival and requirement violation separately;
5. map synthetic operators to observed natural errors without claiming
   completeness.

Feedback study:

1. freeze one initial candidate per requirement/model/seed block;
2. replay it across all three conditions;
3. enforce equal budgets;
4. provide only opaque failed-obligation feedback;
5. recertify every final workflow post hoc;
6. fail validation on missing cells, candidate mismatch, or budget overrun.

#### 6.5 Analysis

Report counts before percentages. Use requirement-family clustered bootstrap
intervals. Use exact paired tests for paired binary outcomes. Correct secondary
comparisons or label them exploratory. Do not treat repeated seeds or models as
independent requirements.

### 7. Results — 1.3 pages

This section must be written after the confirmatory run. Recommended order:

#### 7.1 Pipeline attrition and natural inadequacy

Figure: requirement-to-strict-success funnel. Report parse, compile, Tamarin,
and certification outcomes, including failure/unknown.

Table template:

| Split | Candidates | Compile | Prover pass | Adequate | Prover-pass-but-inadequate |
|---|---:|---:|---:|---:|---:|
| Confirmatory | [ ] | [ ] | [ ] | [ ] | [ ] |
| OOD | [ ] | [ ] | [ ] | [ ] | [ ] |

#### 7.2 Correlated versus single-sided drift

Figure: 2x2 factorial heatmap with internal-gate and firewall acceptance. Report
paired effect and uncertainty rather than only mutation score.

#### 7.3 Certificate ablation and generalization

Figure: recall versus gold rejection for full and component-removed contracts.
Table: in-domain versus family-OOD outcomes.

#### 7.4 Feedback intervention and cost

Table:

| Condition | Strict success | False accepts | Model calls | Tamarin calls | Tokens | Time |
|---|---:|---:|---:|---:|---:|---:|
| Prover only | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] |
| Detect | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] |
| Feedback | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] |

If Stage-0 attrition persists, report it as a primary negative engineering
result but do not compute a treatment effect from conditions that never ran.

### 8. Discussion — 0.7 page

Discuss:

- why generated formal specifications need independent traceability;
- when the cost of human contract annotation is justified;
- how diagnostic obligations can guide repair without exposing the oracle;
- how the approach may transfer to generated tests, policies, invariants, or
  compliance models;
- the distinction between assurance against a declared contract and complete
  natural-language understanding.

Include a subsection on operational deployment: the firewall can sit in CI and
reject `UNKNOWN`, but human escalation is required for unsupported Tamarin
features or incomplete contracts.

### 9. Threats to validity — 0.5 page

Construct validity:

- a contract may omit part of the requirement;
- mutation families may encode developer expectations;
- adequacy is contract-relative, not full semantic equivalence.

Internal validity:

- contract leakage into prompts;
- unequal budgets or different initial candidates;
- filtered failures/timeouts;
- evaluator/compiler bugs;
- annotator knowledge of candidate or condition.

External validity:

- limited protocol families, formal languages, and threat models;
- model/provider/version drift;
- synthetic errors may not match natural errors.

Conclusion validity:

- clustering and repeated observations;
- low prover-success denominator;
- multiple comparisons;
- zero-cell or Stage-0 attrition;
- uncertain provider pricing.

Mitigations must point to concrete artifact checks, not generic assurances.

### 10. Related work — 0.6 page

Organize by problem boundary rather than paper-by-paper summaries:

1. LLM generation of formal specifications and security-protocol models;
2. vacuity, specification debugging, and semantic mutation testing;
3. requirements traceability and independent oracles;
4. translation validation and proof-carrying artifacts;
5. LLM judges, round-trip consistency, and self-verification.

The novelty claim should be the combination of joint model/property generation,
matching correlated drift, internal-verification preservation, and
candidate-independent requirement certification. Do not claim that semantic
drift, mutation testing, vacuity, or requirement traceability is individually
new. Every citation must be verified from a primary source before inclusion.

### 11. Conclusion — 0.3 page

Draft conclusion:

> Formal verification establishes a relation between a model and a property;
> it does not establish that either artifact faithfully represents an external
> requirement. We exposed correlated semantic drift as a concrete failure mode
> of jointly generated protocol models and properties and introduced a
> candidate-independent certification firewall that keeps requirement evidence
> separate from generation. Our formal results characterize the limits of
> internal gates, while our empirical study measures detection, false rejection,
> generalization, and repair under frozen budgets. The broader implication is
> that AI-generated verification artifacts need independent semantic
> traceability, not only stronger self-consistency checks.

## Main figures

### Figure 1: System and independence boundary

Two paths start at the requirement. One path produces a blinded contract; the
other produces `(M,Phi)`. They meet only at the firewall. Visually mark private
oracle data as inaccessible to Paper B and the candidate model.

### Figure 2: Minimal correlated-drift witness

A 2x2 matrix showing that matched single-sided mutations break internal
consistency while joint mutation restores it and still violates the contract.

### Figure 3: Natural-generation attrition and false assurance

Funnel or alluvial plot from submitted requirements through model output,
parse, compile, Tamarin, and adequacy. Never omit failed/unknown branches.

### Figure 4: Detection/generalization

Family-clustered recall and false-rejection estimates for full firewall,
baselines, ablations, and OOD families.

### Figure 5: Intervention and cost

Paired strict-success difference with confidence interval plus a cost-success
Pareto inset. Omit this figure if no condition receives a replayable candidate.

## Main tables

1. Definitions and examples of protocol-specific drift operators.
2. Corpus, models, family splits, annotation agreement, and attrition.
3. Baseline and firewall performance with uncertainty.
4. Claim-assumption-evidence-boundary summary.

## Current evidence that may appear in a development subsection

The following results are real but must remain labelled development evidence:

- six gold cases and 25 declared mutants in the extended suite;
- 25/25 certificate kills and 0/6 gold rejection;
- 16/19 static-surviving mutants fully verified by real Tamarin;
- prover-only accepts 16/25 declared mutants while the integrated gate accepts
  0/25 on the same candidates;
- one retrospective natural all-lemmas-verified candidate with an empty action
  observation channel, establishing existence but not prevalence;
- Lean artifact: 73/73 audited results;
- deterministic Paper A regression: 37/37;
- broader integration regression: 113/113;
- real Tamarin-to-firewall test: 1/1.

The 2026-08-23 preconfirmatory production run must be reported as a negative
pipeline result:

- six protocol families, one model, one seed, 18 retained cells;
- 0/6 replayable initial candidates;
- 13 model calls, 153,254 tokens, 183.062 seconds;
- five Typed DSL validation failures and one requirement-analysis failure;
- no feedback condition executed, hence no treatment-effect evidence.

These numbers cannot be substituted for frozen confirmatory estimates.

## Submission-readiness gate

Do not label the manuscript submission-ready until all mandatory items pass.

| Gate | Current status | Required action |
|---|---|---|
| precise fault model and bounded claims | pass | preserve wording |
| candidate-independent firewall implementation | pass | package anonymous artifact |
| Lean theorem/assumption audit | pass | include compact theorem table |
| real Tamarin evidence binding | pass on supported fragment | document unsupported surface |
| natural existence case | retrospective only | add blind prospective cases |
| candidate-blind dual annotation | development workflow only | conduct real annotation/adjudication |
| frozen corpus scale | blocked | freeze at least 160 requirements |
| model diversity | blocked | configure four model classes |
| family-OOD evaluation | blocked | hold out at least two complete families |
| feedback intervention | blocked by Stage-0 attrition | repair on development set, refreeze, rerun |
| artifact anonymization and clean-machine install | pending | produce anonymous archive/container |
| reference integrity | pending | verify every citation from primary source |

## Artifact plan

The anonymous artifact should contain:

- frozen public schedules and committed private-oracle hashes;
- annotation packets, anonymized submissions, adjudication, and agreement;
- every prompt, raw provider response, seed, budget, and model version;
- raw `.spthy`, Tamarin stdout/stderr, executable hash, and invocation;
- certificates, claim-evidence matrix, and no-filter cell inventory;
- Lean sources, theorem manifest, axiom audit, and clean-build instructions;
- experiment runner, analysis code, figure generator, and immutable environment;
- a network-free deterministic reproduction path plus a clearly separated
  external-provider replication path.

The artifact README should offer a short smoke path under 30 minutes and a full
path for the complete experiment. External API dependence must be explicit.

## Paper B boundary

Paper A evaluates whether a completed candidate preserves an independent
requirement contract. Paper B studies how typed online constraints improve the
generation of well-formed and verifiable candidates. The papers share workflow
and experiment infrastructure but must not share the central causal claim.

In Paper A, Paper B is one intervention mechanism and the source of generated
candidates. In Paper B, Paper A's strict-success certificate is an external
evaluation oracle. This separation prevents either paper from using its own
mechanism as its own ground truth.

## Immediate writing and engineering sequence

1. Treat this document as the ICSE argument skeleton.
2. Repair Stage-0 generation only on development requirements.
3. Complete prospective candidate-blind annotation and agreement pilot.
4. Freeze the confirmatory corpus, model versions, seeds, budgets, and private
   oracle commitments.
5. Run natural generation and 2x2 mutation studies without filtering.
6. Run the paired feedback intervention only after frozen candidates are
   replayable.
7. Generate figures directly from hash-bound result files.
8. Replace every abstract/result placeholder and update the claim-evidence
   matrix.
9. Perform citation verification, anonymization, and clean-machine artifact
   reproduction before submission.
