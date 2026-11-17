# Semantic adequacy study preregistration draft

This file is a draft. It becomes binding only after contracts, code, prompts,
models, and hashes are frozen and a dated release is created before test/OOD
execution.

## Population and unit of analysis

The primary unit is one natural-language requirement. Repeated generations,
models, or seeds from the same requirement are clustered observations, not
independent samples.

Target corpus: at least 160 requirements across at least eight protocol
families. Development data may contain at most 25% of requirements. At least
two complete families are held out as OOD. Test and OOD contracts are hidden
from generation and repair.

## Primary outcome

Among artifacts for which all required Tamarin lemmas are verified, the primary
outcome is the candidate-blind dual-adjudicated contract failure rate. Syntax
errors, prover timeouts, property falsification, and inadequacy are reported as
separate mutually exclusive terminal categories.

## Confirmatory hypotheses

- H1: joint model/property mutations survive the Typed DSL plus Tamarin at a
  higher rate than the union of matched single-sided controls.
- H2: adding the full adequacy certificate reduces the verified-but-inadequate
  rate by at least 50 percentage points relative to Typed DSL plus Tamarin,
  while rejecting no more than 5% of gold artifacts.
- H3: protocol-specific semantic slots have higher drift recall than a generic
  structural mutation baseline at the same gold rejection rate.
- H4: contract feedback improves strict end-to-end semantic success over
  verifier-only feedback on paired requirements.

H1 and H2 are primary. H3 and H4 are secondary confirmatory hypotheses.

## Conditions

1. Typed DSL static gates.
2. Typed DSL plus Tamarin and exist-trace.
3. Condition 2 plus independent contract.
4. Condition 3 plus mutation discrimination.
5. Condition 4 with certificate feedback during bounded regeneration.

All conditions use the same initial candidate per requirement when measuring
post-generation detection. Feedback conditions use identical model-call,
Tamarin-call, token, and wall-time budgets.

The machine-checkable realization is
`tools/research/build_semantic_feedback_experiment.py`. The public design names
only contract commitments; raw contracts are stored in a separate private
oracle partition. Confirmatory compilation enforces the population, model,
seed, OOD-family, and annotation thresholds in this document.

Completed runs are accepted for analysis only through
`tools/research/analyze_semantic_feedback_results.py`. The result validator
requires the full case × model × seed × condition product, an identical
initial-candidate hash across the three conditions in every block, replayable
condition acceptance, and declared budget compliance. The primary effect is
the paired strict-success risk difference for feedback versus detect-only; the
report includes a two-sided exact McNemar test and a requirement-clustered
bootstrap interval (10,000 draws, seed 20260821). This prevents model/seed
replicates from being treated as independent requirements.

## Oracle protocol

Two security-protocol annotators independently author contracts from the source
requirement without candidate access. Disagreements are adjudicated before any
candidate is unblinded. Report raw agreement by obligation type, Cohen's kappa
where categories permit it, and adjudication rate. Contracts with provenance
below `dual_annotator_adjudicated` are excluded from confirmatory analysis.

## Exclusion and applicability

- Exclude a mutation only when its declared precondition is false; never count
  a no-op as killed.
- Keep parse/well-formedness failures as killed-by-validity, but report them
  separately from certificate kills.
- Keep equivalent mutants in a dedicated bucket. Equivalence is established by
  deterministic compiler identity or manual adjudication, never assumed from a
  proof result.
- Timeouts remain outcomes; they are not converted to verified or falsified.
- No case is removed after seeing whether it helps a hypothesis.

## Statistical analysis

- Paired binary comparisons: McNemar test with exact p-value when counts are
  small.
- Rate intervals: Wilson intervals for descriptive results.
- Repeated generations: requirement-clustered bootstrap with 10,000 resamples.
- Multi-model analysis: mixed-effects logistic regression with random intercept
  for requirement and fixed effects for condition, model, and family.
- Multiple per-class tests: Holm correction.
- Report effect sizes and intervals; do not rely on significance alone.

## Stopping rule

The confirmatory run ends when every predeclared requirement/model/seed cell has
reached a terminal outcome under its fixed budget. There is no optional stopping
based on interim effect size. Operational failures may be rerun only under a
predeclared infrastructure-failure rule and must retain both attempt records.

## Leakage controls

- Development cases alone may influence code, prompts, mutation operators, and
  contract schema.
- Test/OOD natural language, contracts, reference models, and mutation labels
  are inaccessible to generation and RAG.
- Retrieval corpora are hashed and scanned for requirement/reference overlap.
- All candidate, contract, verifier, and analysis artifacts are hash-bound.
