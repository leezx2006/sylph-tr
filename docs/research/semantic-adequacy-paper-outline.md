# Paper outline: When Verified Is Wrong

The ICSE-oriented ten-page argument, study, figure, artifact, and
submission-readiness framework is maintained in
`docs/research/icse-paper-a-framework.md`. This file remains the venue-neutral
research outline.

## Candidate title

**When Verified Is Wrong: Certifying Semantic Adequacy of LLM-Generated
Security Protocol Models**

Alternative title for a formal-methods venue:

**Contract-Relative Adequacy for Jointly Generated Protocol Models and
Properties**

## Draft abstract

Large language models can translate informal security-protocol descriptions
into symbolic models and properties, but a prover establishes only that the
generated model satisfies the generated property. We identify *correlated
semantic drift*, in which the model and property omit or alter the same
requirement-relevant binding and therefore remain internally consistent. We
introduce a protocol-specific mutation algebra and a candidate-independent
adequacy contract covering roles, sessions, cryptographic acceptance checks,
property strength, traces, and compromise boundaries. Our Tamarin-native
certificate separates well-formedness, proof success, and contract-relative
adequacy. In a development suite over six protocol families, all 25 drift
mutants are detected with no rejection of six gold artifacts; 16 of 19
mutants that survive the Typed DSL and deterministic compiler are nevertheless
fully verified by Tamarin. A 2×2 ablation shows that either single-sided payload erasure is caught
by consistency checks, while correlated erasure survives and verifies. These
pilot results establish the mechanism, not its natural prevalence. The full
study will evaluate candidate-blind, dual-annotated contracts on multi-model,
family-held-out generation and compare contract certification with prover-only,
vacuity, round-trip, mutation, and semantic-judge baselines.

The numerical sentences must be replaced with frozen-test results before
submission. If natural prevalence is low, the abstract should instead center
on adversarial robustness and assurance, not prevalence.

## Research questions

## Formal and engineering claim boundary

The only end-to-end acceptance guarantee is

\[
Supported_F(A)\land ValidEvidence(A)\land Accept(Cert)
\Rightarrow Adeq^{bounded}_{C_R}(A).
\]

Here `Supported_F` includes the canonical source-witnessed IR and a passing,
source-bound real-Tamarin front-end attestation. The result does not imply that
the contract completely captures natural language, that arbitrary `.spthy`
syntax is represented, or that a symbolic model secures an implementation.

The paper reports observation-relative impossibility, concrete-baseline bypass,
and bounded-certificate soundness as three separate claims. The first always
names the exact `E`; the second is measured; the third exposes its TCB.

Candidate-blind acquisition is enforced as an auditable information-flow
constraint. It is not called error independence. Two independent annotators can
share a protocol misconception even when neither sees a candidate.

- RQ1 — Prevalence: among verifier-successful natural LLM outputs, how often is
  the artifact inadequate under a candidate-blind contract?
- RQ2 — Correlation: do joint model/property errors evade gates more often than
  matched single-sided errors?
- RQ3 — Detection: how much does each certificate component improve drift
  recall at a fixed gold false-positive rate?
- RQ4 — Generalization: does the certificate transfer across unseen protocol
  families, primitives, threat models, and a second formal language?
- RQ5 — Intervention: can certificate feedback improve strict end-to-end
  generation accuracy rather than merely reject more outputs?

## Intended contributions

1. A precise, falsifiable definition of verified and correlated semantic drift
   for jointly generated symbolic protocol models and properties.
2. A taxonomy and typed mutation algebra grounded in protocol semantics:
   identity positions, session/payload bindings, freshness, validation checks,
   security strength, compromise scope, and attacker models.
3. Candidate-blind semantic contracts and a hash-bound adequacy certificate
   with explicit oracle provenance.
4. A Tamarin benchmark reporting validity, executability, property proof,
   adequacy, mutation score, and cost separately.
5. A natural case study in which all six generated lemmas verify despite an
   empty action-observation channel, independently rejected by the certificate.
6. A controlled intervention demonstrating an improvement in strict semantic
   accuracy on frozen test/OOD data.

The intervention mechanism is now wired into the production acceptance path.
On the development mutation suite, a same-candidate counterfactual reduces
false acceptance from 16/25 to 0/25 while retaining 6/6 gold artifacts. This
validates the intervention implementation, but contribution 6 still requires
new blind natural generations and frozen/OOD evaluation.

The bounded CEGIS path is also implemented: failed semantic obligations are
projected to opaque model-safe codes, followed by another generation/repair
round under the original budget. Raw oracle contents remain hidden. Unit and
workflow tests establish mechanism correctness, not an empirical H4 effect.

A preregistration compiler now materializes cross-balanced prover-only,
detection-only, and feedback blocks with identical frozen initial candidates
and budgets. It separates the public run schedule from the hash-committed
private oracle and refuses a confirmatory label below the declared corpus,
model, seed, OOD, or annotation thresholds.

The matching result analyzer fails closed on incomplete factorial coverage,
candidate mismatch, budget overruns, and non-replayable acceptance decisions.
It reports paired exact McNemar evidence plus a requirement-clustered bootstrap
interval, so repeated models and seeds do not inflate the effective sample
size.

Contribution 6 is required for a strong security-venue story. Without it, the
work is more naturally an evaluation/measurement paper.

## Main figures and tables

- The current development-only SVGs are generated under
  `artifacts/research/figures/`; their manifest binds every figure to the
  analysis JSON and underlying semantic-result hash. Replace numerical labels
  with the frozen confirmatory results before submission.
- Figure 1: requirement forks into an LLM-generated `(M, Phi)` path and an
  independently annotated contract path; Tamarin and adequacy evidence meet
  only at the final acceptance guard.
- Figure 2: 2×2 model-side/property-side drift factorial, showing why joint
  mutation escapes consistency checks.
- Figure 3: verified-but-inadequate rate by protocol family and model, with
  requirement-clustered confidence intervals.
- Figure 4: certificate ablation ROC-style plot of drift recall versus gold
  rejection rate.
- Table 1: comparison with ModelForge, P2FGPT, LLM-PF, CryptoFormalEval,
  IronSpec, Beyond Compilation, and HierSVA.
- Table 2: corpus composition, annotation agreement, and mutation applicability.
- Table 3: primary paired condition results and corrected significance tests.
- Table 4: natural-error taxonomy and mutation-to-natural-error coverage.

## Evaluation matrix

Models should include at least one frontier proprietary model, one strong open
model, one code/formalization model, and the current DeepSeek production model.
Use deterministic decoding as the main condition and a small stochastic
robustness sweep as secondary analysis.

Protocol families should include symmetric transport, public-key transport,
signature authentication, challenge-response, authenticated Diffie-Hellman,
key compromise, three-party/key-distribution, replay defense, and one
stateful/group protocol. Hold out at least two complete families for OOD.

Baselines:

- syntax/Typed DSL only;
- Tamarin plus exist-trace;
- generic model/property mutation coverage;
- round-trip model-to-natural-language comparison;
- same-model and cross-model LLM judges;
- candidate-independent contract only;
- full contract plus protocol mutation discrimination.

## Claims that are currently supportable

- The existing implementation has a concrete correlated-drift blind spot.
- Single-sided controls are rejected while matched joint mutations can be
  well formed and Tamarin-verified.
- The pilot certificate detects every declared pilot mutant without rejecting
  its three gold fixtures.
- The extended development suite detects 25/25 declared mutants, verifies all
  six gold fixtures, and exposes verified semantic drift in 16/19 static
  survivors (development estimate only).
- A hash-bound, fail-closed dual-annotation and adjudication workflow now makes
  oracle independence mechanically auditable.
- The integrated workflow keeps the contract hash-bound for acceptance but
  removes it from all model-facing generation and repair contexts via an
  allowlist, with a sentinel noninterference regression.
- Name-independent semantic-slot obligations are invariant to consistent
  renaming of payload, transition, action, and property identifiers.
- Existing stored natural outputs can be audited with name-independent semantic
  slots, including let-bound cryptographic data flow.
- A retrospective audit of 193 persisted CrypFormBench generations finds one
  natural all-lemmas-verified candidate with no action emissions and four
  unresolved lemma event symbols; this is existence evidence for correlated
  event-channel drift, not a prevalence estimate.
- The deployed fail-closed decision recomputes a requirement-bound certificate;
  a development paired intervention removes 16/25 prover-only false accepts
  without rejecting any of six gold artifacts.

## Claims that are not currently supportable

- that correlated drift is common in natural LLM outputs;
- that this is the first work on semantic faithfulness or formal-spec mutation;
- that 100% pilot mutation score generalizes;
- that generation accuracy has reached 60%;
- that an LLM-generated contract is an independent oracle;
- that `M |= Phi` implies the implementation or natural-language intent is
  secure.

## Venue strategy

- IEEE S&P, USENIX Security, or CCS: requires natural prevalence, realistic
  protocols, a security consequence, multi-model scale, and an end-to-end
  intervention.
- NDSS: similar, with a particularly clear system/security deployment story.
- CAV, TACAS, or FM: emphasize definitions, bounded adequacy theorem, mutation
  semantics, tool soundness, and a carefully curated benchmark.
- ASE/ICSE/FSE: emphasize generated-spec quality, mutation methodology,
  developer workflow, and empirical rigor.

The current evidence is closest to a promising CAV/TACAS or security-measurement
prototype. Venue selection should happen after the natural-output study.
