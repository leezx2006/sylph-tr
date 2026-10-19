# Research claims and evidence boundaries

This ledger describes current source capabilities. It is not an experimental
result table. Reproduction reports belong to their exact snapshot identity;
historical reports cannot be inherited by this checkout.

For the versioned 2026-10-18 engineering evidence, denominators, remaining
deployment blockers and local artifact availability, see the
[current evidence ledger](current-evidence-20261018-zh.md). The
[entrypoint and contract map](../architecture/current-contracts-zh.md)
distinguishes current source-semantics/3.0 from older readable fixtures.

| Claim / question | Evidence and reproduction | Supported conclusion | Still open |
| --- | --- | --- | --- |
| Structured requirements are checked before generation | Requirement review, conflict and threat tests in Core/API | Tested fail-closed behavior for supported fields and threat descriptions | General natural-language fidelity; ambiguous prose requires clarification |
| Actual canonical source/target obligations feed the kernel | `canonical_source_obligations.py`, `canonical_kernel_bridge.py`, integration tests | Candidate-bound finite checks and real Lean receipt validation | Correctness of all Python parsers/encodings and complete source DSL semantics |
| Constructor-MSR traces simulate into the encoded target | `formal/SylphTRFormal/CanonicalTraceV3.lean`, four audit entrypoints, [v3 contract](../development/canonical-trace-v3.md) | Source-to-target simulation for arbitrary finite traces of the defined core; conditional safety and injective-authentication transfer | Complete official Tamarin equational/transition semantics and a proved target-safety premise |
| Registered Pk facts in the source constructor core have paired fresh Ltk material | `registrationCheckB`, `checked_initial_registered_pair`, versioned registration subwitness and closed actual instance | Under the checked complete producer schema, every initially reachable selected Pk has the exact owner, allocated non-public material and persistent paired Ltk | Full typed-key feature, signature origin/secrecy, trusted source identity mapping and official Tamarin semantic connection remain open; no blocker discharged |
| Public candidate is non-vacuous in the core | Closed concrete instance and [public pilot](../development/public-trace-pilot-v3.md) | Concrete nonempty core execution, when the actual instance compiles under the checked identities | Real Tamarin executability/security and independent fidelity; the offline pilot alone proves neither |
| Indexed core event observations correspond | `eventAt_corresponds`, actual instance source/target observation theorems and [architecture update](../architecture/architecture-remediation-20261018.md) | Same batch/slot, complete signature and ordered arguments in the encoded core; closed public-instance observations when compiled | Complete source DSL/official Tamarin correspondence and concrete authentication safety remain open; no blocker discharged |
| Certificates support soundly scoped pruning | [Checked search](../development/checked-certificate-search.md) and registered tests | Checked stable-error premises control pruning; no global completeness claim | General search efficiency/completeness and measured model improvements |
| Repair preserves a frozen requirement contract | [Repair contract](../development/semantic-repair-contract-v1.md) | Two host-owned correction templates, checked delta and mandatory reanalysis | Arbitrary repair equivalence or protocol redesign correctness |
| Obligation closure is available through the API | `obligations/`, `BenchmarkService` initialization and checker-authorized evidence | Bound graph evidence and closure under the configured rules | Closure alone cannot replace canonical strict acceptance, unresolved refinement or independent semantic judgment |
| RAG channels/budgets obey explicit controls | Core/API/Search and optional vector group | Tested channel execution, provenance and final estimated-budget behavior | Provider-exact token accounting; lexical citation coverage is not entailment |
| A separate V7 QLoRA experiment has released artifacts | `benchmarks/lora-v7/PROVENANCE.json`, original logs and records, [integration](../development/lora-v7-integration.md), [optional workflow](../development/local-lora-workflow.md) | Hash-bound historical 7B generation/repair Adapters; six related-family synthetic cases; compiler fallback separately attributed; current optional candidate workflow is implemented | Missing historical base revision; no completed candidate in the two recorded local CPU attempts; current CUDA inference and independent protocol generalization remain unverified; interface tests are not inference results |

The active Dolev–Yao/no-compromise source assumption is not replaced by a weaker
attacker to obtain a proof. The constructor-core adversary has explicitly stated
equational limits. Session-independent core theorems must not be advertised as
unbounded security of the official Tamarin protocol. Unsupported compromise,
cryptography, mapping or state semantics retain their refinement blockers.

Lean proof terms, `#eval` results, subprocess receipts and content hashes have
different authority. The trusted computing base includes source/target parsing,
Python admission/encoding/binding, Lean kernel/runtime, OS/tool invocation,
Tamarin semantics/prover, and independent fidelity verification. The release
export manifest checks file identity only. It closes no refinement obligation.

The fidelity credential validator checks the authorized signer, signed body,
candidate bindings and six required booleans. At that entrypoint the separate
evaluation-report hash is only checked as a 64-character string; report bytes
are not fetched and rehashed. Do not describe this as automatic validation of
the report's contents or correctness. Reviewer judgment and report access remain
trusted external responsibilities.

## What a strong empirical paper still requires

The [competition preparation](../competition/README.md) adds actual current-v3
public compilation/lowering, a deterministic transcript-correction control and
optional closed Lean instances. Its six variants are one development family.
The matched model conditions are prospective; no real model/Tamarin performance
or generalization result is granted by preparing prompts or replay envelopes.

The [current experiment runner](../competition/experiment-execution.md) adds
phase-matched action-correction and committed/draft static-certificate controls,
budgeted scheduling and host-authenticated records. Source-level direct adversary
clauses receive a conservative lexical conflict screen; this is not general
natural-language entailment. Neither a completed mechanism trial nor an intact
ledger discharges the outstanding source/official-Tamarin refinement obligations.

Use a preregistered public experiment specification, independent held-out inputs,
fair budget-matched baselines, ablations, repeated runs, uncertainty intervals,
failure categories and auditable raw traces. Follow [the experiment protocol](../competition/experiment-protocol.md).
The repository currently supplies engineering infrastructure and bounded formal
results; packaging it does not establish novelty, broad generalization or a
conference-level empirical contribution. The imported V7 LoRA experiment is
historical evidence for its recorded setup. It is not a newly run current-source
experiment, independent protocol benchmark, or proof of 100% neural generation.
