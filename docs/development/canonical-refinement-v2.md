# Canonical local refinement v2 and owned Lean execution

This document records the v2 layer. The current report/witness version and the
additional, explicitly limited operational semantics are documented in
[canonical trace refinement v3](canonical-trace-v3.md); v2 results do not prove
that later version or its official-Tamarin obligations.

This version extends the production `semantic_action` → actual compiler output →
independent source checks → numeric Lean check chain. It does not add a second
generator or an alternative acceptance route. Report/witness versions at v2 were
2.0; the admitted `signature-linear-static/1.0` fragment remains unchanged.
The v1 document describes the earlier layer; this document states the added scope.

## Source and target meaning

Source terms are `CanonicalBridgeV1.SurfaceTerm`, with explicitly indexed
variables, atoms, pairs and arity-tagged constructors. Target terms are the
existing `TamTerm`. `encode` preserves constructor arity and ordered arguments;
the new injectivity theorem prevents collisions in that representation. This
target is the formal constructor representation, not the entire Tamarin
equational theory or its multiset-rewrite semantics.

Source key state is `KeyRef SurfaceTerm = (owner, keyId, privateValue)`; target
key state maps only the material through `encode`. A signing transition requires
the actor to equal the owner. Registered verification checks owner, key identity,
private material and message equality, and the target checks the corresponding
ordinary `sign`/`pk` constructor equation. The verification premise is a matching
registered key: it is not a theorem that any key received from the network is
authentic. Production checks require the actual `Ltk_*`/`Pk_*` registration facts,
declared owner, pairing and actual variable binding. Repeated registration is
the admitted initialization mode; global origin across registrations is still open.

A local linear state is a list (a pool with multiplicity) of
`Frame(owner, stateId, ordered payload)`. The correspondence maps every payload
term through `encode`. Creation prepends one frame. Consumption checks actor
ownership and removes exactly one matching occurrence, preserving the other
frames. Empty state cannot be consumed. A singleton, once consumed, cannot be
reused. Creation/consumption are internal operations with no emitted action.
The local initial condition is any pair of pools related by this map; no theorem
asserts that a complete protocol run starts or stays in that relation.

Actual source messages/events produce corresponding `In`, `Out` and `Event_*`
facts. Their ordered arguments, occurrence multiplicity, fresh premises and
equality guards are independently matched; the v1 exact-property/restriction
checks remain mandatory. The new local theorem layer does not define a global
trace semantics for these observations. `terminate` remains checked by the
existing finite source availability/terminal conditions, not a new liveness proof.

## Theorems and runtime connection

`formal/SylphTRFormal/CanonicalRefinementV2.lean` contains no project axiom,
`sorry` or `admit`. `formal/CanonicalV2Audit.lean` audits every new theorem.

| Theorem | Checked premise and conclusion | Runtime use and limit |
| --- | --- | --- |
| `encode_injective` | Equality of encoded terms implies source equality. | Ordered constructor representation; not all Tamarin equations. |
| `substitution_commutes` | Any source substitution, encoded pointwise, commutes with encoding. | One local substitution; no cross-rule environment theorem. |
| `signing_commutes` | Owner-guarded signing commutes for any actor/key/message. | Actual signing premise and expanded let term are separately checked. |
| `registered_verification_commutes` | Owner/key/material/message equality is equivalent in the constructor image. | Actual trusted public-key premise and verification expression checked; global provenance open. |
| `wrong_key_identity_rejected` | Distinct key IDs reject, even when material happens to match. | Explicit identity, not merely spelling or metadata hashes. |
| `equality_guard_commutes` | Equality under corresponding substitutions agrees. | Actual Eq guards checked; cross-step equality transfer remains open. |
| `encodeFrame_injective` | Encoded frame equality preserves owner, state ID and ordered payload. | Actual state arguments and roles checked independently. |
| `linear_consume_commutes` | Local consumption under mapped pools commutes, including failure. | Requires corresponding pools; does not establish global reachability. |
| `consume_removes_exactly_one` | Successful local consume reduces pool length by one. | Multiplicity is retained. |
| `single_frame_cannot_be_reused` | Two consumes of the only frame fail. | Local linearity; no unbounded-session claim. |
| `create_then_consume` | Matching creation/consume restores the previous mapped pool. | Internal operation pair. |
| `checked_computation_instantiates` | Checked source term and actual indexed target term agree under every corresponding substitution. | Actual expanded compiler let expressions, not regenerated expected target code. |
| `checked_obligation_instantiates` | Checked source fact and indexed actual fact have matching header and substituted arguments. | Connects actual lowered artifacts to the local term correspondence. |
| `checked_all_obligations` | A successful list check establishes every listed fact obligation. | Completeness of enumeration remains independently enforced in Python. |

These are local commutation/equality results, not a protocol simulation theorem.
No target-to-source trace inclusion or security-property transfer is claimed.
The concrete instance exported by `test_canonical_local_refinement.py` is built
from the public signature fixture through the actual compiler and lowering. It
contains a closed complete-check proof, signing/verification instances, a linear
consume instance and negative wrong-key/reuse examples. The same directory saves
the source environment, plan, actual model projection, witness, report, execution
identity and axiom output. This is a public test fixture, not a model-extracted
natural-language request or a hidden evaluation input.

## Independent obligations and acceptance

`canonical_local_refinement.py` evaluates the admitted source operations itself.
It uses actual binder/atom tables but never reads a target let expression to
construct the expected source answer and never calls the generator. It checks
registration, public-key publication, fresh origins, ordered payloads, signing,
verification/guards, state create/consume, messages and events. Ordinary facts
retain occurrence multiplicity; persistent key premises may be shared.

The actual target facts and computations, plus source-derived obligations, are
embedded in the Lean query alongside the old static check. `verify_report_binding`
reconstructs those obligations and verifies exact report content, current source,
model, original plan, witness, probe and checker identities. Empty or rehashed
replacement obligation lists cannot inherit authority. Old 1.0 reports cannot
be promoted. Restore/repair/strict gates still apply these bindings.

The local summary distinguishes mechanism checking, real Lean execution,
coverage counts, witness identity, scope and remaining duties. A synthetic
transport can exercise control flow, but `lean_checked` remains false.
`discharged_blockers` is always empty in this release. This does not merely
rename an unproved whole-program result as a theorem.

The witness and summary also list each source state operation's actor, owner,
declared permission and owner-guard premise. Permission membership is independently
checked in Python. The current consume theorem covers owner-guarded access;
authorized non-owner access retains the actual compiler behavior, reports that
the owner-guarded operation theorem does not cover it, and adds
`state_access_transfer.concrete_refinement_unproved` to strict acceptance. This
is a certification duty, not a restriction added to the Tamarin model. The concrete
Lean instance reads the signer/consumer from the frozen source plan and proves
their owner premises, rather than selecting the owner as the actor by definition.

| Existing duty | Why retained |
| --- | --- |
| `typed_signature_key_identity` | Local constructor result does not establish global key registration/origin in MSR traces. |
| `state_equality_transfer`, `verified_state_transfer` | Local frame/substitution result does not prove inter-rule matching, carried capability or reachable-state invariants. |
| `state_access_transfer` | Authorized access by a different role is outside the owner-guarded consume theorem; source permission checks do not establish its concrete transition refinement. |
| `typed_pair_fields` | Local ordered encoding is not complete concrete pair-field trace refinement. |
| `key_initialization` | At-most-once initialization is outside the admitted repeatable-registration profile. |
| `event_argument_correspondence` | Exact finite event checks do not prove trace-level correspondence. |
| `executable_threat_model`, `compromise_timing` | No new leakage simulation or temporal refinement theorem. |
| `typed_asymmetric_encryption` | No new encryption semantics or refinement proof. |

No blocker in `refinement_policy.py` is removed. The full-refinement,
protocol-security and natural-language-fidelity flags remain false. Independent
fidelity review, confirmation, source binding, proof evidence, cancellation and
budgets remain separate mandatory gates.

Trusted boundaries still include Python validation, parsing, source obligation
enumeration, numeric encoding, Lean runtime evaluation (`#eval`), the installed
tool executable and OS receipts. A closed `by decide` artifact is separately
kernel-checked; a runtime Boolean receipt is not itself that proof term.

## Tool discovery and process ownership

`LeanKernelClient` and `LeanDevelopmentTool` share discovery, fixed toolchain
validation and owned transport. Configure `SYLPH_TR_LEAN_LAKE_PATH`; legacy
`SYLPH_TR_LAKE_PATH` is accepted only when it does not conflict. The observed
Lean version must match `formal/lean-toolchain`. Windows can use the existing
WSL wrapper; native Linux uses lake directly. The development adapter translates
Windows `LEAN_PATH` and source-root arguments without letting PowerShell parse
Lean's `-o` as one of its own options.

Each invocation has a new nonce, command hash, temporary directory, owner record
and terminal receipt. WSL records the actual Linux command hash, PID, start ticks,
boot ID and PID namespace. Cleanup checks the invocation, instance, session,
group and ownership marker before signalling its group, including orphaned
descendants. An ended instance cannot authorize a signal to a new instance's
reused PID. An identity mismatch fails closed. No distro shutdown or global kill
is used. This remains a lifetime guard, not a hard memory limit.

The WSL adapter now launches the fixed supervisor through a direct `wsl.exe`
client handle. It deliberately does not put WSL under the generic Windows
kill-on-close descendant Job Object: WSL1 shared distribution processes can be
inside that Job, so closing one call can kill another. The Linux lease/supervisor
owns the Lean group; the host terminates at most its exact WSL client handle
after first stopping the lease. Native/provider Windows Job isolation is unchanged.
Standalone `lake-wsl.cmd` remains a CLI adapter. Both transport implementations
are included in the checker identity.

Heartbeats use atomic rename. A known Windows sharing violation can defer a
heartbeat until the next 200 ms tick; the original two-second expiry and total
execution deadline are unchanged. Unknown write errors stop the heartbeat and
are recorded. No Lean command is retried. Diagnostics preserve heartbeat writes,
errors, stop reason, execution timeline and cleanup results. The public API keeps
private paths, outputs and authority fields hidden through the existing whitelist.

False, cancellation, timeout, startup failure, abnormal exit, missing/invalid
receipt, lost host lease and unconfirmed cleanup remain distinct. A normal stdout
without a valid terminal receipt cannot authorize success. Host timeout is clamped
to the workflow budget; a shared five-second cleanup envelope (host drain, receipt
wait and fallback combined, not added together) may continue after that deadline,
but cannot grant a result. No recovery retries or successful-receipt reuse occur.

The original isolated WSL exit code 9 lacks enough evidence for exact attribution.
This round reproduced the same symptom with richer receipts in a negative-control
batch and an isolated two-call cancellation test. Generic Windows Job cleanup
ended the shared instance while another invocation was active. The isolated test
failed before, and the real lifecycle suite passed after using client-handle plus
Linux-group ownership. This confirms a cleanup-scope defect; it does not prove
that every historical code 9 had that cause. New evidence also confirms the
PID/start-tick reuse problem across restarts; instance binding addresses that
cleanup ambiguity. One earlier diagnostic run
also lost a normal call's lease. Without its missing heartbeat detail, a file
sharing cause cannot be claimed. Subsequent tests and richer diagnostics establish
specific tested behavior, not proof that every intermittent host failure is fixed.

## Verification and reproduction

All 17 previously path-skipped Lean tests now use shared real discovery; missing
required Lean fails. Their assertions, theorem inputs, candidate timeouts and
negative controls are preserved. The one explicitly opt-in Tamarin test is still
outside the default run. Common historical Lean dependencies/theorem suites are
prepared once per pytest session, with source/tool/artifact identity checks;
candidate files and negative controls are compiled anew. This development-only
reuse is never consulted by runtime certification. A changed source, tool,
artifact, version or unsuccessful preparation invalidates reuse.

Independent negative controls are compiled in a bounded host thread pool (at
most eight workers and no more than the host CPU count). Every original file is
compiled once with its own owned process, 60-second compiler timeout, output,
nonce and receipt. The test's original 60/90/120/180-second outer deadline is not
increased. Transport failures cancel outstanding runs and cannot count as a
negative proof; the original diagnostic predicates are resolved only after actual
compiler results arrive. This parallelizes independent validation, not source
generation or acceptance, and performs no retries. The public canonical checker
does not use this development helper.

```powershell
cd D:\sylph-tr
.venv\Scripts\python.exe tools/testing/run_test_group.py check
.venv\Scripts\python.exe tools/testing/run_test_group.py core
.venv\Scripts\python.exe tools/testing/run_test_group.py api
.venv\Scripts\python.exe tools/testing/run_test_group.py search
.venv\Scripts\python.exe -m pytest -q tests/integration/test_lean_transport_runtime.py tests/integration/test_lean_supervisor_native.py
.venv\Scripts\python.exe -m pytest -q tests/unit/test_canonical_local_refinement.py tests/integration/test_canonical_offline_chain.py
cd formal
..\tools\environment\lake-wsl.cmd build
..\tools\environment\lake-wsl.cmd build SylphTRFormal.CanonicalBridgeV1 SylphTRFormal.RepairCarryV1 SylphTRFormal.CanonicalRefinementV2
..\tools\environment\lake-wsl.cmd env lean CanonicalV2Audit.lean
..\tools\environment\lake-wsl.cmd env lean CanonicalV1Audit.lean
..\tools\environment\lake-wsl.cmd env lean Audit.lean
```

The offline HTTP Codex adapter test supplies matching fake provider/readiness
components. A separate HTTP negative test verifies that an unready provider still
returns 503 before provider construction. The production readiness gate is intact;
these offline tests do not depend on an installed/logged-in Codex CLI.

The existing Linux CI installs the pinned Lean and Python dependencies and runs
these mandatory tests through Core/API/Search; it now builds/audits v2 as well.
Windows+WSL execution is not evidence that native Linux Python execution passed.
The Linux standard-library supervisor test is a narrower separate check.
HTTP regressions use actual HTTP/workflow and actual Lean, with synthetic model,
Tamarin and reviewer components: they are not real protocol proof experiments.

## Deployment and next real validation

An absent trusted public catalog/manifest keeps runtime retrieval `atomic_only`;
existing derived indexes do not authorize loading a historical corpus. Estimated
tokens are not provider-exact budgets; lexical coverage is not natural-language
entailment. Hard proof resource guards remain, including the present WSL1 limit.
No paid request, Tamarin experiment, download, LoRA training, restart or conversion
is part of this round.

Prepare a later public positive/negative experiment only after separate budget
authorization: a configured trusted public catalog with provenance, a supported
bounded Tamarin runtime (e.g. owner-prepared WSL2 or Linux), pinned prover/Maude/Lean,
explicit CPU/memory/time limits, one frozen public source/plan and its independent
reviewer are prerequisites. Propose at most one positive and one mutated negative
case, no automatic repair loop, and a maximum of 120 seconds per prover invocation
subject to the approved workflow budget. Budget at most three model requests per
case (requirement extraction, action generation and independent fidelity review),
six total, each at most 90 seconds. A 4,500-token output size is a planning target;
it is not a provider-exact cost cap unless that provider enforces it. Monetary
approval and a working CLI/provider are prerequisites. Propose at most four prover calls total (at most two per case for executability
and security obligations), one process at a time with an enforced 4 GiB memory limit, and at most three 30-second Lean
processes per case; stop when any approved aggregate limit is reached.
The owner must approve the extracted draft and any source-changing revision.
Stop on unknown/timeout, missing authority, mismatch, unsupported semantics,
cancellation or exhausted budget. Save each status and actual resource/call count;
do not relabel a blocked local refinement as protocol success or tune on hidden data.
An expected positive Tamarin result still retains every unproved refinement duty;
it cannot establish final acceptance while those duties remain open.
