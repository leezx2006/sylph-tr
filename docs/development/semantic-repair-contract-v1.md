# Host-owned semantic correction contracts v1

The canonical deterministic repair stage consumes two executable templates.
The runtime obtains the frozen contract from the host store. A model may not
provide a replacement host contract, classification, success flag or proof.

| Class | Meaning | Current authority |
| --- | --- | --- |
| Representation preserving | Reorder an existing local producer or split a same-step internal state schedule, subject to the existing footprint checks. | A proposed bounded representation transformation; complete reanalysis remains required. No general trace equivalence is claimed. |
| Modeling correction | Restore a representation obligation required by the unchanged frozen environment. | Two checked semantic templates below. The incorrect parent's complete trace set need not be preserved. |
| Protocol redesign | Change the real message flow, attacker, goal or protocol assumptions. | A new explicitly authorized contract revision is required. The repair strategy policy cannot grant this authority. |

`continuation.restore_declared_flow.v1` restores omitted creation and consumption
of an **already declared**, noninitial, owner-only linear state. The two endpoints
must belong to that owner. It cannot add an environment declaration, public
message, fresh generator, key, event, goal or restriction. Automatic selection
requires a unique frozen state and actual owner-local producer/consumer; an
ambiguous or absent choice leaves the failure open. Full elaboration checks the
repaired field derivations and one-create/one-consume lifecycle.

`transcript.restore_requirement_components.v1` corrects the ordered references
of one actual `build_transcript` to its frozen semantic relation. The checker
compares the complete before/after plans and rejects any other change. It is a
modeling correction, not permission to add a stronger protocol mechanism after
an actual attack. A fully fixed model stays analysis-only.

The constructor and checker are separate. `check_semantic_repair` does not call
the proposal constructor: it replays the actual parent's failure, checks exact
diagnosed slot and host bindings, checks the real delta, attempts full candidate
elaboration, and rechecks previously satisfied document obligations. Stale/cross-task proposal
bindings fail before another kernel invocation. Every successful correction
gets a new candidate hash and invalidates kernel/static/model/proof/fidelity/
execution-receipt evidence. Complete independent checking and proof gates run
again; no old proof or review is promoted to the new candidate.

The correction report additionally records `evidence_dependency_impact`: actual
changed steps/operation slots and the reachable union of old/new declared
message/state dependencies. Removing an edge cannot hide its old consumers.
This explains a bounded static impact range, not global or cross-session
independence. It authorizes neither local-evidence nor proof reuse; complete
reverification and every original refinement blocker remain required.

The executable report schema/checker is now `1.1` (template IDs stay `v1`).
`checked=true` means the actual delta meets the template footprint, including
the carry kernel when applicable. It does **not** mean complete elaboration.
An incomplete typed result includes `elaboration_diagnostic`; the carry witness
then says `typed_postconditions=pending_complete_elaboration` and contains no
claimed scope/lifecycle proof. Such a candidate remains rejected by the full
pipeline. It can become the parent of the next bounded correction; each step
replays its own diagnostic, uses its own parent/child hashes and exact allowed
locations, and retains its lossless `actual_delta` plus digest. No trace set is
assigned to an unelaborated plan, and no equivalence with an erroneous parent
is claimed.

## Five result layers

Every repair attempt exposes the same `repair_levels` fields through stored
results, the public API and `repair_statistics`. Missing evidence is false.

| Field | Exact meaning |
| --- | --- |
| `template_applicable` | The host selected a supported template or closed edit scope for this task and diagnostic. |
| `delta_compliant` | The independently checked actual diff fits that scope and frozen contract. |
| `full_elaboration_succeeded` | The entire actual child elaborates/compiles, including unchanged steps. |
| `revalidation_completed` | The host evaluation returned current model/IR/projection-bound, definitive results for every compiled executability/security target, with passed rule seals and static checks. A falsified goal is a completed negative result. Missing goals, timeout, unknown, tool errors or early rejection are incomplete. |
| `task_accepted` | That candidate's host result is strictly accepted with all goals verified and fidelity passed. This field records the host result; it is no independent acceptance authority. |

`accepted` on repair attempts now aliases only `task_accepted`.
`candidate_committed` records an intermediate candidate selected for further
checks. `revalidation_attempted` records calling the evaluator; it cannot stand
in for a completed verification chain. The counters count attempts at each
layer, not protocol samples or a model success rate. Requirement-plan ingestion
attempts (`requirement_semantic_plan_attempts`) have their existing separate
validation meaning; they are not included in repair statistics.

## Measured composition scope

The development matrix uses actual elaboration/delta checks and explicitly
synthetic downstream proof/fidelity results. Its entries do not measure LLM
generation, actual Tamarin security or independent protocol generalization.

| Frozen case | Earlier driver | Current bounded driver |
| --- | --- | --- |
| One omitted declared continuation | One correction, complete elaboration | Same; complete revalidation still required |
| One transcript component mismatch | One correction, complete elaboration | Same |
| Two independent omitted continuations | No unique automatic selection; stopped | Still unsupported automatically; also rejected at the direct template entry when the diagnostic is ambiguous |
| Two transcript builders mismatched | First proposal blocked by second elaboration failure | Two exact sequential corrections; first remains rejected, second fully elaborates |
| One continuation plus one transcript mismatch | Carry proposal blocked by remaining transcript failure | Carry delta/kernel checked with typing pending, then exact transcript correction; two iterations |
| Local representation reorder plus transcript correction | Two successive transformations | Same; each has a new binding and diff |
| Ambiguous frozen states/endpoints | Automatic stop | Automatic and direct choice both stop; a preferred state is not host authority |
| Multiple frozen security goals | Complete elaboration possible | Same; all targets must independently finish before revalidation is complete; none may disappear or regress |

This is a finite supported composition table, not generic multi-defect repair.
The same deterministic count and fingerprints survive stage reentry. Failed
kernel/operator attempts consume that count too. Exhaustion returns the actual
remaining failure, never inherited proofs/fidelity or a fresh budget. A protocol
redesign remains blocked until a new explicitly authorized requirement revision.

For continuation correction, the checker extracts numeric data from the actual
frozen declaration and before/after operations. Original operations retain their
complete canonical JSON bytes. Added state operations encode the actual endpoint,
role and ordered field slots. `RepairCarryV1.lean` reflects the finite predicate:
erasing the two added internal state operations yields the exact original plan,
and the added endpoints carry the frozen ordered payload. The real Lean client
checks this concrete instance with checker/probe identity, deadline and
cancellation. It does not consume self-reported `producer_has_fields` booleans.

This is a local correction result over the encoded action plans. Extraction,
JSON interpretation and the shared typed elaborator remain trusted dependencies;
the separate canonical bridge checks actual compiler/target correspondence.
The carry theorem is **not** full MSR trace equivalence, reachability, security,
natural-language fidelity or concrete cryptographic refinement. Transcript
correction has a checked frozen-relation/typing result, without a Lean trace
claim. Existing typed-key/compromise refinement blockers remain unchanged.

Runtime entry: `semantic_execution_deterministic.repair_lifecycle`. Host API:
`semantic_repair_authority.apply_registered_semantic_repair(parent, environment,
template_id=..., parameters=..., job=..., host_contract=...)` returns the proposed
plan, its exact binding and the independently checked correction report.
`acceptance.repair_assurance.check_requirement_correction` can independently
recheck supplied actual artifacts. An absent/false/error/timeout kernel result
cannot authorize the carry correction or become a stable impossibility proof.

Offline control-flow tests explicitly inject a synthetic kernel transport. The
`real_lean` test uses installed Lean 4.33.0, checks an actual repaired plan through
the runtime stage, and rejects an altered payload order. No Tamarin execution,
provider request, model download or historical artifact rewrite is involved.
