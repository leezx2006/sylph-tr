# Decoded executable contract and actual surface bridge

This increment connects a **decoded named executable contract** to the actual
numeric `SourceStatefulV6` programs for the public SignedChallenge candidate.
It does not close the raw JSON, official Tamarin, tool safety, independent
natural-language fidelity, or user-confirmation obligations.

## New theorem and exact boundary

`SourceContractV7` has named declarations for actor, key identity/ownership,
public/private pairing, state ownership/access/fields/persistence, public values,
rule identity and completion events. Its twelve operation constructors cover
receive, build, sign, verify, compare, emit, send, terminate, fresh, state read,
state creation and registration. A read explicitly distinguishes consuming
linear state from reading persistent state. Ordered operation lists define
atomic transactions; registration is a repeatable transaction.

The executable certificate `checkB named actual` checks every declaration and
operation of the represented program, using explicit injective name-to-address
maps. `listCheckB` requires an exact ordered program inventory. Its premise is
a closed Boolean check of the actual structures, not an assumed semantic
correspondence or authentication property.

The named interpreter implements the operations independently of the numeric
`evalOp` and `evalOps`. Theorems establish:

- `checked_evaluate`: equal dynamic evaluation for every valuation, including
  failures, field ordering, verification capability updates and termination.
- `checked_execution_iff`, `checked_step_iff`, `checked_run_iff`: the same initial
  state, final state and event trace in both directions, for arbitrary finite
  runs, including attacker steps and concurrent interleavings.
- `checked_trace_property_iff` and `checked_nonempty_execution_iff`: transfer of
  trace properties and nonempty executions in both directions.

This is a genuine operational correspondence beyond list equality. It is still
a connection **within the custom execution semantics**. Both sides deliberately
share the term algebra, explicit numeric store addresses, lookup/fill/readRefs/
pack primitives, initial effects, execution admissibility, result-state update
and attacker primitives. Declaration resolution itself is defined by the
shared explicit maps. These are stated semantic definitions, not independent
implementations of official Tamarin. A variable spelling is not a session ID.

## Actual input and trusted extraction

`source_contract_v7.py` reads the actual validated requirement environment and
action plan. It does not call a generator, planner, lowering or exporter to
obtain an expected answer. The target program is the separately exported actual
program. Actual binder allocations are proposed alpha addresses; source origins
must be consistent and distinct. Already-bound fill slots do not create a new
value origin. Target fact names/IDs are read from the actual surface, while
arity and persistence are checked against the frozen source declaration.

The current explicit profile requires active Dolev–Yao, no compromise, current
v3 source semantics, ordinary signing/verification keys with repeatable private
registration and registered public keys, empty initial private knowledge/state,
and an injective-agreement goal. Legacy defaults and uncovered transactions
are reported unsupported for this bridge; older scoped export remains usable.
There is no session bound, unique-registration assumption or fixed scheduler.

The complete executable operation/declaration projection is proved. The
following remain trusted Python work: strict JSON byte decoding, schema/type
validation, normalization, static goal/behavior/atomic-group validation,
role/public-identity association, construction of the named executable view,
selection of addresses and fact identities, and Lean literal rendering.
The retained `declaration_inventory` and `static_contract_scope` are provenance
records, not Lean theorems about those JSON fields. This is **not** a proof of
the original JSON parser or of every static requirement-language feature.

## Actual candidate and evidence

The exporter keeps the original four bundle files and adds witness fields
`source_contract_v7` and `surface_contract`. Each of the four actual programs
has `actualNamedContractCheckN` and `actualNamedEvaluationN`. The list has
`actualNamedContractsChecked` and `actualNamedRunCorrespondence`.

`actualNamedInjectiveAgreement0` transfers the existing exact source formula
theorem. `actualNamedOperationalExecutability` transfers the independently
constructed actual execution and its HostDerivedExecutability formula, while
also stating `trace ≠ []`. The prior authentication, unique-commit, formula,
source-transfer and target-executability declarations remain required evidence.

`check_source_proof_bundle.py --require-input-contract --require-authentication`
reconstructs from the caller's complete actual candidate, requires these
declarations, runs real pinned Lean, audits their proof dependencies, and checks
identities again after execution. Missing declarations or unsupported contracts
fail the requested claim. Test doubles cannot issue a kernel receipt.

The proof request, bundle and production inventory versions are bumped. The
checker source manifest includes both new checks and the formal module.
Changed requirements, plan, IR, model, formula, maps, checker, semantic source
or tool invalidate the old evidence. Rehashing saved success flags is rejected.
An inventory never performs a Lean call or grants proof authority. Strict final
acceptance remains independently calculated and continues to block.

## Actual surface and official semantics

See [actual-surface-connection.md](actual-surface-connection.md). The new lexical
inventory accounts for all original model bytes and all rules, facts, crypto
declarations, restrictions and lemmas through the finite parser; mismatched
parsed inventories are rejected. This is engineering evidence, not a proof of
parser equivalence with the official grammar.

A confirmed parser defect is fixed: implication is right-associative, with iff
at a lower, non-chainable precedence, matching the pinned 1.12.0 grammar.
`F ==> T ==> F` previously read as `(F ==> T) ==> F` and changed truth value.
The actual fully parenthesized SignedChallenge model is unchanged.

All five official obligations remain open: `actual_surface_decode_sound`,
`admitted_equational_semantics_adequate`, `official_core_run_coverage`,
`equality_restriction_guard_equivalence`, and
`official_formula_satisfaction_preserved`. The existing custom guard/Eq theorem
does not discharge the official restriction obligation.

## Reproduction and restrictions

Use the repository virtual environment and formal Core/API/Search entry points.
The task directory records exact commands, source freezes, original failure
logs, the reconstructed actual input, proof instance and axiom output.
New tests are registered in `tools/testing/test-groups.json`; the new formal
definitions/specifications are included by `RefinementV6Audit.lean`.

No Tamarin protocol or parse experiment, model call, training, server access,
large download or system change is part of this increment. The public input
remains an unconfirmed draft. `typed_signature_key_identity.concrete_refinement_unproved`
is retained; decoded contract correspondence cannot alone grant final acceptance.
