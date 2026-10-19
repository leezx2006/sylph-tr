# Canonical constructor-MSR trace refinement v3

This release connects the independently reconstructed source-rule inventory and
the actual parsed canonical target to a versioned executable-rule semantics.
The canonical report/witness versions are `3.0`. The earlier source admission
profile `signature-linear-static/1.0` is unchanged; the new theorem's domain is
explicitly `signature-constructor-msr/1.0`.

## Admission and frozen public fragment

The public fixture declares Alice and Bob, Bob's fresh challenge, an ordered
transcript containing both identities and the challenge, Alice's registered
signing key, Bob's local transcript comparison and registered verification,
owner-only `PendingChallenge`, Running/Commit and injective agreement. The
draft remains unconfirmed; the offline fixture is not a model extraction result.

| Input | Explicit admission check and boundary |
| --- | --- |
| Operations | `fresh_value`, message receive/send, transcript construction, identity/context binding, registered signing/verification, state create/consume, event emission, field comparison and terminal operation are checked against closed field sets. Unknown operations/fields cannot disappear. |
| Terms | Agent, Nonce, Challenge, Transcript, Signature, Verified, Payload, Request and SessionId; target `pk/1`, `sign/2`, `verify/3` and ordered tuples. Other function arities or crypto require a separate profile. A `Verified` value in state is outside this profile. |
| Keys | Actual fresh `SetupLtk_*` rules, owner/key identities, persistent `Ltk_*`/`Pk_*` facts and public-key publication are checked. Signing is owner-only; verification uses the declared paired registered key. Advertised unpinned keys are unsupported. |
| Attacker | Input must explicitly equal active Dolev–Yao with `compromises=[]`. Conditional or positive compromise is not converted to an empty list. The proved core's equational limits below still apply. |
| State/access | Noninitial, nonpersistent continuation; ordered fields, declaration access roles and create/consume lifecycle checked. The fixture is owner-only. Declared cross-owner access keeps its separate refinement blocker. |
| Goals/events | Actual complete event vectors, injective/noninjective agreement and host-derived executability are checked. Extra argument-correspondence mappings require a separate profile. Removing events/goals or changing formulas is rejected. |
| Restrictions | Exactly the admitted Equality restriction. Added, removed or altered restrictions do not acquire proof authority. |
| Registration/sessions | Explicit repeatable registration. Arbitrary finite interleavings in the core; no single-session or at-most-once assumption is silently added. At-most-once input is unsupported. |
| Size | At most 64 declared source steps, 128 operations per step and 128 actual rules, plus bounded syntax depth/node/byte checks. These are input-processing limits, not a bound on runtime sessions or trace length. |

These checks run in `canonical_source_obligations.py` and candidate lowering,
before any kernel dispatch. Unsupported initial private knowledge, persistent
state, encryption, DH, compromise timing and extended goals remain explicit
failures, with the original input intact. Admission checks are trusted Python
logic; their presence is not a proof of a complete source-DSL operational model.

## Meaning and direction of the guarantee

`CanonicalTraceV3` defines rules with linear and persistent premises and
conclusions, one ground substitution per firing, fresh assignments and history,
network inputs/outputs, guards, and event batches. Linear resources are consumed
with multiplicity modulo permutation. Persistent premises are reusable. Network
inputs must have an explicit constructor-adversary derivation. A signature guard
checks the signed message and the public/private-key constructor equation; it
does not assume an arbitrary received key is authentic.

The source terms are `CanonicalBridgeV1.SurfaceTerm`; target terms are `TamTerm`
with the arity-tagged injective encoding. Fresh ground names are represented by
numeric atoms and are distinguished from public names by the operational state,
not by the misleading spelling of the target `publicConst` constructor. No
private name becomes adversary knowledge simply because its encoding is numeric.

Theorems establish initial-state correspondence, substitution and guard
correspondence, adversary derivation preservation, one-step simulation, and
source-to-target simulation for arbitrary finite traces of this operational
core. There is no fixed session or trace-length bound in those theorems. This
does not establish an unbounded-session result for the official Tamarin model.

The safety transfer direction is:

```
checkB actualSourceRules actualTargetRules = true
TargetSafe actualTargetRules publicNames property
  => SourceSafe actualSourceRules publicNames (property composed with encodeTrace)
```

The target-safety premise remains a premise. Executing the rule equality check
does not prove a security property. Authentication reflection preserves full
ordered argument vectors and prior event-batch order. Empty batches preserve
internal-step ordering; events in one rule are not incorrectly treated as
strictly ordered. A separate nonempty concrete execution must establish that
the public example is executable in this core.

Injective authentication additionally preserves uniqueness of the commit batch
for a complete ordered argument vector. This is also a conditional transfer,
not a proof of the public candidate's authentication premise. Explicit attacker
fresh-name steps add a previously unused, non-public name to attacker knowledge;
honest and attacker allocation share the same global freshness history.

## Actual production binding

The indexed observation lemmas `encoded_fact_injective`, `eventAt_encode`,
`eventAt_corresponds` and `event_argument_at` preserve/reflect an event at the
same batch and within-batch slot, including its complete signature and ordered
arguments. The actual instance exporter emits closed source/target observation
theorems for protocol events and records their positions and fact digests.
These are facts about the defined encoded core and the concrete execution,
not a proof of the complete source DSL or official Tamarin timepoint semantics.
All existing source-projection/formula/security/fidelity duties remain open.

The compiler's source-side admission closure is an explicit checker identity
root even though the independent checker does not execute the generator. This
retains source identity for local evidence, authentication, elaboration and
semantic analysis after dependency separation. Hashing that closure does not
make it an independent proof of those Python definitions.

`canonical_local_refinement.py` computes expected facts and terms from admitted
source operations without asking the generator for the answer.
`canonical_trace_refinement.py` reconstructs host completion observations from
source interfaces, collects every actual fact occurrence, and builds complete
source rules. A second projection builds target rules from the actual parsed
model. Only identical persistent key premises may share an occurrence; linear
facts and persistent conclusions retain their multiplicity.

The existing canonical Lean query now also checks
`CanonicalTraceV3.checkB probeTraceSource probeTraceTarget`. Both values are
rendered independently. The new theorem source is checked in the actual query;
source files, checker, witness, source plan, IR, properties, model bytes, tool
identity and process receipt remain bound by the existing mechanisms. Strict
verification rebuilds the whole trace inventory and the exact summary.

The production path remains `semantic_action_pipeline` → actual canonical
compiler → independent source/target checker → complete lowering → real Lean
query → host-bound result/receipt → `strict_verdict`. The strict policy derives
feature blockers afresh from the validated environment and actual plan/IR.
Search certificates and repair certificates retain their own narrower contracts;
neither can replace this candidate check or close a trace/security obligation.
The workflow HTTP projection includes the trace scope and remaining duties,
without exporting the numeric witness or local execution paths.

Failure reports cannot attach successful trace/local claims. Unsupported and
pre-dispatch cancelled reports carry no witness or execution authority; timeout,
unknown, cancellation and other unfinished executions retain a negative trace
summary. Old v2 reports, rehashed altered witnesses, extra authority fields and
cross-candidate evidence do not acquire v3 authority.

## Proof forms and remaining obligations

The generic Lean theorems have kernel-checked proof terms. The production
`#eval` result is a runtime-checked premise of those theorems, with the Lean
execution runtime in the TCB. It is not a newly issued closed concrete proof
term. The public instance exporter produces a separate closed Lean file that
must actually compile; its evidence is recorded independently.

The trusted computing base includes input normalization and source confirmation,
the shared target/formula parsers, independent Python source evaluation and
enumeration, numeric encoding/serialization, Lean's kernel and standard axioms,
the Lean runtime for `#eval`, pinned compiler/imported `.olean` identities, the
owned native/WSL process transport, OS and host evidence store. Source extraction
and target parsing can share bugs; the theorem does not remove that risk. An
eventual Tamarin run would add the external prover and its interpretation to the
tool chain. The closed instance exporter itself grants no host or user authority.

The following remain outside the established guarantee:

| Obligation | Current status |
| --- | --- |
| Full action-DSL operational semantics to source-rule projection | Python extraction is trusted; no complete DSL simulation theorem. |
| Official Tamarin parser, equational quotient, built-in and restriction semantics | Not identified with this constructor core. In particular arbitrary nested verification equations are not a claimed normalized Tamarin semantics. |
| Ground term sorts and function universe | Non-fresh substitutions require ground terms, without a complete Tamarin sort-domain interpretation; adversary constructors use numeric symbols. Network inputs may contain nested verification expressions even when source operations do not. |
| Global registered-key provenance and the full typed-key feature | Still blocked; the rule inventory and local verification guard do not alone discharge the original feature. |
| Concrete property AST/lemma to core authentication predicate | The existing exact formula check remains; no complete formula-semantic transfer proof. |
| Real Tamarin security/executability | Not executed in this offline round. |
| Natural-language fidelity | User confirmation and independent final review remain mandatory. |

All previous `refinement_policy.py` duties remain. `discharged_blockers=[]`,
`full_refinement_proved=false`, `protocol_security_proved=false` and
`natural_language_fidelity_proved=false`. The operational-core theorem is not
permission to change the input attacker, remove a goal, insert a restriction,
weaken a trace claim, or accept an unsupported cryptographic feature.

## Checked registration provenance inside the constructor core

The independently versioned subwitness
`sylph-tr.canonical-registration-provenance/1.0` binds each declared signing-key
identifier and owner to its actual `SetupLtk_*` rule, fresh binder, and complete
`Ltk_*`/`Pk_*` signatures (numeric name, arity, persistence and kind). Its
inventory is rebuilt from validated source declarations and actual parsed facts;
deleting a row or changing a source label and rehashing cannot pass report
reverification. That declaration-to-numeric mapping remains trusted Python code.

`RegistrationValid` checks **every** producer of the selected Pk signature,
including producers in an otherwise identical source/target rule inventory.
Each must be the specified setup rule, use the specified fresh binder, produce
exactly `[owner, pk(material)]` for that Pk occurrence and also produce the
corresponding `[owner, material]` Ltk. A producer must exist. The runtime query
checks every extracted registration in addition to the existing trace equality.
Signature fields are serialized in full rather than replaced by constants.

`checked_initial_registered_pair` proves: for any finite `SourceRun` from
the empty initial state, a persistent fact with that Pk signature has the exact
declared owner and `pk(atom name)` material, where `name` is allocated in the
shared freshness history, is not public, and its paired Ltk is still persistent.
The induction covers honest firings and attacker fresh-name steps, arbitrary
interleavings and repeatable registration. No session bound or at-most-once
assumption is added. This theorem needs the checked schema and the actual run;
it does not need `TargetSafe`. It asserts neither material secrecy nor honest
signature production. Its target scope is the encoding of simulated source
states; it is not a provenance theorem for all arbitrary target substitutions.

The closed-instance exporter additionally emits `actualRegistrationChecks`
and `actualRegisteredPairs`, which must actually compile. A production `#eval`
and its execution receipt remain distinct from these closed proof terms.
The trace summary reports this core sub-obligation separately and leaves
`typed_key_feature_discharged=false` and `discharged_blockers=[]`.

The full `typed_signature_key_identity.concrete_refinement_unproved` blocker
remains. Connecting typed Signature/VerificationKey values, verification uses
and their exact source key references over full DSL executions, official
Tamarin equations/restrictions/sorts, and the concrete property formulas still
requires proof. The existing safety transfer is unchanged: target-core safety
under **TargetSafe** implies source-core safety for the encoded property. No
target safety premise, official protocol security or natural-language fidelity
is established by this registration invariant.

The parent report/witness versions stay at 3.0; the mandatory subwitness has its
own version and the changed checker/probe identities invalidate older receipts.
This is no expansion of the admitted feature set and grants no new acceptance.

## Actual-target fault matrix from the 2026-10-18 snapshot

The [32-candidate matrix](../../artifacts/module-improvement-actual-candidate-20261018-143024/candidate-matrix-run-02/actual-candidate-matrix.json)
belongs to the source/test snapshot captured at 2026-10-18 15:02:17 +08:00.
Thirty targets share the base source; the reserved-name source has its own
unchanged-target positive control and key-capture negative. Environment, action
plan, typed IR and DSL remain fixed within each cohort and across each target
mutation. Supported edits reparse the actual UTF-8 target and rebind its model,
unit and property metadata before independent checking; candidate-supplied
`passed` fields grant no authority.

The frozen results are seven accepted controls using an explicit synthetic
kernel, twenty semantic rejections before any tool call, two parse failures,
two outside-fragment syntax rejections and one controlled tool-error result.
Every row records the actual target hash, rejection layer and tool-start state;
syntax rejection is not counted as semantic rejection. Controls cover allowed
whitespace, formula parentheses, explicit `all-traces`, premise order, binder
alpha-renaming and the unchanged target in both source cohorts. The matrix
starts neither real Lean nor Tamarin. Separate marked integration tests execute
real Lean with synthetic model/Tamarin adapters; their commands and raw logs
are in the [snapshot report](../../artifacts/module-improvement-actual-candidate-20261018-143024/final-report.md).

The [dataflow review](../../artifacts/module-improvement-actual-candidate-20261018-143024/scope-and-dataflow.md)
identifies shared parsers and independently rebuilt source/target obligations.
Python extraction, parsing and serialization remain in the TCB and can share
bugs. Static/literal dependency closure, package initializers, explicit file
roots, byte-keyed caches and stale-report rejection were checked for this
snapshot. The [dynamic-loader review](../../artifacts/module-improvement-actual-candidate-20261018-143024/checker-dynamic-loader-review.json)
retains explicit review duties for computed modules, plugin loaders and semantic
file inputs. These finite mutations do not establish complete compilation
correctness, arbitrary dynamic-dependency discovery, official Tamarin semantics
or protocol security; all research blockers above remain.

## Offline and future validation

New unit and HTTP tests are registered in Core/API. They distinguish finite
source/target rejection, actual Lean rejection, execution failure, and open
protocol-level obligations. HTTP control-flow providers and Tamarin adapters
remain explicitly synthetic; the Lean process is real in the marked tests.

The two public pilot candidates share one frozen source, draft, plan, attacker
and goals. The negative changes actual target linear state into persistent
state. Its actual model and metadata are rebuilt consistently before independent
semantic rejection. It is a compiler-fault negative, not an observed Tamarin
attack. See [the public pilot preparation](public-trace-pilot-v3.md).

```powershell
.venv\Scripts\python.exe tools/testing/run_test_group.py check
.venv\Scripts\python.exe tools/testing/run_test_group.py core
.venv\Scripts\python.exe tools/testing/run_test_group.py api
.venv\Scripts\python.exe tools/testing/run_test_group.py search
# From formal/:
..\tools\environment\lake-wsl.cmd build SylphTRFormal.CanonicalTraceV3
..\tools\environment\lake-wsl.cmd env lean CanonicalV3Audit.lean
# From repository root; output must be a new directory:
.venv\Scripts\python.exe tools/evaluation/prepare_public_trace_pilot.py --output .local/public-trace-pilot-v3-new
```

Preparation performs no model, Lean, Tamarin or network call. It issues no user
confirmation or acceptance. Registered WSL version, cached artifacts and config
presence do not establish current hard-memory enforcement or provider readiness.
Missing trusted public catalog configuration keeps preparation `atomic_only`.
Estimated tokens remain estimates, and lexical coverage is not entailment.
