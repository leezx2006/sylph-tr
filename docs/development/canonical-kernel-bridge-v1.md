# Canonical kernel bridge v1

The production report/witness has advanced to 2.0. This document retains the
v1 layer and its scope; see [local refinement v2](canonical-refinement-v2.md)
for the added checks, theorems and process transport. No global blocker is discharged.

The `semantic_action` pipeline remains the production entry. Its actual
`compile_semantic_action_plan` projection is consumed by
`verification/canonical_kernel_bridge.py`; this is neither a second generator
nor a proof-producing model call. `canonical_source_obligations.py` checks the
source against independently parsed actual rules and formulas, then the bridge
lowers the complete expanded rule facts to `DirectTamarinState` and checks a
numeric witness with the existing Lean static kernel.

The declared profile is `signature-linear-static/1.0`.

| Area | Current check and limit |
| --- | --- |
| Source identity | Actual environment, original/scheduled plans, IR, properties, model bytes and checker version are bound; source provenance and host confirmation retain their separate existing gates. |
| Roles and keys | Actual signing ownership, verification-key pairing and trusted public-key premises are checked. Signing registration must explicitly be repeatable. Public-key trust is a declared symbolic input, not a proof of a certificate chain. |
| Terms | Ordered frozen transcript relations and input categories for identity/context binding, ordinary signatures, ternary verification and explicit equality; actual let aliases are recursively expanded. Authentication relations retain producer/verifier, evidence and message identities. A distinct local transcript can discharge a message identity only through an actual earlier equality guard in that transition. Native scalar terms are parsed by the finite surface parser, not copied into Lean source. |
| Fresh values | Declared Nonce/Challenge creator, actual `Fr` premise, same-rule origin and all subsequent variable occurrences are checked. This does not prove global Tamarin freshness semantics. |
| Network | Explicit declared message fields, sender/receiver roles and a source send before each receive must match actual `In`/`Out` facts. Dynamic rebinding of an existing observation is outside this profile. This is not a Dolev-Yao deduction/trace-refinement theorem. |
| State | Noninitial linear state, access roles, exact owner/ordered payload and per-operation producer/consumer occurrences. Independent availability checks require an earlier distinct producer, at most one consume, no dangling continuation, no terminal output of a continuation, and at least one terminal transition. Persistent/initial state, transferred Verified capabilities and overlapping dynamic network/state observations require separate profiles. |
| Events and goals | Actual event fields and occurrence counts, local successful-verification guards, exact completion markers and shared interface fields. Source actions are not silently deduplicated; only persistent key premises can be shared. Agreement goals with matching field vectors require exactly one running and commit occurrence, including exact formulas and quantifiers. Extended correspondence, secrecy goals and other crypto need separate profiles. |
| Threat | Explicit active Dolev-Yao and no declared compromise. Other assumptions are reported unsupported rather than replaced by weaker assumptions. |
| Trace/session scope | Finite source plans and complete numeric rule inventories are checked. There is no bounded-session security theorem and no unbounded-session/MSR equivalence theorem. |

`passed` means the independent finite source checks passed and the numeric
kernel query returned true. `rejected` means an actual applicable obligation
failed. `unsupported` identifies a different declared fragment and cannot close
the kernel obligation; the pipeline may retain developmental analysis with an
explicit certification blocker. `dependency_unavailable` and `cancelled`
preserve execution diagnostics; neither means a statically impossible branch.

The witness contains the actual surface facts, binder mapping, atom and function
tables, source-operation obligations and direct state. Ternary verify preserves
all arguments through an arity-specific function tag and an ordered pair.
`CanonicalBridgeV1.lean` proves variable preservation, fact-header preservation
and reflection of the executable equality/Finish/coverage check into the existing
`ReadyToFinish`, `StaticGood` and action-coverage predicates. No full trace
refinement or encoding-injectivity theorem is claimed by this version.

The runtime evaluates the numeric check with Lean `#eval`; its reflection
theorems are checked by Lean's kernel. The evaluation runtime, Python parser,
source checker, numeric encoding, process transport and official Tamarin
semantics remain explicit trusted or unproved boundaries. A separately exported
concrete instance can also carry `checkB ... = true := by decide` and the derived
`StaticGood` proof term; it must retain its own exact input and source identity.

`verify_report_binding` rechecks actual model terms and formulas, source
obligations, witness structure and hashes, layer/status claims, exact probe hash
and current real checker source/olean identity. It does not itself grant host
authority. The host receipt and independently signed fidelity review remain
separate mandatory gates. A test transport is explicitly `test_double`, with
zero Lean process calls; it cannot establish formal authority. Both new and
legacy lake configuration names are supported; conflicting tools are rejected.
Native Lean is preferred, with the WSL wrapper used only on Windows when no
native tool is available.

The existing typed-key identity, compromise and other concrete-refinement
blockers remain in force. `full_refinement_proved`, `protocol_security_proved`
and `natural_language_fidelity_proved` remain false in every bridge report.

New formal sources have their own identity. The frozen historical root imports,
`SOURCE_SHA256SUMS`, theorem statements and prior evidence are unchanged.
Reproduce the formal checks from `formal/`:

```powershell
D:\sylph-tr\tools\environment\lake-wsl.cmd build
D:\sylph-tr\tools\environment\lake-wsl.cmd build SylphTRFormal.CanonicalBridgeV1 SylphTRFormal.RepairCarryV1
D:\sylph-tr\tools\environment\lake-wsl.cmd env lean CanonicalV1Audit.lean
D:\sylph-tr\tools\environment\lake-wsl.cmd env lean Audit.lean
```

The unit module `tests/unit/test_canonical_kernel_bridge.py` includes coordinated
target/metadata mutations, property weakening, extra restrictions/rules,
rehashing forged witnesses/reports, malformed inputs and a mandatory
`real_lean` positive/negative kernel check. Formal test registration and the
actual HTTP control-point checks are maintained by the main runtime integration.

The adversarial regressions also remove constraints before compiling and then
coordinate the original environment, source plan, IR metadata and all their
hashes around the weaker result. Frozen transcript order, authentication
relations, binding categories, terminal-state discipline and event multiplicity
are rechecked independently; consistent hashes alone do not establish those
obligations. Nonempty relation categories outside the declared fragment return
`unsupported` instead of being silently discarded. This first profile also
requires each frozen transcript relation to have an actual construction, and
each authentication relation to have a checked signature producer and verifier.
Unused or partially realized declarations remain `unsupported`; their presence
in an environment does not make them discharged source obligations.
