# Rule Variable Origin and State Lifecycle

Sylph-TR now checks where every Tamarin rule variable is bound before a repair
is allowed to reach Tamarin.  The checker operates on typed rule/message ASTs;
scalar terms are supported by a structural tokenizer only as a compatibility
path.  Regular-expression extraction is not used as the source of truth.

## Origin model

`analyze_rule_variable_origins` classifies direct bindings as `fresh`,
`network`, `linear_state`, `persistent_fact`, `public`, `let_derived`,
`term_derived`, `unknown`, or `ambiguous`.  For every variable it records:

- sort and exact `used_at` / `defined_at` AST paths;
- expected ProtocolIR/TamarinPlan provenance and observed premise origins;
- dependency edges for derived terms;
- status, repairability, and eligible registered templates.

The important safety rules are structural. `Fr(~x)` is accepted only when the
Plan declares that fresh value and ProtocolIR or role provenance confirms it.
Network input repair inserts the complete declared `In(message_term)`, never a
guessed `In(x)`. Persistent keys must retain their declared fact, ownership
argument, arity, and persistence marker. A variable used in a nested function,
tuple, action, conclusion, or `let` RHS is analyzed recursively.

Optional `ProtocolIR.variable_provenance` and `messages[].message_term` fields
make these proofs explicit. Existing artifacts remain valid; absence of enough
evidence produces `upstream_required`, not a guessed local patch.

## State lifecycle

`analyze_state_lifecycle` builds a producer-consumer graph for linear state
facts and checks frozen fact arity, semantic argument positions, ownership,
missing producers, duplicate consumption, and Plan/AST transitions. A backward
liveness pass starts at future actions and consumers and determines which
semantic payload must be preserved by predecessors.

A dropped payload receives a Level-1 repair candidate only when one already
bound term uniquely matches the missing frozen argument. Ambiguous or missing
evidence routes to TamarinPlan regeneration.

## Three repair levels

1. **Level 1 — deterministic:** the analyzer proves exactly one registered
   template and all slots. The backend compiles it without a model call.
2. **Level 2 — bounded selection:** several machine-derived options may be
   exposed as an enum-only decision schema. A model may select only an
   `arguments.slot` value bound to one backend `option_id`,
   but cannot emit source, AST, patch, variable, fact, or term text.
3. **Level 3 — upstream regeneration:** missing/conflicting provenance or
   lifecycle semantics returns `upstream_regeneration_required` for
   ProtocolIR or TamarinPlan. No local Tamarin call is made.

`compile_origin_repair` emits schema-2 typed patches. The normal search path
then applies the registry footprint checks, frozen IR/Plan hashes, action/fact
signatures, typed-patch validation, and static/semantic gates. It reconstructs
the child typed units and reruns origin/lifecycle analysis **before** invoking
Tamarin. New failures or an unresolved targeted failure reject the patch.

## Diagnostics and extension

Stable diagnostics use the `source.*` namespace, including
`source.variable.unbound`, `source.fresh.missing`, `source.network.missing`,
`source.persistent_fact.missing`, `source.let.dependency_unbound`,
`source.fact.arity`, `source.fact.argument_mapping`,
`source.state.variable_dropped`, `source.state.no_producer`, and
`source.state.double_consumption`.

To add an origin safely:

1. extend `OriginKind` and ProtocolIR validation;
2. add typed binding evidence in the analyzer;
3. add a versioned, sample-independent registry template;
4. generate slots only from frozen machine evidence;
5. implement compilation and a template-specific diff footprint;
6. add positive, ambiguity, spoofing, regression, and pre-Tamarin rejection
   tests plus a fixed offline evaluation case.

Do not label fake-verifier closure as real proof effectiveness. The fixed
offline comparison measures control-path safety and deterministic coverage;
real Tamarin closure must be reported separately with tool version, timeout,
input hash, and raw verification artifact.

## Validation

```powershell
python -m compileall -q src tests tools
python tools/testing/run_test_group.py search
python tools/testing/run_test_group.py core
python tools/testing/run_test_group.py api
python tools/evaluation/verify_fixed_effectiveness.py
python tools/evaluation/verify_diff_results.py
```
