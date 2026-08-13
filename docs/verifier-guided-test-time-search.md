# Verifier-Guided Test-Time Search

`verifier_guided_search` now uses failure-code-guided constrained repair. The
language model is a decision selector, not a source-code or patch generator.
It can return only one of:

- `apply_template`: choose one eligible registered template and one dynamic
  `option_id` enumerated by the backend;
- `upstream_regeneration_required`: route an IR/Plan/PropertyAST defect to its
  owning stage;
- `no_safe_template`: stop when no deterministic repair is justified.

The backend owns the parent hash, target obligation, expected effects, AST
copy, mutation and schema-2 typed-patch compilation. Model output containing
source, `typed_patch`, `changes`, `unit_ast`, or backend metadata is rejected.

## Pipeline

```text
FailureNormalizer
  -> RepairTemplateRegistry
  -> TemplateEligibilityEngine
  -> DynamicSlotSchemaBuilder
  -> RepairDecisionValidator
  -> TypedPatchCompiler
  -> PatchDiffInvariantChecker
  -> existing static/semantic gates
  -> variable-origin and state-lifecycle gate
  -> Tamarin
```

The default registry contains ten versioned, sample-independent templates
for fresh/input/state bindings, fact arity, state lifecycle, PropertyAST lemma
recompilation/action mapping, and backend-only metadata repair. A template is
eligible only when machine diagnostics and frozen ProtocolIR/TamarinPlan data
provide all required values. Variables can come only from declared fresh
values, declared network inputs, or predecessor state facts.

The source-of-truth analysis and its three-level repair policy are documented
in [Rule Variable Origin and State Lifecycle](variable-origin-and-state-lifecycle.md).

The diff invariant checker runs before Tamarin and records hashes for frozen
ProtocolIR, TamarinPlan and semantic fields. It enforces the template mutation
footprint, fact/action signatures, honest-trace actions and frozen lemmas.

## API

```json
POST /api/generation-requests/{request_id}/deepseek-run
{
  "reasoning_mode": "verifier_guided_search",
  "beam_width": 4,
  "candidates_per_node": 4,
  "max_depth": 6,
  "max_model_calls": 40,
  "max_tamarin_calls": 30,
  "max_wall_seconds": 600,
  "per_tamarin_timeout": 60
}
```

The response retains `verified_success`, budget use, best candidate and the
search DAG. Each constrained attempt/edge additionally contains
`repair_audit`: normalized failure codes, eligible templates, preconditions,
model decision, decision signature, slot validation, compiled patch/signature,
diff report, static/semantic gate reports, verifier result and outcome.

Equivalent decisions and compiled patches are deduplicated separately.
SQLite schema version 2 persists the repair audit on search edges and repair
trajectories, with automatic migration from existing databases.

## Compatibility and success semantics

`VerifierGuidedTestTimeSearch` has an explicit
`legacy_typed_patch_proposer=True` compatibility option for old deterministic
tests/tools. It is off by default and is not used by the production API.

Timeout, unknown, tool error and unclosed obligations are never success. Only
all required obligations closed after deterministic gates and Tamarin may set
`verified_success=true`.

## Validation

Run the local groups and the free fixed comparison:

```powershell
python tools/testing/run_test_group.py search
python tools/testing/run_test_group.py core
python tools/testing/run_test_group.py api
python tools/evaluation/verify_fixed_effectiveness.py
```

The offline comparison is explicitly a control-path/safety fixture, not a claim
of real-Tamarin end-to-end proof effectiveness. Existing hash-bound historical
and real-Tamarin evidence remains reported separately.
