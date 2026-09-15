# Verifier-Guided Test-Time Search

`verifier_guided_search` now uses failure-code-guided constrained repair. The
language model is a decision selector, not a source-code or patch generator.
It can return only the closed object below; the dynamic schema enumerates each
valid template/target/slot combination and rejects all additional fields:

```json
{
  "template_id": "registered template",
  "target": "machine-listed node",
  "arguments": {"slot": "machine-enumerated value"},
  "justification": "audit text only"
}
```

`upstream_regeneration_required` and `no_safe_template` are backend-owned
dispositions and are never model outputs.

The backend owns the parent hash, target obligation, expected effects, AST
copy, mutation and schema-2 typed-patch compilation. Model output containing
source, `typed_patch`, `changes`, `unit_ast`, or backend metadata is rejected.
System-owned verdict and evidence fields such as `passed`, `verified`,
`accepted`, `proof_status`, and `evidence` are rejected recursively.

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
  -> affected-gate rerun and evidence/hash binding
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
  "per_tamarin_timeout": 60,
  "max_candidates": 64,
  "max_repair_rounds": 6,
  "max_repeats_per_error": 3
}
```

The response retains `verified_success`, budget use, best candidate and the
search DAG. Each constrained attempt/edge additionally contains
`repair_audit`: normalized failure codes, eligible templates, preconditions,
model decision, decision signature, slot validation, compiled patch/signature,
diff report, static/semantic gate reports, verifier result and outcome.
The compiled patch also binds the semantic repair decision, protected artifact
hashes, repaired candidate hash, and the exact Gate 2--8 rerun set. Gate 8
rejects missing gate evidence or any decision/source/protected-artifact drift.

Equivalent decisions and compiled patches are deduplicated separately.
Rendered candidates are additionally deduplicated by `candidate_hash`, so two
different repair decisions cannot spend verification budget on identical
Tamarin source. Each candidate carries per-failure-type counts and an error
state signature. Repeated error types and a repeated error-state signature on
the same ancestry path are pruned as bounded-search loops.
SQLite schema version 2 persists the repair audit on search edges and repair
trajectories, with automatic migration from existing databases.

Every accepted or rejected repair attempt is projected into the auditable
transition chain `candidate -> violated_constraints -> selected_repair ->
new_candidate -> new_validation_result`. Candidate ranking is lexicographic:
fewer hard-constraint violations, greater verifier progress, then smaller
mutation size; deterministic verifier cost is only a final tie-breaker.

## Compatibility and success semantics

`VerifierGuidedTestTimeSearch` has an explicit
`legacy_typed_patch_proposer=True` compatibility option for old deterministic
tests/tools. It is off by default, is not a model-safe boundary, and is not
used by the production API. The production VOST path fails closed when a
parent AST is unavailable instead of asking a model for a free-form patch.

Timeout, unknown, tool error and unclosed obligations are never success. Only
all required obligations closed after deterministic gates and Tamarin may set
`verified_success=true`.

The terminal `status` is one of `rejected`, `exhausted`, `tool_error`,
`falsified`, or `verified`. Timeouts and budget limits are `exhausted`; external
validator failures are `tool_error`; non-repairable constraints are `rejected`.
A Tamarin counterexample may trigger only registered protocol/rule repair
templates. It never enables lemma-rewrite templates, and an unrepaired genuine
counterexample remains `falsified` rather than weakening or deleting the
property.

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
