# English-first requirement interpretation

Current automatic repair uses [policy 3](requirement-auto-repair.md): finite
symbolic content checks, explicit incomplete proposals, typed-consumer scope,
independent metadata transactions and quarantined semantic cases. Offline replay
of saved responses is separate from initial extraction or live model evaluation.

English is the primary language for protocol descriptions, model instructions,
semantic field names, public evaluation inputs and research-facing examples.
The console and host diagnostics may retain Chinese presentation. This is a
language convention on the existing review workflow, not a new interpreter or
a declaration that every protocol expressed in English is supported.

## Existing implementation

`src/sylph_tr/runtime/api/runtime_clarification.py` already sends English system
instructions for both extraction and targeted correction. The extraction
instruction says to use the source language. English input therefore requests
English model-authored descriptions and questions. The schema uses canonical
English field names and explicit enum values; display labels are not semantic
identities. These are instructions to an untrusted model, not a proven output
language guarantee. Host-generated questions may still use the console language.

The current pipeline is:

1. Receive the original protocol description and explicit model-call consent.
2. Propose a partial `RequirementSemanticPlan`, retaining unknown fields.
3. Check schema, references, source evidence and independent diagnostics.
4. Present unresolved choices and correction proposals to the user.
5. Freeze only after the existing authenticated confirmation requirements hold.

English input does not authorize inventing trusted keys, replay protection,
compromise assumptions, authentication strength or missing protocol behavior.
Requirement confirmation does not establish fidelity, executable refinement,
protocol safety or strict acceptance.

## Preserve the actual source

Do not automatically translate an input and then bind citations to that
translation as if it were the user's original text. `source_quotes` must be exact
excerpts of the actual source. Protocol symbols, role identities and message
fields must not be renamed merely to improve English prose.

The existing API also supports non-English text; this convention does not add
an ASCII filter or silently reject that compatibility. A translation supplied
by a user is a separately attributable supplement or explicit requirement
revision. It cannot silently replace the original source or its digest. Quoted
text establishes provenance, not natural-language entailment.

## Use the existing bounded correction path

`src/sylph_tr/requirements/requirement_review_correction.py` and the same runtime
entry already implement local typed corrections. They bind the parent draft
digest, authorized target paths, original-source and supplement quotes, and
rerun review after applying a proposal. The parent remains an immutable record.
An outdated digest, unsupported target or invented quote must not become a
successful repair. Unknown semantics remain unresolved; a model cannot answer
an authenticated user-choice question on the user's behalf.

Use this path for supported unconfirmed extraction mistakes, including a wrong
reference or missing relation with actual evidence. It is not a protocol
redesign mechanism. Transport failure or unavailable model capacity is an
execution failure, not an extraction mistake to repair by changing requirements.
Any further model-backed correction needs its own explicit invocation budget;
the initial extraction budget is not an unlimited repair loop.

The [bounded interpretation repair controller](requirement-auto-repair.md) can
allocate multiple correction invocations in one explicitly authorized finite
task. The host reserves each actual invocation, including host retries, against
that task's persistent budget. It retains the same correction and confirmation
gates; restart, resume and a new candidate do not replenish the authorization.

## Evaluate initial extraction and correction separately

For each English case, retain its raw source, any declared outer-whitespace
normalization, source hash, schema and prompt, requested model, source snapshot,
raw response, diagnostics, calls, elapsed time and reported or missing usage.

Record initial extraction outcomes before applying any correction. A subsequent
correction experiment must keep the same source and semantic obligations, bind
each patch and report additional calls, changes and residual issues. Missing
usage is unknown usage; a configured output-token limit is not necessarily a
provider-enforced billing cap. Changing code, model and output schema together
does not isolate the effect of a model upgrade.

The 2026-10-19 AutoSM run uses 18 public English descriptions through the actual
HTTP extraction endpoint. It is an extraction/diagnostic run, not a hidden test,
a correction-quality experiment, a protocol proof or final acceptance evidence.
Network failures and capacity errors retain their own outcome categories.

## Offline regression

From the repository root, with the documented test dependencies installed:

```powershell
python tools/maintenance/check_repository_layout.py tests/unit/test_review_correction_flow.py tests/integration/test_review_provenance_transport.py tests/integration/test_requirement_outline.py -q
```

These tests use fixed provider responses. They check actual local review and
transport paths but do not establish how a live model interprets English.

## Diagnostic calibration

See [diagnostic categories and blocking policy](diagnostic-calibration.md). Valid exact quotations with vocabulary gaps remain review hints; critical unknowns, explicit conflicts, source identity and stale evidence remain blocking. Manual confirmation is interpretation, not independent fidelity.
