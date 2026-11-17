# Paper B experiment amendments

## V1 -- endpoint construct audit

V1 was frozen before paid confirmatory execution. The audit found that the
implemented direct fragment has no lemma AST or concrete `BoundVerifier`
adapter, so positive-trace and security-goal proof success could not be a valid
primary endpoint. V1 has no confirmatory provider matrix and is excluded.

## V2 -- token-controller infrastructure exclusion

V2 changed the primary endpoint to bounded strict completion and began the
provider matrix. After 13 workflows, an audit found that the 60,000-token ceiling
was present in the manifest but not enforced before the next provider call.
All 13 records were below the ceiling, but the runner code still changed during
execution. To keep a single immutable confirmatory implementation, V2 is
excluded in full. Its paid records remain under
`artifacts/paper-b-full/confirmatory-v2` as negative infrastructure evidence.

## V3 -- confirmatory version

V3 keeps the V2 tasks, methods, prompts, repetitions, endpoint, and numeric
budgets. It adds one fail-closed controller rule: deny a next provider call once
observed cumulative usage reaches 60,000 tokens; if an atomic call crosses the
ceiling, retain the paid usage and fail the workflow. No V1 or V2 provider record
is reused in V3 statistics.

V3 was subsequently interrupted by provider HTTP 402 responses. An audit of
the pre-interruption records also found two implementation defects: the
state-independent baseline schema did not constrain per-operation parameters,
and the online next-operation recommendation could suggest `SealRule` while
provisional variable diagnostics remained. V3 is therefore excluded in full;
its records are retained as development evidence only.

## V4 -- clean confirmatory rerun

V4 retains the 40 held-out tasks, six methods, three repetitions, strict
endpoint, and numeric budgets. Before freezing V4, an explicitly excluded
calibration task checked all six methods. V4 adds exact state-independent
parameter schemas capped at 32 actions, a compact online context, a
diagnostic-aware recommendation, and the same minimal public-constant
construction policy for the posthoc and online semantic methods. Calibration
artifacts under `artifacts/paper-b-full/calibration-v4*` are excluded from all
confirmatory statistics.

During V4 execution, the provider returned HTTP 402 after the paid balance was
consumed. A second infrastructure defect appeared only for the longest
workflow/method keys: the final evidence path fit Windows' legacy path budget,
but a filename-derived atomic staging suffix did not. The staging file was moved
to a short sibling directory on the same volume, preserving atomic rename and
the final auditable evidence layout. Both signatures are archived as excluded
infrastructure attempts. The frozen tasks, prompts, schemas, methods, budgets,
endpoint, and sampling settings are unchanged; only the same interrupted cells
are eligible for resumption. Invalid JSON, schema failure, rejected proposals,
timeouts inside a running method, and Tamarin failure remain endpoints.
