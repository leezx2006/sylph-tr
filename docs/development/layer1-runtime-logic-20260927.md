# Layer 1 runtime logic: bounded current-code acceptance, 2026-09-27

Scope: the English-only, six-module `structured_v2_3` extraction entry. No RAG,
second-layer generation, analyst revision, source approval, or prover execution
was included. The pre-call plan is
`artifacts/layer1-backend-audit-20260925/live-current-plan-20260927.md`.

The frozen TOTP and DPoP excerpts passed the v12 source-hash preflight. Each
case was invoked once against DeepSeek with the source-agreement and object
registry gates. The runner now caps **actual HTTP transport attempts across
all stages** at seven per case, including retries and failed attempts. Earlier
workflow-level budgeting did not enforce this case-wide limit. Both cases made
three model calls and three HTTP attempts, with no blocked attempt.

| Case | First response | Automatic repair | Result | Unmapped statements | Time |
| --- | --- | --- | --- | ---: | ---: |
| TOTP | JSON valid; two missing-object references; schema/structure failed | One bounded patch fixed the OTP message reference, leaving a state reference with no declared state object | No draft; `information_needed` | 10 | 43.29 s |
| DPoP | Response used all 20,000 output tokens and ended with `finish_reason=length`; JSON incomplete | No patch was authorized from truncated JSON | No draft; `outline.incomplete` | Unknown (no parsed candidate) | 67.61 s |

Immutable evidence: `live-totp-current-20260927/` and
`live-dpop-current-20260927/` under
`artifacts/layer1-backend-audit-20260925/`. The TOTP first-response SHA-256 is
`06de860aa4fc60b78cd88100a1ef313c0c6b02931f15add31b97db52c6a77bc5`;
the DPoP first-response SHA-256 is
`87f3d8c91ef74c307497dde702727d064a9c289aa22f9cb737773ff5f2b9db7f`.
The runner reports, model-call ledger, raw response and per-round attempts are
saved separately. They reflect the runtime source hash
`36afce3041feddb9df55770baaba35f324f1a872a74b42a25bb10c0a49767e42`
for `runtime_clarification.py`, before the two post-run fixes below.

Post-run fixes:

1. The `structured_v2_3` first extraction now requests 32,000 output tokens,
   matching the existing transport ceiling. This addresses the observed
   20,000-token cap without changing an incomplete response into a candidate.
   A `length` finish now adds an explicit `output.truncated` diagnostic to the
   saved attempt; the original response remains immutable.
2. When the accepted host object registry contains no `state` object, the
   extraction instruction explicitly requires an empty `state_facts` list,
   preservation of the cited behavioral requirement in a statement, and an
   unknown storage mechanism. If the source really defines stored state, the
   model must flag the missing object for registry review. A free-text state
   name is not treated as a legal ID, and the host does not silently delete the
   fact to obtain structural success.

The post-run changes have offline integration coverage for the truncation path
and the object-registry prompt. The final related test run
`phase174-runtime-logic-final.xml` recorded **84 passed**; syntax compilation
also succeeded. A separate bounded post-fix validation batch was started under
`live-post-fix-plan-20260927.md`. Its first TOTP request received DeepSeek HTTP
402 `Insufficient Balance` after one provider attempt, before extraction. The
report is in `live-totp-post-fix-20260927/`; DPoP was not called because the
same account condition would only consume another failing request. **Post-fix
real success is therefore unverified.** The 402 failure is distinct from the
earlier TOTP reference error and DPoP output truncation. Neither format
validity, structural consistency, source traceability nor a passing test
confers semantic fidelity or security verification. A source reviewer must
still inspect the TOTP behavior and DPoP conditions before labeling either
as correct first-layer input.

The post-fix runner originally labeled that 402 report `extraction_rejected`,
which conflated an unavailable provider with a rejected candidate. The runner
now classifies a failed provider ledger with no first attempt as
`provider_call_failed`; the already saved 402 report is kept unchanged.
`phase175-provider-failure-classification.xml` records **3 passed** for the
transport-budget and failure-classification unit tests.

Offline replay now uses the actual saved TOTP and DPoP provider responses from
the pre-fix batch against the updated host entry. It checks the original
response SHA-256 values, first and bounded-repair attempts, absence of a draft,
and the DPoP `output.truncated` diagnostic. A third replay reads the saved
post-fix 402 failure through the failed-candidate GET path without any provider
retry and confirms `provider.failed` at the object-registry stage. The complete
historical and current saved-live replay file reports **8 passed** in
`phase177-saved-live-replay-all.xml`. This is zero-call recovery evidence, not
evidence that the modified prompt yields a better live extraction.
The saved 402 working candidate reports `retryable_model_call: false`; it does
not advertise an in-place object-proposal retry. A fresh bounded extraction
after the provider account is restored would have a new candidate identity,
leaving the failed record intact.
The actual saved 402 ledger is also replayed through the new runner
classification, yielding `provider_call_failed` without altering the historical
report. The saved-live replay and bounded-runner tests together record **11
passed** in `phase178-live-evidence-accounting.xml`.

A broad current-source run of the first-layer core (61 unit/integration files,
excluding query, retrieval and RAG comparison files) finished with **961
passed, 0 failed, 0 skipped** in `phase180-layer1-core-current.xml`. An earlier
run that included `test_layer1_retrieval.py` stopped at an out-of-scope RAG
query-preview binding failure after 458 passes; that failure remains recorded
in `phase179-layer1-broad-current.xml`. Neither run supplies a live post-fix
model response or independent source review.
