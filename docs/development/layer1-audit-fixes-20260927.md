# Six-module extraction: audit remediation, 2026-09-27

This change addresses A01–A07 from `layer1-current-audit-20260927.md`.
The original audit evidence is retained unchanged. New evidence belongs in
`artifacts/layer1-audit-fixes-20260927/`. This is a first-layer change; it does
not change RAG retrieval or second-layer generation strategy.

## Implementation

| Audit | Change | Direct regression |
| --- | --- | --- |
| A01 | Preserve the saved candidate ID in HTTP errors; restore working candidates with matching source, protocol and mode; show diagnostics and the manual revision entry; never offer a working candidate as a confirmed input. | `apps/benchmark-web/tests/layer1-recovery.test.mjs` |
| A02 | Source-screen versions 5.0 and 6.0 include all six summaries and questions. Section findings enter the existing review state machine. Only a confirmed contradiction grants a corresponding local summary edit. Document authority remains separate. | `tests/unit/test_layer1_section_screen.py` |
| A03 | Compare initial key declarations with one another. A complete knower set excludes additional initial knowers; compatible partial sets remain valid. Conflicting declarations cannot ground initial possession. | `tests/unit/test_layer1_key_preconditions.py` |
| A04 | Require a key prerequisite for known keyed operations, including when the model says `not_applicable`. Check the consumer's key as well as its data inputs. Unknown primitives do not acquire a keyless contract. Ordered, grounded key producers remain usable. | `tests/unit/test_layer1_key_preconditions.py` |
| A05 | A key-using operation may propose a correction using an existing declared key from another sentence. Its own cited text must mention a key; the patch must cite both the operation and selected key definition. No source citation or object is silently inserted. | `tests/unit/test_layer1_audit_repair.py` |
| A06 | Diagnosed relation endpoints and source-supported statement mappings receive separate entity-field authority. Edits retain valid mappings, list affected references, and pass the complete postcheck. No deletion permission is granted. | `tests/integration/test_layer1_audit_repair_runtime.py` |
| A07 | An optional asynchronous submission records a stable identity before model calls, uses the existing bounded executor, and is queryable during processing. Duplicate submissions bind to the same input and do not reissue calls. The UI retains the ID and polls. | `tests/integration/test_layer1_async_submission.py` |

The cross-sentence source test is a fresh English signed-nonce example. These
regressions do not depend exclusively on TOTP or DPoP. Provider responses in
runtime tests are simulated; the real host inspection, patch, persistence and
draft-acceptance code executes.

## Compatibility and migration

- Synchronous `POST /api/requirement-clarifications` remains supported.
- For asynchronous extraction, send `execution_mode: "async"` and a client
  generated `submission_id` of 24 lowercase hex characters along with the usual
  extraction request. The ID is the clarification ID. Processing returns HTTP
  202; query the existing `GET /api/requirement-clarifications/{id}` endpoint.
- Retrying the same submission ID with different input is rejected. Repeating
  the same input returns the existing state. A browser timeout or disconnect
  does not cancel server processing. A restarted or stopped host never silently
  reissues an uncertain provider request; inspect the saved recovery records.
- Submission request, started marker and terminal result use the existing
  authenticated append-only host store. No new executor or trust root is added.
- Source agreement 1.0–4.0 remain explicit historical contracts. Fresh screens
  use 5.0 (single document) or 6.0 (multiple documents). Historical requests are
  rebuilt from their own declared version, rather than relabeled as new screens.
- The new consistency report identifies the key contract. Exact historical
  draft verification can replay the previous checker for reading; new candidates
  always use the new rules. A historical report is not a new validation result.
- Repair contexts identify checker revision `review-registry-7`; document-bound
  reviewed repair uses `reviewed-multidocument-2`. Changed inspections, schemas,
  candidates or review evidence invalidate old contexts and patches. Original
  responses, source hashes and history are never overwritten.
- Existing `source_sha256`, `draft_sha256`, `answers_sha256`, `review_sha256`
  and handoff `content_sha256` are retained. New candidates and changed contracts
  naturally have different hashes; recomputing a hash does not grant acceptance.
- A running server needs to reload this code. A previously loaded browser bundle
  needs to be refreshed after rebuilding the web application.

## Acceptance boundaries

1. JSON/schema validation proves that the response has the expected shape.
2. Reference, type, key and relation checks establish only the implemented
   structural constraints; they are not natural-language entailment checks.
3. Citation and hash checks establish source location and version binding.
4. Model source findings remain suspicions until separately reviewed. Corrected
   candidates start a new review; neither an empty findings list nor successful
   automatic correction supplies a semantic-fidelity certificate.
5. None of these tests runs Tamarin or establishes a security result.

Automatic repair remains bounded to two attempts with the existing shared
lineage budget. Missing source-supported mappings, unsupported object changes,
and source uncertainty may still require a revision or additional input. This
change does not claim unrestricted repair or universal extraction accuracy.

## Verification results

A01–A07 have passing direct regressions. The wider runs exposed compatibility
and recovery regressions, which were repaired and retested. Counts below refer
to host tests, not extraction accuracy.

| Run | Result | Evidence |
| --- | --- | --- |
| Broad first-layer unit suite | 751 passed, 11 failed, 762 total | `unit-suite.xml` |
| Affected unit files after repair | 56 passed; includes all 11 original failing cases | `compatibility.xml` |
| Broad integration suite, six disjoint partitions | 476 passed, 12 failed, 488 total | `integration-partitions/integration-partition-*.xml` |
| Final targeted integration reruns | 18 passed; covers all 12 original failing cases | `single-recovery-final.xml`, `multi-recovery-final.xml`, `multi-checkpoint-final.xml`, `saved-replay-final.xml`, `working-review-final.xml` |
| Frontend component/API tests | 28 passed | `frontend-final.tap` |
| TypeScript `--noEmit` | Passed | terminal verification |
| Production web build | Passed | terminal verification earlier in this remediation |

All paths in the table are under `artifacts/layer1-audit-fixes-20260927/`.
`remediation-manifest.json` binds the final implementation and evidence files
and maps every broad-run failure to its passing rerun. No final monolithic
all-green run of all 762 or 488 tests is claimed. Failed and red runs remain in
the evidence directory.

The wider verification led to these additional corrections:

- Historical drafts replay their exact previous key, relation and statement
  diagnostic-location contracts for reading. Current checks still apply to new
  drafts, and changed snapshots remain rejected.
- An invalid saved screen version is a binding failure, not a reason to issue
  another repair model call. The single-document recovery regression verifies
  refusal of a stale screen followed by recovery using the unchanged record.
- Multiple-document repair reads the screen version from its saved result,
  rather than the reservation marker. Version 6 working candidates use the full
  document manifest when restoring review. The updated interruption regression
  also verifies that a corrupt screen request cannot consume another call or
  poison the valid recovery path.
- Old tests that expected all statement-map errors to be unscoped now verify
  two bounded attempts, rejection of invalid patches, preserved candidates,
  and unchanged review/concurrency restrictions. Frozen responses and analyst
  packets were not edited: stale repair patches are rejected, while a newly
  adopted candidate receives a fresh inspection rather than an old report hash.

The original audit report and all ten evidence files listed in its manifest
still match their recorded hashes. No live paid model request or prover call
was made. Component tests do not constitute live-browser end-to-end testing.

## Test environment note

An initial serial integration run was interrupted before JUnit output was
flushed. An early partition runner needed import/bootstrap corrections, and
then C-drive exhaustion caused write failures. Those incomplete runs are
excluded from the results above. Only this task's seven inactive pytest
temporary directories were moved to
`D:/sylph-tr-verification/20260927-audit-fixes/c-drive-test-temp/`; project data
and unrelated temporary directories were not removed.

The completed six-partition run used separate temporary directories under
`D:/sylph-tr-verification/20260927-audit-fixes/verification-2/`; its XML and
per-test progress are copied into this project's evidence directory. Subsequent
targeted reruns also used D-drive temporary directories.
