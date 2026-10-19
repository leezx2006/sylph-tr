# Current offline tests and historical replay resources

The formal test manifest separates current offline implementation checks from
replay of external or retired frozen releases. `historical-resources` is an
explicit, failing prerequisite gate, not a skipped or successful empty test run.
`pytest tests` still discovers the archival assertions and will fail if their
resources are absent. Use the formal groups to report their scopes separately.

```powershell
python tools/testing/run_test_group.py check
python tools/testing/run_test_group.py core
python tools/testing/run_test_group.py search
python tools/testing/check_historical_resources.py --output artifacts/historical-resources.json
python tools/testing/run_test_group.py historical-resources
```

The preflight returns **2** for missing resources, empty public files, mismatched
explicitly pinned public hashes, or insufficient directory file counts. It
prints exact paths and release versions. The formal historical group checks the
same contract before starting pytest. It never downloads, calls a model, starts
a proof, joins a hidden oracle, or silently falls back to a different release.
`--root FULL_WORKSPACE` permits checking another complete workspace; it is not
an unverified resource-bundle importer. Cloud CI without the original external
resources must report the blocker, not claim to replay the release.

| Release | Why its replay is separate | Current default coverage retained |
| --- | --- | --- |
| Paper-B v7 designed security endpoint | Original `full-experiment-v7-security-endpoint.json` is absent from reachable local history. Rebuilding a new design cannot replace its original frozen bytes. | Restored Phase5 source, 40-task / 720-cell construction, gold-prefix coverage, security endpoint schemas and aggregate budgets. |
| Fixed 51-pair effectiveness sample membership | Requires CrypFormBench's exact LF-normalized upstream dataset SHA-256 `1c929782a76cbad62a81009b1af84f0b92552a0171840317d2516cb73686bb3e`. | Restored historical outcome/evidence hashes and current budget transport; no promotion of old timeout or structural metrics to strict success. |
| Security benchmark v1 / v8 calibration | Original public/private seed manifest, private reference fixes and six real calibration records are unavailable. | Nested private-key rejection, causal-localization arithmetic, proof-regression refusal and synthetic bounded preservation checks. |
| Novel / small5 blind releases | Original public splits, private split bindings, difficulty rubric and exact experiment freeze are absent. | Public loader rejects hidden/oracle fields; synthetic public plans enforce immutable budgets and deny scoring before every output is frozen. |
| Semantic-v3 public planning and 3.1 library archive | The generation/scoring runtime is retired. Historical 15-family / 46-hole / 23-diagnostic replay additionally requires original public split and valid signed migration/v2 evidence. | Help and public-only synthetic planner tests, no oracle reads, immutable plans, and explicit execution/scoring refusal before I/O. Restoring resources never re-enables retired runtime. |
| CrypFormBench pinned snapshot | Commit `b5540654533dbb7a491ece75e50c8da67defc604` needs all 511 original files and snapshot hashes. Metadata alone is insufficient. | Read-only missing-resource/hash-bound preflight behavior; no upstream code execution or automatic download. |
| Verified sketches v2 full source governance audit | The original source manifest pins 21 public source files. Fifteen were recovered with exact SHA-256; six original files remain unavailable locally. | Registry/catalog status checks, all 15 certificate signatures, deterministic builder, imported IR checks and explicit rejection of missing or changed source bytes remain Core. |
| AutoSM published P/R summary | `summarized_results.txt` belongs to upstream commit `c0fd24320cbadea32e97012436395921a67f0516`; the original local file is absent. | Explicit synthetic matching/mismatched verdict comparisons, exact-parent repair schema, static-preservation refusal, stagnation and prompt/oracle separation remain Core. |

Machine-readable module assignments, resource versions and restoration policy
are in [historical-resources.json](../../tools/testing/historical-resources.json).
Private/evaluation bytes are not opened by the preflight; exact private binding
checks remain in isolated archive evaluation, never generation or retrieval.
Private/evaluation files receive existence metadata checks only. Ordinary
directories receive recursive file-count metadata checks only, including for
public directories: a sufficient count does not validate member content or
reject empty members. Unpinned public files must be nonempty, but their content
and origin are not authenticated. Each result records `verification_scope` and
`integrity_verified`; only explicitly pinned public SHA-256 checks and the
public CrypFormBench snapshot verifier can report byte integrity. Snapshot
hash verification rejects nonpublic descriptors before any content read.
The moved historical tests retain their original assertion bodies. Their old
and new locations and source digests are recorded in the dated migration audit.
Current unit fixtures explicitly identify synthetic data and do not impersonate
missing frozen tasks, calibration outputs or historical scores.

On 2026-10-16, ten missing Phase4 **public input** sources were recovered exactly:
one original Git blob and nine committed `complete_model` chunk texts whose
bytes, including the original trailing newline, match each frozen reference
SHA-256. No existing file was overwritten. See
[source restoration evidence](../phase4-source-restoration-20261016.json).
Those inputs keep current Phase4 mutation/hash regression coverage in Search;
their restoration is neither a fresh proof nor activation of a trusted public
RAG catalog. They are not classified as unavailable archive resources.

Only the full v2 historical release audit was moved from its current regression
module. Its assertion body is unchanged; the archive preflight pins the source
manifest and all 21 source byte hashes, so a replacement file cannot satisfy the
gate. The six unavailable paths and exact revisions are listed in the resource
contract and [v2 recovery audit](../v2-source-restoration-20261016.json). Neither
the 15 recovered public sources nor existing certificate signatures establish a
new proof, reissue a certificate, or configure the runtime's trusted catalog.

The AutoSM historical assertion retains its published 17-task / 97-lemma count
checks. The summary's original local SHA-256 is unavailable; preflight reports
availability, while supplied bytes must come with their authoritative upstream
revision. Neither the count assertion nor preflight authenticates origin. This
published-artifact comparison is not a new same-model, same-budget experiment.

Original Paper-B/security/novel releases and signed v3 migration material must
come from their authorized distribution with original hashes. The pinned
CrypFormBench fetcher can verify supplied upstream bytes using `--verify-only`;
this repair did not execute its download mode. A newly authored experiment
needs a distinct version, output directory, provenance and separately approved
real model/proof budget. No historical report is rewritten to reflect this
machine's offline checks.
