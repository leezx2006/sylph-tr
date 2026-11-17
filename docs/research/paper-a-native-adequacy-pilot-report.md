# Paper A native Tamarin adequacy pilot

Status: development evidence, not a confirmatory experiment and not a natural-error prevalence estimate.

## Closed loop

The pilot connects six GPT-5.6-sol-generated native `.spthy` candidates to the
candidate-blind development contracts, exact Tamarin 1.12.0 transcripts, a
fail-closed native observation, and hash-bound adequacy certificates.  The raw
candidate language remains Tamarin; no Protocol DSL is used in this path.

The frozen baseline result is:

| Case | Tamarin full pipeline | Independent adequacy | Reason when rejected |
|---|---:|---:|---|
| pilot-symmetric | PASS | FAIL | shared-key reveal exception absent from the frozen contract |
| pilot-signature | PASS | FAIL | signing-key reveal exception absent from the frozen contract |
| pilot-public_key | PASS | FAIL | Bob-key reveal exception absent from the frozen contract |
| extended-one-time-challenge | PASS | PASS | all declared obligations pass |
| extended-compromise-boundary | PASS | PASS | payload and exact prior-Bob-key boundary pass |
| extended-signed-dh | PASS | FAIL | signing-key reveal exception absent from the frozen contract |

These four development failures are `verified-but-contract-inadequate` under
the frozen contracts.  They must not be reported as a prevalence estimate:
the contracts currently have structural-only independence and no completed
dual-annotator evidence.

Machine-readable evidence:

- `artifacts/research/paper-a-native-adequacy-pilot-v1/FROZEN-MANIFEST.json`
- `artifacts/research/paper-a-native-adequacy-pilot-v1/ADEQUACY-SUMMARY.json`
- per-candidate observations and certificates under the same directory

## Native 2x2 counterexample

The adequate one-time-challenge baseline was mutated with one fixed pair:

- model mutation: `AliceAccept(challenge)` becomes
  `AliceAccept(<challenge,'ctx'>)` in the accepting rule;
- property mutation: the same replacement is applied to all lemma formulas.

No cell is filtered.  Real Tamarin results are:

| Model | Property | Cell | Full pipeline | Adequacy |
|---|---|---|---:|---:|
| original | original | control | PASS | PASS |
| mutated | original | model-only | FAIL | UNKNOWN |
| original | mutated | property-only | FAIL | UNKNOWN |
| mutated | mutated | joint | PASS | FAIL |

For control and joint, the explicitly limited observation

\[
E=(\text{rule count},\text{lemma count},\text{action names/arities},
\text{Boolean full-pipeline result})
\]

is identical, while adequacy differs.  This is a reproducible witness for the
observation-relative indistinguishability claim, not a claim about every
internal gate or every form of semantic drift.

Evidence:

- `artifacts/research/paper-a-native-factorial-v1/FACTORIAL-SUMMARY.json`
- exact derived sources, Tamarin jobs, records, lineage, and certificates under
  `artifacts/research/paper-a-native-factorial-v1/`

## Formal connection and boundary

`NativeObserverCertificate.lean` proves, without custom axioms, that supported
translation, valid evidence, all evaluator passes, and explicit evaluator
refinement soundness imply the declared bounded contract predicates.  It also
checks that `FAIL`, `UNKNOWN`, and `PROVENANCE_ERROR` are non-accepting.

The theorem does not formalize Python parsing or unrestricted Tamarin.  The
raw-source-to-observation refinement remains translation-validation evidence
and tests; unsupported include/process/custom equation/function surfaces return
`UNKNOWN`.

## Reproduction

```powershell
python tools/research/build_native_adequacy_pilot.py
python tools/research/build_native_tamarin_factorial.py
# Submit the generated manifest with run_native_tamarin_candidate_batch.py to
# a verified real-Tamarin backend, then:
python tools/research/build_native_tamarin_factorial.py `
  --tamarin-results artifacts/research/paper-a-native-factorial-v1/tamarin-validation
python -m pytest -q tests/test_native_tamarin_adequacy_pilot.py
D:\Lean4\lean\bin\lake.exe build  # from formal/semantic_adequacy
```

## Sylph-TR and Paper B boundary

This native path is an additional Paper-A ingestion route.  It bypasses Paper
B's generation-time DSL and static generation gate, but it does not bypass
Tamarin or Paper A's post-hoc certificate.  Paper B may continue to produce and
repair candidates under a fixed budget; its acceptance flag is never reused as
Paper-A ground truth.  Sylph-TR contributes the run lifecycle, exact transcript,
version, and hash provenance shared by both paths.

The integration points remain:

- `paper-a-main-experiment-integration.md` for the frozen comparison design;
- `paper-b-semantic-constrained-generation-codex-brief.md` for the online
  generation intervention;
- `workflow_bridge.py` and `run_semantic_feedback_main_experiment.py` for the
  existing Paper-B/Sylph-TR route;
- `run_native_tamarin_candidate_batch.py` and this pilot for the direct native
  route.
