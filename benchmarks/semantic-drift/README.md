# Semantic drift benchmark

This directory tracks the protocol-specific semantic-drift benchmark.

`pilot-v1` is a development-only operator pilot. Its cases are materialized by
`sylph_tr.adequacy.semantic_drift_pilot_cases`; the contracts are structurally
independent but not candidate-blind dual annotations. No test-set or prevalence
claim may be made from it.

Run the offline pilot:

```powershell
.\.venv-vector\Scripts\python.exe tools/research/run_semantic_drift_ablation.py `
  --output artifacts/research/semantic-drift-pilot-v1.json
```

Run with the configured VM's real Tamarin:

```powershell
.\.venv-vector\Scripts\python.exe tools/research/run_semantic_drift_ablation.py `
  --vm --timeout-seconds 90 `
  --output artifacts/research/semantic-drift-pilot-v1-real-tamarin.json
```

The future publication corpus must be a separate version. Its contracts and
splits must be frozen before any test/OOD execution.

The `extended-v2` development suite adds one-time state, compromise scope, and
signed Diffie–Hellman:

```powershell
.\.venv-vector\Scripts\python.exe tools/research/run_semantic_drift_ablation.py `
  --suite extended --vm --timeout-seconds 120 `
  --output artifacts/research/semantic-drift-extended-v2-real-tamarin.json
```

Its final development snapshot has 6/6 verified gold cases, 25/25 certificate
mutation kills, and 16/19 static survivors that Tamarin still fully verifies.
The paired decision analysis holds candidates and Tamarin outputs fixed:
verified-only acceptance admits 16/25 mutants, while the integrated semantic
gate admits 0/25 and retains 6/6 gold cases. This is mechanism/intervention
evidence only, not natural-generation accuracy.

See `ANNOTATION-PROTOCOL.md` for the candidate-blind dual-annotation workflow.

Compile the paired three-condition semantic-feedback design. The public schedule
contains requirement text and contract commitments; the private output contains
the oracle contracts and must not be exposed to candidate models:

```powershell
python tools/research/build_semantic_feedback_experiment.py `
  --development-suite --model model-a --model model-b `
  --seed 11 --seed 12 --seed 13 `
  --public-output artifacts/research/semantic-feedback-development-v1-public.json `
  --private-output artifacts/research/semantic-feedback-development-v1-private.json `
  --commitment-output artifacts/research/semantic-feedback-development-v1-commitment.json
```

Render the paper figures directly from the hash-bound analysis:

```powershell
python tools/research/render_semantic_drift_figures.py
```

After completing every condition run, validate pairing and compute the
preregistered statistics. Validation fails on missing/duplicate runs, unequal
initial-candidate hashes, replayed acceptance-rule disagreement, or budget
overruns:

```powershell
python tools/research/analyze_semantic_feedback_results.py `
  --public-design artifacts/research/semantic-feedback-confirmatory-v1-public.json `
  --results artifacts/research/semantic-feedback-confirmatory-v1-results.json `
  --output artifacts/research/semantic-feedback-confirmatory-v1-analysis.json
```
