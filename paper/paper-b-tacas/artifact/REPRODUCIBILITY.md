# Reproducibility

From the repository root, with the existing toolchains and provider key:

```text
python tools/evaluation/build_paper_b_v6_security_experiments.py
python tools/evaluation/run_paper_b_prefix_benchmark.py \
  --output artifacts/paper-b-full/prefix-benchmark-v4.json
python tools/evaluation/run_paper_b_prefix_benchmark.py --lean \
  --output artifacts/paper-b-full/prefix-benchmark-lean-v4.json
python tools/evaluation/run_paper_b_certificate_benchmark.py
python tools/evaluation/run_paper_b_gold_tamarin.py \
  --output artifacts/paper-b-full/gold-tamarin-v4.json --resume
python tools/evaluation/run_paper_b_full_experiment.py \
  --experiment benchmarks/paper-b/full-experiment-v6-security-proof.json \
  --output-dir artifacts/paper-b-full/v6-security-proof/parts/all \
  --provider codex_app_cli --codex-model gpt-5.6-sol
python tools/evaluation/analyze_paper_b_results.py \
  --experiment benchmarks/paper-b/full-experiment-v6-security-proof.json \
  --parts-root artifacts/paper-b-full/v6-security-proof/parts \
  --output-dir artifacts/paper-b-full/v6-security-proof/analysis
python tools/reporting/build_paper_b_package.py
```

The provider runner resumes from existing immutable per-workflow JSON records.
The runner resumes immutable task--method--repetition records. Method-level and
proof-level failures remain in the denominator. Each successful base candidate
has a separate proof-injected source and per-lemma real-Tamarin evidence.

On this Windows host the formal build uses the existing D-drive toolchain:

```text
$env:ELAN_HOME='D:\Lean4\elan'
& 'D:\Lean4\elan\bin\lake.exe' build
& 'D:\Lean4\elan\bin\lake.exe' env lean Audit.lean
```

Use a new experiment version if code, prompts, contracts, budgets, tasks, or
acceptance semantics change.
