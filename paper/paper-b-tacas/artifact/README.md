# Artifact overview

The artifact supports the paper's bounded-fragment claims. It does not claim
arbitrary Tamarin generation or natural-language equivalence.

Primary entry points:

- `benchmarks/paper-b/full-experiment-v6-security-proof.json`: exploratory
  proof-endpoint 720-workflow matrix;
- `artifacts/paper-b-full/prefix-benchmark-v4.json`: local prefix results;
- `artifacts/paper-b-full/prefix-benchmark-lean-v4.json`: Lean replay;
- `artifacts/paper-b-full/certificate-benchmark-v4.json`: nine certificates;
- `artifacts/paper-b-full/gold-tamarin-v4.json`: real Tamarin conformance;
- `artifacts/paper-b-full/v6-security-proof/`: provider records, candidates,
  proof-injected sources, per-lemma verdicts, and statistics.

Each result binds the frozen experiment hash or the exact state/source digest.
ChatGPT credentials are never included.
