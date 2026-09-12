# Paper B primary-source literature ledger

Frozen audit date: 2026-08-24 (Asia/Shanghai).

| Work | Primary source | Verified relevance | Boundary to Paper B |
|---|---|---|---|
| Tamarin (CAV 2013) | <https://doi.org/10.1007/978-3-642-39799-8_48> | Symbolic trace semantics and protocol prover | Paper B restricts construction before invoking Tamarin; it does not replace Tamarin semantics |
| Lean 4 (CADE 2021) | <https://doi.org/10.1007/978-3-030-79876-5_37> | Kernel-checked executable definitions | Lean checks the stable rejection boundary, not generated security lemmas |
| PICARD (EMNLP 2021) | <https://doi.org/10.18653/v1/2021.emnlp-main.779> | Incremental syntactic constrained decoding | Token-level parser filtering versus action-level state transition gating |
| SynCode (TMLR 2025) | <https://arxiv.org/abs/2403.01632> | Sound and complete CFG-guided decoding | Syntax/CFG guarantees versus Tamarin-specific semantic state invariants |
| DOMINO (ICML 2024) | <https://arxiv.org/abs/2403.06988> | Subword-aligned grammar constraints | Efficient token masking is orthogonal to provider-independent action gating |
| ChopChop (POPL 2026) | <https://doi.org/10.1145/3776708> | Programmable semantic constrained decoding over AST completion spaces | Closest work; Paper B is narrower, stateful, external-verifier-facing, and kernel-checks stable rejection certificates |
| CryptoFormalEval (2024) | <https://arxiv.org/abs/2411.13627> | LLM agents iteratively use Tamarin on protocol-vulnerability tasks | Raw/iterative Tamarin interaction versus pre-commit typed action enforcement |
| AlphaVerus (ICML 2025) | <https://proceedings.mlr.press/v267/aggarwal25a.html> | Verifier-feedback tree refinement for verified code | Post-proposal search/repair versus preservation of an accepted partial theory |
| Structured protocol language generation (FormaliSE 2022) | <https://doi.org/10.1145/3524482.3527654> | Structured source translated to Tamarin, ProVerif, and C++ | Compiler-based workflow versus direct target-AST construction |
| Tamgram (2024) | <https://arxiv.org/abs/2408.13138> | High-level Tamarin frontend with sound/complete trace translation | Paper B avoids a DSL and therefore does not claim a source-to-Tamarin trace theorem |

The ledger records only claims checked against paper, proceedings, or official
project sources. Search-result summaries are not evidence. An independent human
literature review remains required before submission.
