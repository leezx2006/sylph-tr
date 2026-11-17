# Current deterministic code-generation small evaluation

- Sample size: 1
- Generation completion: 0/1 (0.0%)
- Strict full-pipeline accuracy: 0/1 (0.0%)
- Wilson 95% interval: 0.0% to 79.3%

Strict success requires generation completion, deterministic gates, real Tamarin analysis, hidden property oracle matching, and semantic-contract matching.

| Case | Generated | PR | WFR | ER | VRA | PSR | SC | Full |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| smoke_executable | no | 0% | 0% | 0% | 0% | 0% | 0% | 0% |

This is a stratified pilot, not a stable population estimate. The interval reflects only binomial sampling uncertainty and does not include prompt/model-version drift.
