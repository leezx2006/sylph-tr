# Current deterministic code-generation small evaluation

- Sample size: 4
- Generation completion: 1/4 (25.0%)
- Strict full-pipeline accuracy: 0/4 (0.0%)
- Wilson 95% interval: 0.0% to 49.0%

Strict success requires generation completion, deterministic gates, real Tamarin analysis, hidden property oracle matching, and semantic-contract matching.

| Case | Generated | PR | WFR | ER | VRA | PSR | SC | Full |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| shared_key_message | no | 0% | 0% | 0% | 0% | 0% | 0% | 0% |
| public_key_encryption | no | 0% | 0% | 0% | 0% | 0% | 0% | 0% |
| signed_identity_binding | yes | 100% | 0% | 0% | 0% | 0% | 0% | 0% |
| signed_dh_binding | no | 0% | 0% | 0% | 0% | 0% | 0% | 0% |

This is a stratified pilot, not a stable population estimate. The interval reflects only binomial sampling uncertainty and does not include prompt/model-version drift.
