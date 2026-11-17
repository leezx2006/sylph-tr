# RFC 6238 TOTP 2.3 source-logic candidate

This is a deterministic **analyst revision** of the separately frozen TOTP 2.2 analyst candidate. `tools/evaluation/prepare_rfc_v23_totp_logic_candidate.py` verifies the original response, v2 proposal/draft, source catalog, and review packet before writing this new version. The original model response and v2 candidate remain unchanged. No new model, second-layer, or prover call was made.

R2's source disjunction is carried as one unselected `at_least_one` logic group with two cited alternatives. `stmt_001` is `unresolved` because no deployment branch or executable abstraction has been selected. The candidate has no definite structural conflict, but it remains unconfirmed and has no independent source interpretation review, correct Layer 1 label, task-sufficiency approval, or runtime admission. It is not a second-layer training example or a security result.

A [partial source-semantic audit](../../../docs/contracts/rfc-v23-totp-source-audit-20260924.md) identifies a concrete error: the candidate lists `secret transformation` as an alias of `shared secret`, whereas RFC 6238 R2 presents knowledge of a secret transformation as an alternative way to generate the shared secret. This frozen candidate must not receive a correct-input label.
