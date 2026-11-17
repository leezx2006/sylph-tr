# RFC 6238 TOTP v5：部分来源解释审核记录

[`build_rfc_v25_totp_partial_source_review.py`](../../../tools/evaluation/build_rfc_v25_totp_partial_source_review.py)从冻结的 v5 分析者候选确定性重建**仅供审核的模拟交接**，生成 `handoff.json`、符合 `source-interpretation-review/1.1` 格式的 `review.json` 和 `report.json`。它核对原文、提案、草稿和候选报告的绑定，未调用模型、第二层或证明器。这个交接不是服务端存储的用户确认记录，不得直接用于正常生成。

本轮只核对并接受 6 个目标：R2 来源陈述、R2 未选择的备选逻辑组、独立的秘密变换知识对象，以及直接反映 R2/R5 文字的三个字段。每一项的依据在 `review.json` 单独记录。R5 密钥同一性的跨句解释、作用域及其余 168 项均是 `revision_required`；批量保留此状态不等于已经逐项审核。审核记录可由宿主格式校验器读取，但 `require_reviewed_source_interpretation` 会拒绝给出正确输入标签。

`reviewer_id` 明示这是分析者部分核对。哈希只证明候选、交接和记录相互绑定，不证明审阅者身份独立或语义正确。`report.json` 中 `independent_semantic_review=false`、`correct_layer1_label_issued=false`、`runtime_admission_granted=false`。原始模型输出及 v2–v5 候选保持分账。
