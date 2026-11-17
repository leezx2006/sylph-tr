# RFC 6238 TOTP v6：部分来源解释审核 v1

[`build_rfc_v26_totp_partial_source_review.py`](../../../tools/evaluation/build_rfc_v26_totp_partial_source_review.py)从冻结的 [v6 候选](../rfc_v26_totp_source_attribution_candidate_v1/README.md)确定性重建仅供审核的模拟交接。它只在旧 v5 决定的**目标快照完全未变**时继承 18 个已接受的分析者裁决；新候选有新的交接与审核哈希，旧记录本身不能用于 v6 准入。

本版另核对并接受 11 个目标：§4.2 的 X/T0 配置传达、§5.2 的同一步 OTP 重发许可、§3 的相同 X 与双方时间知识等 4 条陈述，以及 v6 中 7 个“引文没有指定执行者、对端或具体攻击能力”的字段级未知。逐项目标、快照哈希和理由在 `review.json` 中。其余 145 个目标仍为 `revision_required`；其中包含 R5 对有效 K 的跨句解释、时间与拒重的完整表示、关系及任务范围。

接受字段级未知只说明该引文没有直接给出所填内容；不能把未知自动解释为“协议不需要这个值”。这份交接不是存储的用户确认记录，没有独立审阅者签署，也没有正确第一层标签。`report.json` 保持 `independent_semantic_review=false`、`correct_layer1_label_issued=false`、`runtime_admission_granted=false`；模型、第二层和证明器调用数均为 0。
