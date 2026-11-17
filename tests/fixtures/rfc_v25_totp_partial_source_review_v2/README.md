# RFC 6238 TOTP v5：未映射陈述的部分来源审核 v2

[`extend_rfc_v25_totp_unmapped_statement_review.py`](../../../tools/evaluation/extend_rfc_v25_totp_unmapped_statement_review.py)以冻结的 [v1 审核](../rfc_v25_totp_partial_source_review_v1/README.md)为输入，核对其完整哈希后新增 12 条逐项来源裁决。每条在 `review.json` 中有独立理由，并仍在 `handoff.json` 中保持 `status=unmapped`、`fact_ids=[]`。来源陈述被接受，**不表示行为已建模**。

12 条涉及配置流程边界、Unix 时间参考、时钟同步影响、同一时间步 OTP、验证时间与网络延迟、延迟窗口的 SHOULD 和一个时间步的 RECOMMEND。它们按 [RFC 6238 §3、§4.2、§5.2](https://www.rfc-editor.org/rfc/rfc6238.html) 的原文模态保留，未把例子或建议升级为强制规则。

本版共 18 个来源解释目标被分析者接受，156 个仍未通过；这些数量不代表完整需求覆盖率。`report.json` 记录了来源、候选、交接、前一版审核与本版审核的绑定。交接仍是模拟材料，未得到独立语义审核或用户确认。`correct_layer1_label_issued=false`、`runtime_admission_granted=false`；正确输入门槛继续拒绝，不能用于正式第二层生成、LoRA 正样本或 A/B/C 验收。
