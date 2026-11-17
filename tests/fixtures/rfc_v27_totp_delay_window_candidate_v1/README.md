# RFC 6238 TOTP：延迟窗口风险分类修订 v7

本目录由 [`prepare_rfc_v27_totp_delay_window_candidate.py`](../../../tools/evaluation/prepare_rfc_v27_totp_delay_window_candidate.py) 从冻结的 [v6 分析者候选](../rfc_v26_totp_source_attribution_candidate_v1/README.md) 重建。旧候选、原始模型响应与 [v6 部分来源审核](../rfc_v26_totp_partial_source_review_v1/README.md) 保留原样，后者不自动继承到本版。

[RFC 6238 §5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)说较大的允许传输延迟窗口会增加攻击窗口，这是风险说明，不是系统已经达到的安全性质。本版从 `goals.security_facts` 移除 `fact_security_delay_window`，把对应原文陈述 `stmt_023` 保留为 `unresolved`，仍关联仅表示条件的 `fact_threat_delay_window`。原文并未规定具体攻击能力，本版也不补造。

同节要求验证系统用接收时间及延迟窗口内的过去时间比较 OTP。旧 `fact_local_check_delay_window` 仅把 OTP 列为结构化输入，无法表达完整的时间输入和窗口策略；本版把 `inputs` 记为 `unsupported`，原文谓词与引用继续保留。后续需要明确时间值、窗口策略及比较操作合同，再做来源与任务充分性审核。

此修订由分析者构造，`consistent=true` 仅表示未发现结构冲突；`independent_semantic_review=false`、`correct_layer1_label_issued=false`、`runtime_admission_granted=false`。模型、第二层和证明器调用均为 0。不得把它计入正确第一层输入或正式 RAG／LoRA 评测。
