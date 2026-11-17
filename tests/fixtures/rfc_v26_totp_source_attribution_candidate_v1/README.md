# RFC 6238 TOTP：来源主体归属修订候选 v6

[`prepare_rfc_v26_totp_source_attribution_candidate.py`](../../../tools/evaluation/prepare_rfc_v26_totp_source_attribution_candidate.py)从冻结的 [v5 分析者候选](../rfc_v25_totp_key_identity_candidate_v1/README.md)确定性构造本版；输入原文、原始模型响应及 v2–v5 文件保持不变。脚本固定四份 v5 输入的内容哈希，并重新编译提案和草稿。本版提案 SHA-256 为 `2fe78c14b17ee3dd32637aabe8c40b777c8a498ff6c55a74f64a8fc161e98762`。

核对 [RFC 6238 §3、§4.2、§5.2](https://www.rfc-editor.org/rfc/rfc6238.html) 后，七个原先标作 `specified` 的字段改为 `not_stated`：TOTP 与时间公式的 `actor`，宽时间和 HOTP 要求的 `subject`，30 秒默认建议的 `subject`／`peer`，以及“延迟窗口扩大”威胁的具体 `capabilities`。对应引文定义算法、实现要求、建议或风险，却没有逐句指定这些角色或攻击能力。修改只撤回没有直接来源的归属，**不否认 prover、verifier 在完整协议模型中可能需要执行相应操作**；具体动作仍须依据完整 RFC、任务范围和审核后的建模方案确定。

R2 的未选择备选、R5 有效密钥同一性解释、密钥知识范围、验证方时间计算、成功验证后的拒重状态与延迟参数仍未解决。v5 的[部分来源审核](../rfc_v25_totp_partial_source_review_v2/README.md)和[任务范围探针](../rfc_v25_totp_scope_probe_v1/README.md)绑定旧提案哈希，**不得移作 v6 的审核或准入凭据**。本版模型、第二层和证明器调用均为 0；`correct_layer1_label_issued=false`、`runtime_admission_granted=false`。
