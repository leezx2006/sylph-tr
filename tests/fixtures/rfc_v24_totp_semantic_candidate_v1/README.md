# RFC 6238 TOTP 2.3：分析者语义局部修订 v4

由 `tools/evaluation/prepare_rfc_v24_totp_semantic_candidate.py` 从冻结的 v3 析取候选确定性生成。脚本固定 v3 提案、草稿、报告与来源文本，重建旧草稿核对内容，再输出新版本；原始模型响应、v2、v3 均不修改。未调用模型、第二层或证明器。

这版修正 [RFC 6238 §3 R2](https://www.rfc-editor.org/rfc/rfc6238.html#section-3) 的一处已知语义错误：`secret transformation` 不再是 `key_shared_secret` 的别名；新增独立的 `data_secret_transformation_knowledge`，只关联 R2 第二个来源备选。析取仍未选分支。

这是**部分分析者修订**，不是独立语义审核通过。R5 的唯一密钥与 R2 的共享密钥是否同一对象、时间算术、验证后防重用状态及全部逐字段来源解释仍待审。`report.json` 明确保留 `semantic_fidelity_passed=false`、`correct_layer1_label_issued=false`、`task_sufficiency_approved=false` 和 `runtime_admission_granted=false`。不能将其计为原始模型成功、正确第一层样本、正式 A/B/C 输入、LoRA 正样本或安全验证结果。
