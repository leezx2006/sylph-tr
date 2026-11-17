# RFC 6238 TOTP 2.2 逐项待审包 1.0

[版本化待审包](../../tests/fixtures/rfc_v22_totp_review_packet_v1.json)由[构建脚本](../../tools/evaluation/build_rfc_v22_totp_review_packet.py)从冻结的真实 2.2 模型响应、分析者修订候选 v2、来源位置桥接和 v7 任务清单确定性生成。脚本重建原始响应和修订草稿、检查双方哈希与来源位置，拒绝改变的输入；运行时不调用模型或证明器。

该包逐项列出 10 个共享对象、22 个事实的 137 个字段、26 条来源陈述、7 条关系和 12 项任务义务。每个对象/字段/陈述/关系的来源解释，以及陈述/关系/任务义务的本次任务范围，均保留**空白裁决位**。六条风险问题特别提醒 R2 的析取、R5 的每 prover 唯一性、成功验证后同一 OTP 的重复拒绝、存储状态是否只是建模选择，以及 SHOULD 延迟策略与 RECOMMEND 一个时间步的模态。

`task_obligations` 的位置匹配来自原始响应的只读桥接；`observed_original_linked_fact_ids` 仅描述原始草稿，`current_candidate_linked_fact_ids` 才是当前分析者候选中的事实链接。例如单次使用义务在原始草稿连到 `fact_state_otp_validation`，当前候选已删除该事实。位置匹配并不证明事实语义蕴涵或任务充分性。12 项义务的位置均有候选，其中 2 项覆盖未映射的更细陈述；这些计数不是正确提取率。

本包的 `independent_semantic_review`、`task_sufficiency_approved`、`reviewed_correct_label_issued` 与 `runtime_admission_granted` 均为 `false`。**空白包不得直接转换为** `source-interpretation-review/1.0`、正确第一层输入标签、第二层正式 A/B/C 输入或 LoRA 训练样本。后续实际裁决必须分别给出原文解释依据、关系端点与条件逻辑判断、任务范围及阻断项处置，并绑定当前提案/草稿哈希；本包不代替审阅者的判断或用户对需求的确认。

复现命令：

```powershell
python tools/evaluation/build_rfc_v22_totp_review_packet.py --output <new-output-path>.json
```

构建器拒绝覆盖已有文件，保持冻结材料不变。现有 1.1 结构尚不能类型化表示 R2 的二选一；应在受版本控制的后续表示合同中解决，不能仅因候选文字中保留“或”就签发第二层可用的正确输入。
