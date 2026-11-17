# RFC v11 逐项待审包 3.0

历史文件为 [rfc-v11-review-packet-v3.json](../../artifacts/layer1-handoff-20260923/rfc-v11-review-packet-v3.json)；当前完整待审清单见 [v5 合同](rfc-v11-review-packet-5.0.md)。v3 由冻结的 v11 来源候选、来源位置验证报告和任务充分性 v6 确定性生成，包含两个任务、36 条陈述和 9 条跨模块关系。所有裁决位均为空；文件哈希只绑定待审材料，不签发语义审核、正确输入标签或运行时准入。

每条陈述现在分别保留：

- `interpretation_review.verdict/rationale`：判断事实对原文的解释是否成立，待审时均为 `null`；
- `task_scope_review.disposition/rationale`：判断该陈述对当前固定任务是必需、支持性还是范围外，待审时均为 `null`。

每条关系分别保留：

- `semantic_review.verdict/rationale`：判断 `from_id → to_id` 及 `kind` 的关系含义是否获得所列来源陈述支持；
- `task_scope_review.disposition/rationale`：判断该关系是否是本任务的必需目标。

`source_status` 表示候选的映射或表示状态，`source.kind` 表示出处类型；二者均不是上述裁决。`task_classification` 和 `task_obligations` 是分析者的任务分组建议，也不能代替范围审阅。即使关系引用准确，也不能仅凭引用把 `semantic_review` 判为成立。

填好的独立审阅结果须另经宿主信任流程，分别转成来源解释记录、[关系语义审核 1.0](relation-semantic-review-1.0.md)和[任务范围审核 1.0](task-scope-review-1.0.md)，逐项核对审阅者身份、理由、当前交接哈希和必需目标。此待审包本身不可作为 `audit.relation_review`、`audit.task_scope_review` 或 `reviewed_correct` 输入。旧 v1/v2 数据保留并可显式重建；v2 的单一 `review_decision` 没有足够信息区分来源解释和任务范围，不能无损升级为三种审核结论。
