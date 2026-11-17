# RFC v11 逐项待审包 4.0

[历史待审包 v4](../../artifacts/layer1-handoff-20260923/rfc-v11-review-packet-v4.json)从冻结的 v11 候选、来源验证报告和任务充分性 v6 确定性生成；当前完整清单见 [v5](rfc-v11-review-packet-5.0.md)。v4 列出两个任务、36 条原文陈述和 9 条跨模块关系；所有审核裁决为空，不能签发 `reviewed_correct`、语义保真或运行时准入。

相对 [v3](rfc-v11-review-packet-3.0.md)，每条陈述增加：

- `candidate_note`：候选对该原文陈述的映射、未知或不支持说明；
- `candidate_facts`：所指每个事实的模块、路径及完整字段快照，包括字段状态、值、问题和来源；
- `task_obligation_details`：任务清单中指向该陈述的完整义务及其核心、建议或配置专属分类。

每条关系增加 `candidate_relation` 完整对象和 `endpoint_facts` 两端的事实快照。审阅者现在可以同时看到原文引文、候选字段、关系含义及任务条件，逐项判断“原文是否支持这些解释”。这些快照由当前候选生成，并与候选哈希绑定；它们不是独立来源证据。选段缺少父文档上下文时仍须补充来源，不能仅凭待审包作肯定裁决。

`interpretation_review`、`semantic_review` 与 `task_scope_review` 仍是不同的空白裁决。`source_status`、字段值和任务义务均只是候选或分析者提议，不能自动转成审核结果。填写后的结论必须经过宿主信任流程，核对审阅者身份、理由、当前来源与交接哈希，再分别生成[逐陈述、逐字段和逐对象来源解释审核](source-interpretation-review-1.0.md)、[关系语义审核](relation-semantic-review-1.0.md)和[任务范围审核](task-scope-review-1.0.md)记录。v4 对陈述和关系展示候选快照，但未为全部独立字段和共享对象列出裁决位；审阅时还须逐项核对完整交接。旧 v1/v2/v3 可显式重建，不能把旧空白或单一裁决位升级成通过结论。
