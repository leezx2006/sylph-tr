# 第一层来源解释审核记录 1.0

含原文备选逻辑组的结构 1.2 使用[来源解释审核 1.1](source-interpretation-review-1.1.md)；本页适用于不含 `logic_groups` 的旧交接。

`reviewed_correct` 的 A/B/C 输入及三类训练样本现在需要独立的 `audit.source_interpretation_review`。记录留在宿主审核元数据中，**不进入模型消息**。它与[关系语义审核](relation-semantic-review-1.0.md)和[任务范围审核](task-scope-review-1.0.md)分别回答不同问题：候选陈述、字段和对象是否忠实于来源；候选关系是否成立；当前任务需要哪些内容。

```json
{
  "schema_version": "sylph-tr.source-interpretation-review/1.0",
  "layer1_output_sha256": "<完整交接哈希>",
  "source_sha256": "<原文哈希>",
  "reviewer_id": "<经外部治理核实的审阅者标识>",
  "statement_decisions": [
    {"statement_id": "<陈述 ID>", "snapshot_sha256": "<该陈述哈希>", "verdict": "accepted | revision_required | rejected", "rationale": "<具体理由>"}
  ],
  "field_decisions": [
    {"field_id": "<事实 ID>/<字段名>", "snapshot_sha256": "<事实、字段名和字段来源的组合哈希>", "verdict": "accepted | revision_required | rejected", "rationale": "<具体理由>"}
  ],
  "object_decisions": [
    {"object_id": "<共享对象 ID>", "snapshot_sha256": "<完整对象哈希>", "verdict": "accepted | revision_required | rejected", "rationale": "<具体理由>"}
  ],
  "review_sha256": "<除本字段外整份记录的规范 JSON SHA-256>"
}
```

三类决定必须分别**恰好覆盖**当前交接中的全部陈述、全部事实字段和全部共享对象，不得遗漏、重复或添加未知 ID。每个快照哈希必须与当前候选一致，理由必须非空且不超过 2000 字符。字段快照哈希使用规范 JSON 对 `{"fact": <完整事实>, "field": <字段名>, "field_source": <该字段的实际来源或事实来源>}` 计算；陈述和对象使用各自完整对象。原文或审核后的交接改变，旧记录的整体绑定和局部快照均失效。

`validate_source_interpretation_review` 接受含 `revision_required` 或 `rejected` 的有效审核记录，并列出未批准目标。只有每项均为 `accepted`、没有状态为 `omitted` 的陈述，且完整六模块的一致性报告没有**确定结构冲突**，`require_reviewed_source_interpretation` 才允许把候选用于 `reviewed_correct` 数据组。冲突返回其代码和结构位置；缩小 `required_targets` 或把冲突字段标为 `accepted` 均不能绕过。未解决但非确定冲突的字段仍按具体任务充分性和范围审核处理，不一概视为已解决或一概拒绝。澄清样本也须通过来源解释审核；生成和修复样本另外须通过任务范围及充分性门槛。

程序只能核对形状、覆盖、哈希及决定值，**不能证明审阅者身份独立，也不能从引文自动推断 `accepted` 是否正确**。`reviewer_id` 不等于签名，返回值固定保留 `reviewer_identity_independence_verified=false` 和 `semantic_fidelity_verified=false`。RFC v11 的[完整空白待审清单](rfc-v11-review-packet-5.0.md)不能自动转换成此记录；需要逐项阅读原文、必要的父文档上下文与候选解释，并由宿主信任流程核实审阅过程。
