# Task scope review 1.0

含原文备选逻辑组的结构 1.2 使用[任务范围审核 1.1](task-scope-review-1.1.md)；本页适用于不含 `logic_groups` 的旧交接。

`reviewed_correct` 的生成评测和生成/修复训练必须在 `audit.task_scope` 之外提供 `audit.task_scope_review`，并单独提供[来源解释审核记录](source-interpretation-review-1.0.md)。记录留在审核元数据中，**不进入模型消息**。范围审核要求审阅者逐一处理当前第一层交接中的所有来源陈述和跨模块关系，避免只缩小 `required_targets` 就把任务必需条件从充分性检查中隐去。

```json
{
  "schema_version": "sylph-tr.task-scope-review/1.0",
  "layer1_output_sha256": "<当前完整交接哈希>",
  "source_sha256": "<原文哈希>",
  "task_id": "<audit.task_scope.task_id>",
  "required_targets": ["<与 audit.task_scope.required_targets 完全相同>"],
  "reviewer_id": "<审阅者标识>",
  "statement_decisions": [
    {"statement_id": "<陈述 ID>", "disposition": "required | supporting | out_of_scope", "rationale": "<具体理由>"}
  ],
  "relation_decisions": [
    {"relation_id": "<关系 ID>", "disposition": "required | out_of_scope", "rationale": "<具体理由>"}
  ],
  "review_sha256": "<除本字段外整个记录的 canonical SHA-256>"
}
```

陈述和关系的决定集合必须分别**恰好覆盖**交接对象中的全部 ID，无重复、无额外 ID。`required` 须在 `required_targets` 中列出对应 `statement/<id>` 或 `relation/<id>`；`out_of_scope` 不得同时列为必需。`supporting` 陈述必须实际引用某条必需关系，或覆盖某个必需事实字段；反过来，支持这些必需目标的陈述不得标为 `out_of_scope`。每项理由不得为空。范围审阅与关系语义审核是两份独立记录：`task_scope_review` 决定任务覆盖面；[关系审核合同](relation-semantic-review-1.0.md)判断某条关系解释是否成立。两者均绑定当前交接和来源，改动后旧记录失效。

主机验证的是格式、完整枚举、哈希与明确的引用关系。**哈希不能证明审阅者身份独立，也不能自动判断“out_of_scope”的理由是否正确。** 数据治理须核实审阅者身份、审阅过程及排除理由；`require_reviewed_task_scope` 的返回值始终标记 `reviewer_identity_independence_verified=false`、`runtime_admission_granted=false`。这份记录不能把尚未充分的 RFC 案例改标为正确输入，也不能代替来源保真审核。

正确输入组还必须通过完整六模块的确定结构冲突检查。即使一个冲突字段未列入本任务的 `required_targets`，或者来源审核记录将它标为 `accepted`，也不能将整份交接标成 `reviewed_correct`。这项检查不替代任务相关未知项的裁决，也不把分析者修订自动变成真实模型成功。
