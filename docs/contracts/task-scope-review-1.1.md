# 第一层任务范围审核记录 1.1：逻辑组的任务相关性

含 `structure.logic_groups` 的完整交接必须使用 `sylph-tr.task-scope-review/1.1`。它沿用[1.0 的任务、陈述和关系决策](task-scope-review-1.0.md)，新增对**每个来源逻辑组**的任务范围裁决。旧 1.0 记录不能静默忽略新增组；不含逻辑组的交接继续使用 1.0。

```json
{
  "schema_version": "sylph-tr.task-scope-review/1.1",
  "layer1_output_sha256": "<当前完整交接哈希>",
  "source_sha256": "<原文哈希>",
  "task_id": "<本次任务 ID>",
  "required_targets": ["<与 audit.task_scope.required_targets 相同>"],
  "reviewer_id": "<审阅者标识>",
  "statement_decisions": ["<与 1.0 相同，恰好覆盖所有陈述>"],
  "relation_decisions": ["<与 1.0 相同，恰好覆盖所有关系>"],
  "logical_decisions": [
    {
      "logic_id": "<逻辑组 ID>",
      "disposition": "required | out_of_scope",
      "rationale": "<说明此备选关系为何影响或不影响本次任务>"
    }
  ],
  "review_sha256": "<除本字段外整份记录的 canonical SHA-256>"
}
```

若某组被列为 `required`，`required_targets` 必须包含 `logic/<组 ID>`；标为 `out_of_scope` 则不得包含该目标。若任务要求该组引用的陈述，或要求这些陈述所支持的事实字段，不能把该组写成范围外。反过来，若任务直接要求该逻辑组，它所引用的陈述也不能标成范围外。主机逐条检查这些交叉约束，避免通过缩小范围丢掉来源的“或”。

审核应写出真实任务边界。例如只研究已配置共享密钥之后的数值 OTP 比较时，密钥如何建立可能属于外部边界；但只要生成模型要据 R2 事实断言双方已有密钥，就必须保留其备选关系并明确受审的抽象。`out_of_scope` 的理由和抽象是否忠实仍需语义审核，哈希不能替代判断。

**范围审核不选择备选分支，也不授予运行准入。** 必需逻辑组仍处于未选择状态时，任务充分性判为不完整；当前动作编译器不能机械展开原文析取，正式生成前返回 `unsupported`。若未来只建模共享有效密钥的后置条件，需另立受审的抽象合同、适用条件及输出对齐证据，不得修改审核标志绕过门槛。记录保存在宿主审核元数据，不能放入模型提示、RAG 卡片或 LoRA 样本输入。
