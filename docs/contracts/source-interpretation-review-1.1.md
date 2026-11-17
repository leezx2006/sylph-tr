# 第一层来源解释审核记录 1.1：原文备选逻辑

当完整第一层交接含 `structure.logic_groups` 时，来源解释审核必须使用 `sylph-tr.source-interpretation-review/1.1`。该格式保留[1.0 的逐陈述、逐字段、逐对象裁决](source-interpretation-review-1.0.md)，并增加**逐逻辑组裁决**。不含逻辑组的旧交接继续使用 1.0；不能给旧记录补一个版本号就算完成迁移。

```json
{
  "schema_version": "sylph-tr.source-interpretation-review/1.1",
  "layer1_output_sha256": "<当前完整交接哈希>",
  "source_sha256": "<原文哈希>",
  "reviewer_id": "<审阅者标识>",
  "statement_decisions": ["<与 1.0 相同，恰好覆盖所有陈述>"],
  "field_decisions": ["<与 1.0 相同，恰好覆盖所有事实字段>"],
  "object_decisions": ["<与 1.0 相同，恰好覆盖所有共享对象>"],
  "logic_decisions": [
    {
      "logic_id": "<逻辑组 ID>",
      "snapshot_sha256": "<完整逻辑组的 canonical SHA-256>",
      "verdict": "accepted | revision_required | rejected",
      "rationale": "<核对算符、每个备选、对象链接和原文位置的具体理由>"
    }
  ],
  "review_sha256": "<除本字段外整份记录的 canonical SHA-256>"
}
```

四类决定均须独立覆盖当前交接中的全部目标，不能用一个陈述的 `accepted` 代替其逻辑组的裁决。逻辑组快照哈希绑定算符、备选文本、关联对象、陈述和来源。原文或候选修订后必须重审受影响项并生成新的整体审核记录；旧哈希不能复用。

审阅时应分别判断：原文是否确为备选而非同时要求；`at_least_one` 与 `exactly_one` 是否有依据；每条备选是否保留原文模态和条件；对象链接是否把不同概念误合并；是否擅自选定部署分支。例如 [TOTP v3 的部分来源核对](rfc-v23-totp-source-audit-20260924.md)发现“秘密变换”被错误列为“共享秘密”的别名：即使 `logic_groups` 文本看似正确，对象仍应判为需要修订。后续分析者 v5 也必须重新审核，不能继承 v3 裁决。

`accepted` 只表示该逻辑组作为**来源解释**得到审核裁决，并不表示其备选已被选择、可由当前动作 DSL 编译，或任务输入足够完整。任务还须通过[范围审核 1.1](task-scope-review-1.1.md)与编译能力检查；当前未选择的 R2 逻辑组在正式生成前返回 `unsupported`。程序验证形状、枚举、哈希和机械冲突，不能认证审阅者独立或自动证明裁决正确；审核元数据不得进入模型消息。
