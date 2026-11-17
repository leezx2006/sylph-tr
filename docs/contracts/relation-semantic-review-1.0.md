# 跨模块关系语义审核记录 1.0

这份记录用于离线数据集审核和 A/B/C 比较，位于宿主 `audit.relation_review`，**不进入模型消息**。它只记录审阅者对某条来源关系的判断；程序核对版本、引文和端点，不能自动验证自然语言推断，也不能凭此授予运行权限。

记录采用 `schema_version="sylph-tr.relation-semantic-review/1.0"`，字段必须恰好为：

| 字段 | 内容 |
|---|---|
| `layer1_output_sha256` | 当前完整六模块交接对象的 `content_sha256`。 |
| `source_sha256` | 该交接对象 `binding.source_sha256`。 |
| `reviewer_id` | 非空、最多 128 字符的审阅者标识；程序不认证身份或独立性。 |
| `decisions` | 非空列表，每个关系最多一条决定。可以只审核本任务所需的关系。 |
| `review_sha256` | 除自身外整份记录的规范 JSON SHA-256。 |

每条决定必须恰好包含 `relation_id`、`relation_sha256`、`statement_ids`、`verdict`、`rationale`。`relation_sha256` 是当前 `structure.relations` 中该关系完整对象的规范 JSON SHA-256；`statement_ids` 至少一项，不能重复，必须指向当前 `structure.statements`。所引陈述须与关系共享准确的来源片段，合起来覆盖关系两端的事实 ID。`rationale` 为非空审阅理由，最多 2000 字符。`verdict` 只能是 `accepted`、`revision_required`、`rejected`。

只有 `accepted` 会在**这份交接对象**的任务充分性检查和第二层缺口视图中解除相应 `relation/<id>` 待审项。`revision_required`、`rejected` 和缺失决定继续阻断该目标；`audit.task_scope.required_targets` 中其他字段/陈述仍分别检查。关系来源、端点、陈述或完整交接改变后，旧记录的哈希绑定失效。对关系的修订要产出新的第一层候选，不修改原始版本。

审阅者身份及其与候选作者是否独立，需要由数据集治理流程核实；`reviewer_id` 只是可追踪标签，不能充当认证签名。即使任务充分性结果是 `sufficient_for_declared_scope`，结果中的 `runtime_admission_granted` 和 `semantic_fidelity_verified` 仍为 `false`。真实案例还需独立审核任务范围是否覆盖目标、外部可信边界和模型正反例。当前 [RFC v9 逐条来源解释](../development/rfc-v9-source-review-and-model-blueprint-20260923.md)由同一分析链完成，其 8 条关系仍待独立审核，不应填入 `accepted`。

旧记录不含 `relation_review` 时保持兼容：没有被列为必需目标的关系不影响原有范围判断；一旦 `required_targets` 指向 `relation/<id>`，缺少该记录会明确返回 `incomplete`。模型输入仍保留完整关系结构；审核记录只改变是否把该关系列为未解决缺口。
