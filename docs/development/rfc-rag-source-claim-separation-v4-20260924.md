# RFC 开发知识卡 v4：拆开来源事实和建模建议

沿用冻结的[v3 待审目录](../../artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v3.json)，生成新的[v4 待审目录](../../artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v4.json)。它保留三张卡片、来源 URL、任务隔离策略和旧版内容，仅修订五个混合字段及由此改变的用途说明，并重算卡片、清单和目录哈希。v3 与此前的审核包和离线预览不覆盖。

| 卡片 | 原先混合的内容 | v4 处理 |
| --- | --- | --- |
| JWS 公钥信任 | `reference_fragment` 同时概述 [RFC 7515 §6](https://www.rfc-editor.org/rfc/rfc7515.html#section-6)/[§10.3](https://www.rfc-editor.org/rfc/rfc7515.html#section-10.3) 和应用侧可信关联。 | 参考片段只保留 RFC 的密钥识别、来源认证说明；应用侧关联移入 `usage_notes`。 |
| Tamarin 状态资源 | `semantic_intent`、`reference_fragment`、`usage_notes` 将[手册](https://tamarin-prover.com/manual/master/book/005_protocol-specification-rules.html)的线性/持久事实语义与一次性账本方案放在一起。 | 前两个字段只描述手册定义；作用范围、初始化及证明义务集中到建模用途说明。 |
| HOTP/TOTP 边界 | `reference_fragment` 同时概述 [RFC 4226 §7.2–7.3](https://www.rfc-editor.org/rfc/rfc4226.html#section-7.2)、[RFC 6238 §4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2) 和“不能照搬计数器”的推论。 | 参考片段只概述两份 RFC；跨协议迁移警告保留在 `usage_notes` 并标明是分析者推论。 |

新的[空白逐条审核包 v2](../../artifacts/layer1-handoff-20260923/rfc-rag-claim-review-packet-v2.json)及[分析者来源建议 v2](../../artifacts/layer1-handoff-20260923/rfc-rag-claim-evidence-dossier-v2.json)仍覆盖 34 条主张，并分别绑定当前目录及前版审核包／建议文件。建议分类为 12 条原文直接支持、15 条建模推论、7 条应用侧条件；这是待复核的分析者建议。混合字段的拆分不等于独立审核，所有裁决仍是 `unassessed`，真实已审卡片仍为 0。

使用同一 v12 第一层候选、查询投影 1.7、查询分析 1.1 的[离线预览 v15](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v15.json)绑定[v14](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v14.json)。两案六路查询文本、入选卡片及其顺序与 v14 相同，事实和关系遗漏均为零；卡片文字及哈希已改变。该重放没有模型或证明器调用，不能说明第二层质量提升或知识语义正确。

下一步仍需逐条独立核对来源解释、适用条件、许可与谱系。只有完成这些审阅并由宿主固定正式发布摘要，才能把非空知识库用于真实 A/B/C 质量与成本比较。
