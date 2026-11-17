# RFC 知识卡逐条来源建议：分析者材料，待独立审核

后续已按本页指出的五处混合字段生成[来源分离的 v4 开发卡和新审核材料](rfc-rag-source-claim-separation-v4-20260924.md)。本页及其 v3 哈希继续保留为历史依据。

对[待审知识卡 v3](../../artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v3.json)的 34 条[逐条审核清单](../../artifacts/layer1-handoff-20260923/rfc-rag-claim-review-packet-v1.json)，逐条提供了[来源建议文件](../../artifacts/layer1-handoff-20260923/rfc-rag-claim-evidence-dossier-v1.json)。建议文件绑定知识目录和审核清单的哈希，覆盖全部 34 条；其中 8 条建议为原文直接支持，19 条为建模推论，7 条为应用侧条件。**这些是分析者初步分类，不是审核结论**；原审核清单的所有决议和审阅者仍保持空白。

来源核对所依据的具体范围是：[RFC 7515 §6](https://www.rfc-editor.org/rfc/rfc7515.html#section-6)的验签密钥识别、[§10.3](https://www.rfc-editor.org/rfc/rfc7515.html#section-10.3)的公钥来源认证；[Tamarin 手册](https://tamarin-prover.com/manual/master/book/005_protocol-specification-rules.html)的线性事实可消费、持久事实不移除；[RFC 4226 §7.2](https://www.rfc-editor.org/rfc/rfc4226.html#section-7.2)的 HOTP 成功验证后服务端计数器推进、[§7.3](https://www.rfc-editor.org/rfc/rfc4226.html#section-7.3)的按设备尝试状态和跨登录会话限流；[RFC 6238 §4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2)的 TOTP 时间步输入。建模推论不冒充这些文档的原句。

五个字段混合了原文说明与建模或应用侧判断，建议先拆分或整体保守归为推论，再由独立审阅者裁决：

| 卡片字段 | 建议拆分的边界 |
| --- | --- |
| JWS `reference_fragment` | §6/§10.3 对密钥识别与来源的说明；具体应用信任关联是当前任务输入。 |
| Tamarin `semantic_intent` | 线性/持久事实语义；一次性账本需要的范围和初始化设计。 |
| Tamarin `reference_fragment` | 手册的事实语义；用于接受事件的线性状态转换方案。 |
| Tamarin `usage_notes` | 手册定义；账本、唯一初始化与重放声明的分析者推论。 |
| HOTP `reference_fragment` | RFC 4226/6238 各自规定的机制；“不能将 HOTP 计数器推进直接搬到 TOTP”是跨协议推论。 |

候选卡仍须审阅者逐条对照来源、核对推论与当前协议任务的适用性，并核实许可/谱系。若拆分或改写字段，应生成新的目录、审核清单与建议文件版本；旧摘要不能沿用。当前真实已审知识卡仍为 **0**，此材料不授权生产 RAG、真实 A/B/C 或训练使用。
