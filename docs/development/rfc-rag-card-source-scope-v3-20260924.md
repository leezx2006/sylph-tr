# RFC 开发知识卡 v3：来源范围与建模推论分离

对现有 3 张开发知识卡逐项核对官方来源后，生成新的[待审目录 v3](../../artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v3.json)。它绑定冻结的 v2 快照及每张卡片/清单的内容哈希；v2 和此前的查询预览不改。v3 仍标为 `analyst_development_pending_independent_review`，不构成可供正式生成的已审核发布。

| 知识卡 | 原文直接支持的范围 | 仍属分析者建模推论或应用侧条件 | v3 修订 |
| --- | --- | --- | --- |
| JWS 公钥信任 | [RFC 7515 §6](https://www.rfc-editor.org/rfc/rfc7515.html#section-6)说明如何确定验签密钥，并区分密钥标识与信任判断；[§10.3](https://www.rfc-editor.org/rfc/rfc7515.html#section-10.3)要求公钥管理技术认证密钥来源，否则无法确定签名方。 | 收到的 JWK 自身不能建立应用中的身份或授权关系；具体可信关联须由当前协议和主机输入提供。 | 增补 §10.3 来源，把原先针对 DPoP `access-token binding` 的负面条件移出这张通用 JWS 卡，避免用 JWS 出处支撑另一协议的专用检查。 |
| Tamarin 状态资源 | [Tamarin 手册](https://tamarin-prover.com/manual/master/book/005_protocol-specification-rules.html)区分可被规则消费的线性事实与不会被移除的持久事实。 | 一次性接受账本需要怎样的唯一初始化、作用域和接受条件，是具体模型的设计/审核问题；仅凭线性事实语法不能推出防重放性质。 | 在卡片用途说明中明确这些是待独立审核的建模推论，不把它们归为手册规范。 |
| HOTP 计数器与限流 | [RFC 4226 §7.2](https://www.rfc-editor.org/rfc/rfc4226.html#section-7.2)描述成功验证后的服务端计数器推进；[§7.3](https://www.rfc-editor.org/rfc/rfc4226.html#section-7.3)描述按设备记录失败尝试和跨登录会话的延迟/锁定；[RFC 6238 §4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2)将 TOTP 的 HOTP 输入定义为时间步因子。 | “不能把 HOTP 计数器推进直接搬到 TOTP”是对两份 RFC 的建模边界推论，仍须对照目标任务范围审核。 | 增补遗漏的 §7.2 和 RFC 6238 §4.2 来源，明确直接来源与跨协议推论。 |

使用同一 v12 第一层候选、查询投影 1.7 和清洗分析 1.1 的[离线预览 v14](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v14.json)绑定[v13 旧目录预览](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v13.json)哈希。两份案例的 A/B/C 查询和入选知识卡片顺序均未变化；卡片内容与来源清单已改变，所以排序哈希不同。预览仍为零模型/零证明器调用，不能报告相关性或生成质量收益。

下一道门槛是独立审核每张卡片的来源解释、适用条件、推论范围和许可/谱系，再由宿主固定发布快照。只有完成这些审阅，才能把知识卡用于非空真实 A/B/C 模型对照；本轮不填入审核者身份或签发 `ReviewedPublicRelease`。
