# RFC 案例的 RAG 开发目录与检索探针（2026-09-23）

为避免 A/B/C 一直在空公共目录上运行，新增三个**分析者开发卡片**。源头分别为 [RFC 7515 §6](https://www.rfc-editor.org/rfc/rfc7515.html#section-6) 的密钥识别与信任判断、[Tamarin 手册的线性/持久事实](https://tamarin-prover.com/manual/master/book/005_protocol-specification-rules.html)、[RFC 4226 §7.2–7.3](https://www.rfc-editor.org/rfc/rfc4226.html#section-7.3) 的 HOTP 验证及跨会话尝试限制。卡片是带适用条件和常见误用的摘要，不是原文引文或可执行操作实现。

| 卡片 | 可回答的局部问题 | 明确限制 |
|---|---|---|
| `knowledge-jws-key-trust` | 用收到的公钥验签与信任该公钥是两份证据 | 自带 JWK 不自动成为已注册身份键；验签不自动证明令牌绑定 |
| `knowledge-tamarin-state-resources` | 线性事实可消费、持久事实持续存在 | 仍需审查唯一初始化、作用范围和原子状态转换 |
| `knowledge-hotp-attempt-window` | HOTP 服务器验证及跨会话限制 | 与 TOTP 属同一 OTP 家族，TOTP 评测时整张卡隔离；不能把计数器机制照搬为时间步机制 |

构建器 `tools/evaluation/build_rfc_rag_development_catalog.py` 当前输出 v2 快照；原 `artifacts/layer1-handoff-20260923/rfc-rag-development-catalog.json` 作为 v1 历史记录保留。目录包含源 URL、协议族、允许用途、操作引用、前提、排除条件及内容哈希。其状态明确是 `analyst_development_pending_independent_review`，没有注册为生产宿主的已审核知识快照，也不得作为训练正确标签。

来源复核发现，旧 DPoP 草图族 `oauth-dpop-resource-access` 将服务器 nonce 设为一次一用；这只是旧实验抽象，不能作为 RFC 9449 §8.2/§11.1 的通用规则。新[目录 v2](../../artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v2.json)在宿主策略中将该旧 ID 映射到 DPoP 目标族 `oauth-dpop-family`，从而在 DPoP 案例排序前隔离它及其同族派生材料。[v2 检索探针](../../artifacts/layer1-handoff-20260923/rfc-rag-development-retrieval-v2.json)与当前[A/B/C 离线预览 v4](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v4.json)使用这个新快照；旧目录及旧探针、v3 预览保持历史可复现。三张公开开发卡片内容未变，v2 没有获得新的知识审核或生成准入。冲突依据及新的 D0–D4 建模范围见[来源到模型合同](rfc-source-to-model-contract-20260923.md#5-来源复核后的可实现模型合同)。

检索器新增可选 `retrieval_anchors`。它只根据**公开来源/六模块查询文字**排除没有主题锚词的卡片，兼容旧卡片；缺少锚词是相关性排除，不能当作协议前提矛盾。锚词可降低通用词造成的误召回，也可能漏掉同义表达，需要后续检索召回与困难负例评测。隐藏安全目标不参与此筛选。

`tools/evaluation/run_rfc_rag_retrieval_probe.py` 用 v5 两份待审 RFC 输入运行离线检索，完整排序与来源隔离证据保存在 `artifacts/layer1-handoff-20260923/rfc-rag-development-retrieval.json`：

| 待审输入 | 选中卡片 | 排除示例 |
|---|---|---|
| TOTP | Tamarin 状态事实 | HOTP 同族隔离；JWS 主题不匹配 |
| DPoP | JWS 密钥信任、Tamarin 状态事实 | HOTP 主题不匹配 |

这只是**非空目录的检索与误召回开发探针**，没有将待审第一层结果伪装成经审核交接，也没有运行第二层模型、证明器或正式 A/B/C。目录独立来源的语义审核、具体适用性、检索召回和模型质量仍需评测；默认策略保持 A。本次相关回归 48 项通过。

后续补做 [A/B/C 离线检索预览 v3](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v3.json)：两份 v5 待审输入共六路查询，固定同一 24,000 字符查询预算和上述三张开发卡片。A/B/C 在两份案例的 `omitted_fact_ids` 都为 0；B/C 的事实、关系和章节相同，C 再共用全部查询剩余字符添加建模问题。TOTP 的 C 实际加入 4 个、略去 1 个问题；DPoP 加入 5 个、略去 10 个，省略 ID 均已记录。在当前仅三张卡片的目录里，C 与 B 最终选中的卡片及顺序相同，尚无可观察的检索收益。旧 [v2 预览](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v2.json) 保留供版本对照。该结果只说明来源事实和部分建模问题进入检索查询，没有模型／证明器调用，也未获得独立知识审核、实际回答质量或正常生成准入。[来源到模型合同](rfc-source-to-model-contract-20260923.md) 列出下一步需要落实的动作与验收性质。

[A/B/C 离线检索预览 v5](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v5.json)使用 v6 待审来源和查询投影 1.4；两份案例 A/B/C 均为 0 个遗漏事实。新 DPoP 客户端 `jti` 生成功能事实进入 C 的建模问题，之前因模块局部额度遗漏的 `dpop_check_12b` 已保留；B/C 检索到的知识卡片仍是相同两张，只是排序有变化。此预览仍是 0 次模型/证明器调用，不能当成建模质量提升。v3/v4 历史预览继续按投影 1.3 精确重建，不覆盖旧结果。

[A/B/C 离线检索预览 v6](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v6.json)使用 v7 待审来源和查询投影 1.5。DPoP 的整体/关联/义务查询分别占 23,786/22,865/23,867 字符，三路均无遗漏；C 同时包含 `Authorization: DPoP` 提交方式与客户端 `jti` 生成问题。TOTP 三路也均无遗漏。当前三张卡片下 B/C 的最终选中集合相同，没有模型或证明器调用，仍不能推断质量收益。旧 v3/v4/v5 预览按各自查询版本精确重建。
