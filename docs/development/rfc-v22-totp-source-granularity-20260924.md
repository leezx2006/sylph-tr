# RFC 6238 提取 2.2：细化来源片段的一次真实观测

在保留提取 2.1 及其全部历史响应的前提下，新增显式 `structured_v2_2` 和[来源目录 1.1 合同](../contracts/layer1-source-catalog-1.1.md)。同一冻结 TOTP 选段的 `source_sha256=fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b` 未变；目录从 11 个段落片段变为 26 个有界句子片段，目录哈希为 `a5b2b370d345928e4a4105a4b8bec48f0caf3023a35a203f4490c3376573f7db`。v12 来源验证、任务模式 `model_existing` 和一次模型调用预算保持相同。旧 2.1 的来源 ID 与哈希保持冻结。

零调用[预检](../../artifacts/layer1-handoff-20260924/rfc-v22-totp-preflight/report.json)确认 2.2 输出 schema 和目录绑定；随后通过原生产入口做了[单次真实调用](../../artifacts/layer1-handoff-20260924/rfc-v22-totp-observed1/report.json)。最小原始证据另存于[版本化夹具](../../tests/fixtures/rfc_v22_totp_observed/README.md)，便于在不修改实验目录的情况下审核。提供方正常 `stop`，报告输入 9,050、输出 9,633、合计 18,683 token；原始响应文件 SHA-256 为 `a58a4b91f719852348b4d56fd86b583e8d066a0c9317c499afd3a2b9f01c0659`，提案哈希为 `d89a10e8bb5786945a817383eb13b7a01f1b2cfde8e9369901ae3b22027f6b76`。宿主生成哈希为 `c28324ecd5e8acf1d609b89ec41a260f010192c88d9a926d8646cf857c97e76e` 的未确认草稿，**一致性仍是 `conflict`**：OTP 消息仍用未声明的名称，验证状态也未声明对象。`correct_layer1_label_issued=false`，无第二层或证明器调用。

本次细化让 `source_0007` 单独指向“prover 可在一个时间步内多次提交相同 OTP”，`source_0008` 单独指向“成功验证后必须拒绝同一 OTP 的第二次尝试”。模型分别生成 `stmt_007 → fact_message_otp` 和 `stmt_008 → 检查／目标／解释性状态`，因此比 [2.1 的单一大段映射](rfc-v21-observed-totp-20260924.md)更容易逐项核对。与此同时，26 条来源陈述中 12 条显式标为 `unmapped`，包括验证方**应**设置可接受延迟窗口策略和**建议**最多一个时间步的网络延迟；2.1 的较大选段把这些与其他已映射陈述放在同一引用范围。两个版本的陈述计数粒度不同，不能把 12 与 1 直接当成召回率变化。

新草稿依然把 R2 的两种秘密获取方式写进文字，却在初始密钥事实上直接断言双方已知共享密钥且 `knowers_complete=true`。来源粒度并没有解决这个语义问题。它也把 `X` 保持为数据对象，却漏建 OTP 消息对象和验证状态对象。此次同时改了片段粒度和提示词，且每版只有一份模型响应，不能据此认定 2.2 稳定改善或恶化提取质量。当前价值是将独立来源要求分开定位并暴露未映射项；真实正确第一层输入仍为 0，正式第二层 A/B/C 不准入。

## 与旧任务清单的只读来源位置对照

[对照报告](../../tests/fixtures/rfc_v22_totp_observed/source-bridge-v1.json)从冻结的原始响应、请求和目录重建 2.2 草稿，再与 v7 TOTP 任务清单对照；[脚本](../../tools/evaluation/compare_rfc_v22_totp_observed_source_obligations.py)拒绝改动后的响应、来源验证或任务清单。旧版 12 项义务的非空白原文位置均被新版陈述片段覆盖，但这只是**位置完整**。`otp_submission` 单独匹配 `stmt_007 → fact_message_otp`，成功后拒重单独匹配 `stmt_008`；该消息事实仍使用不存在的消息对象 ID，不会因位置匹配而变合法。

旧清单的两项宽来源义务各包含未映射的细片段：`current_unix_time` 匹配 `stmt_011`–`stmt_013`，后两条未映射；`validation_delay_window` 匹配 `stmt_015`–`stmt_024`，其中八条未映射，包含 SHOULD 设置可接受延迟策略、RECOMMEND 至多一个时间步等内容。哪些句子是本次任务必需、哪些仅作上下文，仍须按模态和任务范围逐条审核。**12/12 不是语义覆盖率，也不解除结构冲突、来源解释或任务充分性门槛。**

准入回归又以该真实草稿作**仅在内存中构造的测试审核**：即使测试把全部来源字段标为 `accepted`，`require_reviewed_source_interpretation` 仍以 `reference.missing@/modules/interaction/.../message` 和状态对象的同类错误拒绝 `reviewed_correct`。这不是用户确认或独立审核。独立合成样例还验证相同门槛在 A/B/C 比较与生成训练入口生效，而非只在审核助手里生效；其他待审项仍需逐项处理。

后续另生成[哈希绑定的分析者局部修订候选](rfc-v22-totp-analyst-revision-20260924.md)：补消息对象、删除未由来源规定的存储状态、纠正“第二次尝试”检查的成功分支，并将 R2/R5 未明确的密钥持有知识留为未知。机械冲突归零，但 12 条未映射陈述、R2 替代分支的类型化表达、时间与延迟语义仍待审核；原始模型结果和真实正确输入计数不变。
