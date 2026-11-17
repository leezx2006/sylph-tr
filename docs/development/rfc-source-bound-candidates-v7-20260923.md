# RFC 来源候选 v7：DPoP 资源请求的 Authorization 方案

v7 从 [v6 待审候选](rfc-source-bound-candidates-v6-20260923.md)增补 [RFC 9449 §7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1)此前未纳入冻结选段的认证方案段落及 ABNF：DPoP 绑定的访问令牌通过 `Authorization` 请求头、使用 `DPoP` 方案提交。该段落出自同一已绑定的完整 RFC 父文档；新增字符位置、父文档位置、提案及草稿哈希由 `tools/evaluation/prepare_rfc_source_candidates_v7.py` 重建核对。TOTP 的 request/proposal/draft/audit 与 v6 相同，v5/v6 原文件不改写。

新增 `client_dpop_authorization_scheme` 功能事实与 `resource_dpop_authorization_scheme` 来源陈述，主体为客户端，数据引用本次 HTTP 请求和访问令牌。它描述**提交方式**，不把 §4.3 的接收侧 13 项检查增加为 14 项，也不把服务器可选的 `jti` 去重变成强制要求。候选陈述标记 `unsupported`：当前语义动作编译器尚不能逐字实现 HTTP `Authorization` 凭据语法。若未来对“完整 §7.1 资源访问”作保真判断，模型须另行证实令牌以 DPoP 方案提交，并在同一请求上完成 proof、令牌、密钥绑定及授权检查。

[RFC 9449 §7.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.2)还讨论兼容部署中客户端以 `Bearer` 方案提交 DPoP 绑定令牌的情形，并要求支持两种方案的资源服务器拒绝这种降级使用。因此这里的提交事实针对**获准的 DPoP 资源访问路径**；不能推成“客户端在所有情况下都不可能发出 Bearer 请求”。混合方案与降级拒绝若纳入本次固定模型，应另建带来源的输入版本和负例。

[门槛矩阵 v3](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v3.json)将该提交义务与客户端 `jti` 生成、13 项接收检查分栏绑定。[A/B/C 离线预览 v6](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v6.json)使用查询投影 1.5，在相同 24,000 字符预算下保留两份来源的全部事实；C 的 DPoP 问题包含新增提交义务和客户端 `jti` 生成。三张开发知识卡片的选中集合没有因此增加，模型/证明器调用为 0，不能宣称 RAG 质量收益。

v7 仍为 `accepted=false`、`human_confirmation=false`、`independent_semantic_review=false`、`runtime_admission_granted=false`，任务充分性为 `incomplete`。新增事实只供下一步来源解释审核和操作合同开发；它不转成 `reviewed_correct` 训练标签或既有协议的正常生成授权。
