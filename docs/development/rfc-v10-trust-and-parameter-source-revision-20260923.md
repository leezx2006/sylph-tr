# RFC 来源候选 v10：proof 公钥与双方时间参数

本次修订继承[冻结的 v9 候选](../../artifacts/layer1-handoff-20260923/real-source-review-v9/)，保留原文和旧文件，另生成[待审核 v10 候选](../../artifacts/layer1-handoff-20260923/real-source-review-v10/)。它只修正两处会影响第二层建模选择的结构，**不是**另一名审阅者的独立语义审核，也不放行运行或训练标签。

| 案例 | v9 的具体风险 | v10 的结构化修订 | 第二层必须遵守的边界 |
|---|---|---|---|
| DPoP | `proof_public_key` 位于 `initial_trust`，但原字段仅写「在 proof 的 `jwk` 头中」；模型可能误当作初始信任根。 | `acquisition=network`，`trust_basis=not_applicable`；事实来源改为 `model_interpretation`，同时引用验签及资源端绑定要求。六模块摘要明确收到 JWK 本身不建立授权信任。 | 可以用该公钥检查 proof 签名；授权前仍须从**独立验证过的令牌**得到绑定键并比较。不得把 proof 自报键直接作为可信令牌键。[RFC 9449 §4.2–§4.3、§6–§7.1](https://www.rfc-editor.org/rfc/rfc9449.html) |
| TOTP | `rel_totp_requires_provisioned_parameters` 只指向 `parameters_Prover`。 | 新增 `rel_totp_requires_verifier_parameters`，以 `totp_equation` 和 `provisioned_parameters` 的原文位置连接验证方参数事实。 | T1/T2 的配置适配器必须让两端消费相同 X/T0；新关系只表达依赖，**尚未机械证明两端参数相等**。[RFC 6238 §3–§4.2](https://www.rfc-editor.org/rfc/rfc6238.html) |

两个提案的新 SHA-256 分别是 TOTP `804a515d9f53ac1fd96cd62b42ef6d6c98252374963063780e124303fc7bb82f`、DPoP `f988c2517f4cfaddeb1d954bfb9a6b9fe15e00c41f0e44193eb2065195b45026`。v10 的两份 `audit.json` 仍为 `independent_semantic_review=false`、`runtime_admission_granted=false`，TOTP 44 个、DPoP 72 个字段/作用域保留未解决；数字不等于独立协议疑问数，也不表示提取召回率。

[可重跑的 v10 来源验证报告 v2](../../artifacts/layer1-handoff-20260923/rfc-v10-source-verification-v2.json)从 RFC Editor 原文的固定 SHA-256 出发，核对 v9 四类文件的哈希关联、v10 输入及父文档选段与 v9 的一致性、v10 的提案/草稿哈希、父文档字符范围、全部对象/事实/陈述/关系的引文，以及关系端点与来源陈述。每处引文还必须落在已选父文档选段中，不能仅因它出现在 RFC 其他位置就算作当前输入的依据。两例分别有 51、65 处来源位置通过机器核对，共 116 处；它们是**引用出现次数，不是 116 条独立需求**。v9 的 94 处报告没有计入对象来源，两个数不能当作修订前后的质量变化。重跑入口是 `python tools/evaluation/verify_rfc_v10_sources.py`，报告哈希为 `2f5a0957908d7e2f3be9ae5202173dac0a98bab4e9fc640d1289a8faaee55f81`；旧 v1 报告保留供对照。报告只证明字节与结构出处，不能证明“这个引文足以推出该字段值”。

## 来源解释裁决与仍需审核的地方

| 争议 | 本轮对 RFC 正文的判断 | v10 交接结论 |
|---|---|---|
| TOTP 秘密来源 | [RFC 6238 §3 R2](https://www.rfc-editor.org/rfc/rfc6238.html#section-3)给出共享同一秘密**或**掌握秘密变换两种可选前提；R5 是每个 prover 一份唯一秘密，不是每个会话换钥。 | `totp_validation_core_shared_secret` 明示选择共享 K 分支；变换分支保持范围外。配置 K 的可信输入是任务假设，不能伪装成原文传输步骤。 |
| TOTP 时间与重复接受 | [§3–§4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2)要求同一 X，T 由时间、T0、X 的取整计算得出，X/T0 在配置时传达双方；[§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)禁止首次成功验证后再接受同一 OTP。 | v10 增加 Verifier 参数依赖，但两端 X/T0 相等、数字碰撞与成功账本尚未连到生成动作；不能以“关系已存在”判定 T2 可用。 |
| DPoP proof JWK 与授权 | [RFC 9449 §4.2–§4.3、§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)允许用 proof 所带 JWK 验 proof 签名；资源授权还须验证令牌及其绑定键，并与 proof 公钥比较。 | v10 把 proof JWK 标为网络输入和模型解释。这个字段解释仍需独立审阅；即使通过，也只能作为验签材料，不能充当可信令牌绑定键。 |
| DPoP 检查与重放 | [§4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)给出接收方检查清单，顺序可变；[§11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1)允许服务器按目标 URI 在接受窗口内追踪 `jti`，重复 proof 的拒绝依赖这一部署选择。nonce 复用本身不推出无重放风险。 | D0 保留共同强制检查，去重作为 D1 等独立变体；不得把可选 `jti` 追踪提升为 RFC 的无条件 MUST。 |

这四项是同一分析者的来源解释，**尚无独立签字**。审核者须对 v10 两份 `proposal_sha256` 逐项确认：主语、对象、条件、量词、时间范围与 `MUST/SHOULD/MAY` 强度；有异议则产生 v11 候选及新哈希，不能修改冻结 v10 或直接发放正确输入标签。

## 第二层实际接线与验收

| 接线点 | 输入和确定性规则 | 首个可验收反例/正例 |
|---|---|---|
| TOTP 共享配置 | 第一层六模块与五条关系先形成任务范围；主机从可信配置构造 `Provision(P,V,C,K,X,T0)`，两端消费同一 K/X/T0，`X>0`，不同 prover 的 K 不同。RAG 可以说明 HOTP 接口，但不能补造配置事实。 | 缺 Verifier 参数、两端 X 不同、跨 prover 共用 K 时拒绝模型；合法配置可以完成一次成功验证。 |
| TOTP 数值与状态 | 第二层仅选择生成、提交、验证、接受动作；主机适配器实现 `T=floor((now−T0)/X)`、明确 HOTP 参数和有效窗口，并将数值匹配与成功记录写入同一原子状态转移。 | RFC 6238 附录 B 向量、2038 年后的步数、相邻窗口边界、同数字碰撞与并发重复提交分别测试；首次成功后相同 OTP 不得再次成功。 |
| DPoP 同请求授权 | `Receive(req,proof,token)` 后，proof JWK 仅用于验签；独立 `ValidatedToken(req,token,bound_key,...)` 才提供可信绑定键。主机将适用的 §4.3 原子检查和 §7.1 令牌授权证据以同一 `req/proof/token` 合取，唯一 `Grant` 规则消费完整证据。 | 逐项破坏 `typ/alg/签名/htm/htu/iat/nonce/ath/绑定键` 任一适用检查，均不得 `Grant`；不同请求的部分证据不得拼接。完整合法请求须可达 `Grant`。 |
| DPoP 部署对照 | D0 不启用 `jti` 去重、不声称同 proof 一次性；D1 在目标 URI 与有效窗口内原子记录 `Seen`，D2–D4 分别检验 nonce 复用、移除账本和多节点非共享状态。 | D0/D3/D4 应展示重放反例；D1/D2 在明确状态共享前提下阻止同 proof 再次成功，但不能把有界投影当成整个 RFC 的证明。 |

现有 `totp_t2_acceptance.py`、`dpop_resource_gate.py` 及 Tamarin 投影只是这些接线的开发探针。尚需实现从第二层动作/λ-DSL 到数值适配器、状态规则与最终 Tamarin 模型的正式映射，做单点破坏和跨请求拼接测试，并由独立审阅者分别签来源解释与本任务充分性；在这些条件满足前，正式正确输入组仍为 0。

[v10 建模门槛矩阵](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v6.json)逐项绑定来源陈述、事实和九条关系，并单列 DPoP `proof_key_origin`；[任务充分性清单](../../artifacts/layer1-handoff-20260923/rfc-task-readiness-v3.json)将 `proof_key_network_origin` 和新的 Verifier 参数关系都列为阻断项。两个任务均为 `incomplete`。这些文件是分析者提出的检查合同，`machine_enforced=false` 表示尚未由正式生成/编译链实现，不可把矩阵存在本身计为模型通过。

[v10 A/B/C 离线检索预览](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v9.json)固定同一六模块候选、知识库及查询/返回预算，并绑定 v10 提案与门槛矩阵哈希。两例三路均未遗漏来源事实；B/C 均保留全部关系，DPoP 的 A 因单查询预算遗漏 4 条关系。C 分别增加 5/6 个派生检索问题，但两例最终选中的知识条目**集合**与 B 相同。它没有模型调用或正确输入标签，不能据此宣称 C 改善建模质量或改为默认策略。

执行顺序：先核对 v10 的字段解释和九条关系，再在主机合同中显式区分 `ReceivedProofKey(req,key)` 与 `ValidatedToken(req,token,bound_key)`，并建立 `Provision(P,V,C,K,X,T0)` 对双方参数一致性的约束；随后把这些合同接入第二层动作与完整 Tamarin 授权/接受规则。当前开发门槛和有限状态投影仍不能证明真实 HTTP/JWT 解析、TOTP 数值账本与生成动作的连接，或完整 RFC 一致性。正式正确输入组继续保持 0。
