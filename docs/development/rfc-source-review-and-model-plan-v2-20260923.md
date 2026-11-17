# TOTP / DPoP 来源核对与可执行建模方案 v2

日期：2026-09-23。范围是 RFC 6238 的 TOTP 验证，以及 RFC 9449 的**携带已绑定访问令牌的资源请求**。这份文件供工程实施和独立语义审核；它是分析者核对，不是独立审核签名，也不把待审六模块候选变为可生成或可训练的正确输入。

后续 [v3 增补](rfc-source-review-and-model-plan-v3-20260923.md)已把下表指出的 §7.1 认证方案句纳入新来源版本，并用查询投影 1.5 处理新增事实。下表仍记录 v6 输入的历史边界。

## 1. 来源核对结论

| 来源 | 已核对的原文关系 | 六模块交接与模型处置 |
|---|---|---|
| [RFC 6238 §3 R2–R5](https://www.rfc-editor.org/rfc/rfc6238.html#section-3) | 共享秘密**或**掌握产生共享秘密的秘密变换；HOTP 是构件；双方 X 相同；每个 prover 的秘密唯一。 | v6 TOTP 保留 v5 事实；T1 只选共享秘密分支。唯一性按 prover/凭据核对，多次登录复用密钥；单次初始化是模型配置，不是 RFC 的配置流程。 |
| [RFC 6238 §4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2) | `T=floor((UnixTime-T0)/X)`；超过 32 位的 T 必须能处理，配置流程不在规范范围内。 | T1 的抽象时间步不能代替数值公式；T2 另接整数计算与附录 B 测试。 |
| [RFC 6238 §5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2) | 传输延迟窗口是 SHOULD，最多前一步是推荐配置；同一 OTP 可以重发，但成功验证后不得再次接受。 | 选择“当前＋前一步”作为实验窗口。失败不消耗；成功账本以 verifier/凭据/数值为作用域。T1 只能证明理想无碰撞项的单步性质，T2 才处理相邻步数值碰撞。 |
| [RFC 9449 §4.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2) | 客户端为新 proof 分配 `jti`，同一上下文和有效窗口内重复概率可忽略；`ath` 与 `nonce` 各有启用条件。 | v6 单列 `client_jti_generation_uniqueness`，状态为 `unsupported`。符号 `Fr(jti)` 只是一种更强的理想化假设，不能证明概率要求；它也不是服务器已做去重的证据。 |
| [RFC 9449 §4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3) | 12 个编号要求包含末项两项，共 13 个原子接收检查；第 10 项取决于服务器已给 nonce，第 12a/b 项取决于携令牌访问资源。顺序可变，URI 规范化是 SHOULD。 | [门槛矩阵 v2](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v2.json)逐项保存原文片段、事实 ID、条件、拟议证据及单项失效情况。D1 为资源请求，12a/b 必须执行；10 按 nonce 状态执行。 |
| [RFC 9449 §7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1) | 资源服务器须检查本请求的 DPoP 头/proof、令牌绑定；全部检查成功之前不得授予资源。完整段落还规定 DPoP 认证方案的令牌提交方式。 | `Grant(req,token,proof)` 必须守护同一请求的证据合取。冻结选段包含检查合取，但省略了前文认证方案句；若要宣称完整 §7.1 保真，应先扩充来源选段并产生新的 L1 版本，不能凭旧选段悄悄补入。 |
| [RFC 9449 §11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1) | proof 只能在有限时间接受；服务器可跟踪目标 URI 下的 `jti`。nonce 可重复使用，“无额外重放风险”依赖 nonce 生存期内跟踪并拒绝重复 `jti`。 | D0/D3 不启用去重，D1/D2 用共享原子账本，D4 使用不共享账本的双节点；这些是对照配置，不是把可选机制提升为所有部署的 MUST。 |

本地 v6 request、proposal、draft、audit 的哈希和原文/父 RFC 字符位置由 `prepare_rfc_source_candidates_v6.py` 重建核对；门槛矩阵 v2 又核对它们的绑定。哈希及引用只证明材料一致，不能自动证明字段解释正确。现有 TOTP 候选仍有 40 个未解决字段/作用域、9 个任务阻断目标；DPoP v6 有 71 个未解决字段/作用域、22 个任务阻断目标。这些数字是候选状态，不是 40/71 个都要用户回答。优先区分选段缺上下文、原文未规定、表示不支持和提取错误；在本任务中，时间公式、接收检查合取及 `jti` 生成属于**原文明确但模型能力尚不足**。

## 2. 第二层应生成的最小语义合同

| 固定模型 | 角色、状态与动作 | 准确可声称的性质 |
|---|---|---|
| T1：理想 OTP | 稳定 `P,V,C`，共享 `K`，`X=30`、`T0=0`、零漂移；`Provision` 用一次注册权生成双方凭据，`Generate` 使用理想 `otp(K,T)`，`Receive` 只信验证方时钟，`AcceptOTP` 原子消耗 `(V,C,T)` 的未用许可。 | 在三段抽象时间内：诚实成功可达、同一步至多一次成功、前一步未用值可接受、失败不消耗、过期拒绝。不能声称数值碰撞、任意时间或 RFC 全文保真。 |
| T2：数值 OTP | 在 T1 接口上实现整数 `T`、HOTP SHA-1/256/512 与截断；成功时原子登记 `(V,C,otp)` 及其仍可能匹配的时间上界，数值碰撞时按明确的候选步顺序处理。 | 18 个附录 B 公开向量、Unix 秒数与 T 计数跨 32 位边界；同值在仍可接受窗口内再次提交必须拒绝，新数值可继续使用。存储淘汰需有“旧值已不可能匹配”的条件。 |
| D1：资源请求 | 分离 Client、AuthorizationServer、ResourceServer；可信令牌验证产出 `ValidatedToken`。每个检查证据携同一 `req/proof/token` ID，收到 JWK 的签名有效性与令牌的可信绑定分开；`Grant` 合取 13 项中当前适用的门槛、令牌有效性和授权条件。 | 合法资源请求可达；每个适用门槛单独失败时不能 Grant；不同请求或令牌的证据不可拼接。收到 JWK 自签有效不构成身份认证。 |
| D0/D2/D3/D4：重放对照 | D0 仅窗口；D2 在 D1 共享账本上加可复用 nonce；D3 去掉去重；D4 两节点独立账本。诚实新 proof 的 `jti` 理想新鲜性与服务器缓存分开建模。 | D0/D3 应出现窗口内旧 proof 重放；D1/D2 同一共享账本下至多接受一次；同 nonce 不同 `jti` 可成功；D4 应能出现跨节点反例。符号模型不证明概率新鲜性或实际分布式原子性。 |

DPoP 接收检查的 13 项按矩阵顺序是：单一 DPoP 头、单一合法 JWT、必需 claim、`typ`、允许的非对称 `alg`、收到 JWK 验签、JWK 无私钥、`htm`、`htu`、条件 nonce、有效时间、`ath`、令牌公钥绑定。`ath` 必须对**本次提交的令牌**计算；公钥绑定必须来自**已验证的令牌**，不能采信请求自报值。实际 JWS/JWT/HTTP/URI 编码与解析由外部适配合同验证，不可从符号元组的证明推出。[RFC 9449 §4.2–§4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)

## 3. 工程实施与验收顺序

1. **冻结任务范围。** 固定 T1/T2、D0–D4 的来源版本、模型配置、攻击者能力、预期性质与反例。不要把 T1 理想化结论外推到 T2，也不要把 D1 的服务器可选去重冒充 RFC 的普遍强制要求。
2. **补语义算子。** TOTP：稳定凭据初始化、整数时间步、验证方窗口、成功原子账本。DPoP：请求/proof/token 同一性、可信令牌验证、JWS 解析及收到公钥验签、`ath`/JWK 指纹、方法/URI/时间、条件 nonce、共享 `jti` 账本、最终 `Grant` 合取。每项都要求合法轨迹和移除单一条件后的反例。
3. **分层验收。** 先验证来源与字段含义，再验任务充分性和动作编译；接着用公开数值向量及 HTTP/JWS 测试核对编码层，最后执行 Tamarin 正例、单门槛负例和独立保真审核。既有 [T1 稳定身份探针](../../artifacts/layer1-handoff-20260923/totp-t1-stable-prover-v3-proof.json)与[数值向量](../../artifacts/layer1-handoff-20260923/totp-numeric-rfc6238-v1.json)只覆盖各自局部，尚未合成为正式 L1→L2 模型。
4. **保持准入状态。** v6 是 `accepted=false`、`independent_semantic_review=false`、`runtime_admission_granted=false`；未支持条件在第二层生成前应返回带事实/陈述 ID 的 `unsupported`。当前 [A/B/C 离线预览 v5](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v5.json)在两份案例的六路查询中均未遗漏来源事实，C 包含客户端 `jti` 问题；目录只有三张开发卡片，B/C 检索条目相同，且模型/证明器调用为 0。不能把这项预览当成 RAG 质量增益或正常生成验收。

RFC 已经给出的规则由工程侧负责落实。用户只需要在项目**自行选择**的配置上决定是否改变研究范围，例如窗口大小、是否采用服务器去重、要不要把完整 DPoP 认证方案句纳入冻结来源；这些选择都必须另存为配置或新来源版本，不能伪装成 RFC 文字。
