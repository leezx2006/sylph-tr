# RFC v10 来源核对与第二层建模接线清单

日期：2026-09-24。审核对象是冻结的 [v10 六模块候选](../../artifacts/layer1-handoff-20260923/real-source-review-v10/)，限定任务为 `totp_validation_core_shared_secret` 与 `dpop_bound_resource_access`。本页是**对原文的分析者复核和实施合同**，不代替另一名审阅者的独立签署，也不把 v10 改成已准入的正确输入。两个提案的 SHA-256 分别为 TOTP `804a515d9f53ac1fd96cd62b42ef6d6c98252374963063780e124303fc7bb82f`、DPoP `f988c2517f4cfaddeb1d954bfb9a6b9fe15e00c41f0e44193eb2065195b45026`。换版后不得沿用本页裁决。

## 来源核对的实际结果

已重新执行 `python tools/evaluation/verify_rfc_v10_sources.py --output artifacts/layer1-handoff-20260923/rfc-v10-source-verification-v2.json`：RFC Editor 父文本哈希、冻结选段、提案/草稿哈希和 116 处引用均通过。116 是**引用出现次数**，不是 116 条需求，也不是语义正确率。下面的解释另对照 [RFC 6238 §3–§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-3) 与 [RFC 9449 §4.2–§4.3、§6–§7.1、§11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)。`mapped` 只表示有对应第一层事实，不能自动解释为主机已实现。

| TOTP 陈述 ID | 原文给出的限定及 v10 判断 | 对第二层的处置 |
|---|---|---|
| `r2_secret_alternatives` | §3 R2 是共享同一 K **或**知道生成共享 K 的秘密变换；v10 保留二选一。 | 本任务显式选择共享 K 分支。可信配置是外部前提，不能从 OTP 消息推导。 |
| `r5_per_prover_uniqueness` | §3 R5 的作用域是每个 prover 独有秘密，不是每会话新 K；候选表述正确。 | 配置注册拒绝两个不同 prover 共用 K；同 prover 多次生成可沿用 K。 |
| `r1_current_unix_time_requirement` | §3 R1 允许双方**知道或能推导**当前 Unix 时间；并未保证二者时钟完全一致。 | 双方时间源及偏差政策分开作为环境合同。 |
| `r3_hotp_building_block`、`totp_equation` | §3 R3、§4.2 要求 HOTP 构件且 `TOTP=HOTP(K,T)`；来源足够。 | T1 的自由函数只能作抽象；T2 必须接真正 HOTP，不能以普通 `MAC(K,T)` 代替。 |
| `integer_time_step_count` | §4.2 是 `floor((UnixTime−T0)/X)`，不是浮点四舍五入；来源足够。 | 主机实现有界整数算术，验证 `X>0`、`UnixTime>=T0`。 |
| `same_x_requirement`、`provisioned_parameters` | §3 R4 要求两端 X 相同；§4.2 说 X/T0 在配置时预设并传达双方。候选有 Prover/Verifier 两个参数事实，但**没有保证数值相等**。 | `Provision` 一次写入同一 `(K,X,T0)` 给两端；缺任一方或值不同即不进入成功规则。 |
| `time_range_after_2038` | §4.2 要求支持 2038 年后超过 32 位的 T；候选未映射为可执行范围。 | 分别测试 2038 年 Unix 时间和 `T>2^32−1`，不能混为一个边界；超出适配器上界拒绝，不能回绕。 |
| `provisioning_out_of_scope` | §4.2 明说配置流程超出 RFC 范围；`unresolved` 不代表必须让用户补写配置协议。 | 标明可信配置适配器的假设与证据，不伪造 RFC 消息轮次。 |
| `otp_retransmission_allowed`、`otp_second_acceptance_forbidden` | §5.2 允许同一步重复**提交**；首次成功后 Verifier 不得再**接受同一 OTP**。候选保留这一区别。 | 失败不写成功账本；成功匹配、查旧值、写账本、发 `Accept` 必须原子化。数字值身份与窗口淘汰另须审核，不能做永久黑名单。 |
| `validation_delay_window_recommendation`、`default_time_step_policy_statement` | §5.2 的延迟窗口是 SHOULD/建议，至多一步延迟和 30 秒是 RECOMMENDED。 | `past_steps=1`、`X=30` 是实验配置，绝不回填为所有部署的 MUST。 |

| DPoP 陈述 ID | 原文给出的限定及 v10 判断 | 对第二层的处置 |
|---|---|---|
| `source_check_1`、`source_check_2`、`source_check_3` | §4.3 要求至多一个 DPoP 头、单个良构 JWT、§4.2 的必需字段。受保护资源的 §7 同时要求实际存在 proof，所以本任务合起来是**恰好一个**。 | HTTP 解析证据和 JWT 必需字段表必须绑定本次 `req`。`iat` 字段在 nonce 时间模式下仍必需。 |
| `source_check_4`、`source_check_5` | `typ=dpop+jwt`；`alg` 必须是注册、受支持、当地策略接受的非对称签名算法，不能是 `none`/MAC。 | 由解析器和验签适配器给证据；模型不能自行宣称算法合法。 |
| `jwt_signature_key`、`source_check_7` | 用 proof 头中 `jwk` 的公钥验签，`jwk` 不能含私钥。签名成立**不等于**该公钥是授权信任根。 | `ReceivedProofKey(req,proof,key)` 是网络输入；另由已验证令牌取得 `TokenBoundKey`。 |
| `source_check_8`、`source_check_9` | `htm` 对本请求 method；`htu` 对本请求目标 URI，比较时忽略 query/fragment；进一步的 URI 规范化是 SHOULD。 | 比较策略写入配置；proof 和 HTTP 请求必须共用 `req` 标识。 |
| `source_check_10`、`source_check_11` | 只有**服务器曾提供 nonce**时才要求匹配；创建时间必须在有限窗口内，可按 `iat` 或服务器管理的 nonce 时间判定。 | `ServerNonceIssued` 必须来自服务器状态；nonce 模式不能由 proof 自报值触发。 |
| `source_check_12a`、`source_check_12b` | 受保护资源携令牌时，`ath` 是**本次令牌值**的 ASCII 字节 SHA-256 后 base64url；proof 公钥须匹配已绑定令牌的公钥。 | 令牌字节值、可信 token 验证证据和 proof 证据绑定同一 `req`；不能只比 token ID，也不能用 proof JWK 伪造令牌绑定键。 |
| `check_order_antecedent`、`resource_all_checks_required` | §4.3 的任意顺序指完整接收清单；§7.1 禁止任一必需检查失败后授权。来源明确，v10 尚无可执行合取。 | 仅一个 `Grant` 规则消费全部适用证据，不能逐项独立产生可拼接的成功事实。 |
| `resource_dpop_authorization_scheme` | §7.1 的受保护资源请求通过 `Authorization: DPoP <token>` 提交，并带 `DPoP` proof。 | 两个头、令牌与 proof 必须来自同一次请求；混合 Bearer 模式留给另一任务。 |
| `client_jti_generation_requirement` | §4.2 要求同上下文/有效期内 `jti` 再用概率可忽略，这是**客户端生成义务**。 | 主机可用新鲜符号建模抽象，报告中注明未证明 96 位随机值碰撞概率；它不推出服务器已去重。 |
| `server_jti_tracking_context` | §11.1 允许服务器按目标 URI、proof 可接受窗口存 `jti` 并拒重；不是普遍 MUST。 | 只在 D1/D2 配置共享原子账本，D0 不享有一次性保证。 |
| `client_nonce_reuse_permission`、`server_nonce_reuse_permission`、`conditional_token_replay_statement` | §11.1 允许复用**nonce**；「没有额外 token 重放风险」以前提“nonce 生存期内跟踪 `jti` 且拒绝重复”为限。v10 保留条件，但无法独立证明定性风险句。 | D2 检查前提，D3 删账本产生反例；不得把该句当成 D0 的安全定理。 |
| `server_nonce_replay_mitigation` | §11.1 的 nonce 缓解重放是定性陈述；`unmapped` 保留得当。 | 只作来源说明，若要证明需另定义攻击者能力、时间模型和具体性质。 |

### 九条关系的审核裁决

TOTP 的 `rel_totp_requires_time_step`、`rel_totp_requires_provisioned_parameters`、`rel_totp_requires_verifier_parameters`、`rel_validation_window_uses_time_step`、`rel_repeat_acceptance_follows_submission` 可作为**待审的任务依赖候选**；其中双方参数关系只有两个端点，没有表达 `X_P=X_V` 与 `T0_P=T0_V`。DPoP 的 `rel_signature_check_uses_proof_jwk`、`rel_token_binding_uses_proof_jwk`、`rel_ath_uses_submitted_token` 也只覆盖 proof/提交一端，缺可信令牌键来源与本次 token **值**；`rel_nonce_replay_claim_requires_jti_tracking` 是条件边，不能变成 D0 强制检查。

九条关系都有对应原文片段，但片段的存在并不证明每条 `depends_on` 边成立；边本身是分析者的结构解释。冻结的 v10 候选把其 `source.kind` 写为 `original_explicit`，容易让消费者误以为原文直接陈述了机器边。[v11 候选](rfc-v11-source-review-and-model-execution-20260924.md)已保留原文片段和来源陈述 ID，将这些关系的 `source.kind` 改为现有合同支持的 `model_interpretation`，并将关系审核与字段审核分开；审核未完成前，不能只凭来源位置自动放行。DPoP `proof_public_key` 虽已标 `acquisition=network`，仍在 `initial_trust` 模块；第二层投影必须显式覆写为未受信的收到值，后续结构改版应将“初始信任根”和“网络收到的校验材料”分开。

交接实现现允许 `model_interpretation` 关系引用同一文档、同一精确片段的 `original_explicit` 或 `user_supplement` 陈述，因此把关系解释类别纠正后不会从覆盖账本中消失。不同片段仍不能借用该陈述，且匹配出处不会改变关系的 `pending_review` 或签发运行准入。冻结的 v10 候选没有被原地修改。

## 第二层的具体动作与主机边界

第二层输入固定为 `source_sha256 + proposal_sha256 + 六模块 + statement/relation IDs + 任务范围 + 未解决项 + 允许的知识卡`。LoRA 模型只输出语义动作及其来源 ID，RAG 只解释算子接口；`Provision`、`ValidatedToken`、签名验真、服务器签发 nonce 和时钟值只能由主机可信适配器提供。下面的接口是**拟实施的实验合同**，不是 RFC 的新句子。

| 阶段 | 模型可提出的动作 | 主机必须产生/检查的证据 | 成功事件 |
|---|---|---|---|
| T1 共享配置与理想 OTP | `GenerateOTP(P,C)`、`SubmitOTP(P,V,C,value)`、`ValidateOTP(V,C,value)` | `Provision(P,V,C,K,X,T0)` 一致配置；每 prover 独有 K；Verifier 自己的时间步；按策略窗口逐步匹配；线性已用状态。 | 原子 `AcceptOTP(V,C,matched_step,value)`；必须有合法成功轨迹和成功后再提交被拒轨迹。 |
| T2 数值 OTP | 同 T1，不让模型选择取整/编码细节。 | `floor((now−T0)/X)`、RFC 4226 HOTP 计数器编码/截断、摘要与位数配置；数字值成功账本按首次匹配步保存至它不再能在允许窗口内匹配。 | 公开向量、2038/计数器边界、相邻与隔步数值碰撞、并发双提交都要通过；Tamarin 只对已形式化的有限场景作结论。 |
| D0 资源授权 | `ReceiveResourceRequest(req,proof,token)`、`VerifyProof(req)`、`AuthorizeResource(req)`。 | `ParsedHTTP(req,...)`、`VerifiedSignature(req,proof,key)`、`ValidatedToken(req,token,token_key,rights,expiry)`、适用的 13 项检查；若令牌使用 `cnf.jkt`，按 [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html#section-3) 计算 JWK 指纹后比较，不能靠未说明的字符串同一性。 | 唯一 `Grant(req,proof,token)`；即使 proof 通过，只要 token 或任一适用检查失败也不授权。D0 不宣称同 proof 不能重放。 |
| D1/D2 去重部署 | 与 D0 相同；模型只能选择明确已启用的部署 profile。 | 同目标 URI/有效窗口的共享原子 `Seen(context,uri,jti)`；D2 另使用服务器 nonce 时钟并保留 `iat` 字段。 | `Grant` 与查重/写账本同一次状态转移；同 nonce、新 `jti` 可成功，重复 `jti` 失败。 |
| D3/D4 负对照 | 与 D2/D1 相同动作。 | D3 移除账本，D4 两节点不共享账本。 | 必须找到预期重放轨迹，证明 D1/D2 的结论确实依赖账本前提。 |

推荐实施顺序是先冻结 **T1/D0 输入输出合同**，再接 T2/D1–D4；每一步同时验证合法成功可达与单点破坏反例，避免“全部拒绝”伪通过。第一阶段把 `Provision` 和 `ValidatedToken` 分别接到现有开发探针 [`totp_t2_acceptance.py`](../../src/sylph_tr/verification/totp_t2_acceptance.py) 与 [`dpop_resource_gate.py`](../../src/sylph_tr/verification/dpop_resource_gate.py) 的正式输入适配器；第二阶段把第二层动作编译到同一 Tamarin 事件/状态规则；第三阶段核对生成的规则与原始输入哈希、配置哈希和任务目标 ID。DPoP 开发门槛现增加 `binding_format=jwk_thumbprint_sha256`：从收到的公开 JWK 计算 RFC 7638 指纹，再与独立验证过的令牌键绑定值比较；旧 `symbolic_key_id` 路径只供符号开发案例兼容。它仍信任上游的签名验证和令牌验证结果，尚不能单独证明真实 HTTP/JWT 解析或令牌信任来源。

验收需逐项留档：TOTP 正例、失败后重试、成功后重复、参数不一致、不同 prover 同 K、当前/过去步窗口、数字碰撞、并发与 2038/64 位边界；DPoP 合法授权、13 项适用检查逐项破坏、换 token、换可信绑定键、跨 `req` 拼接、nonce 有无/过期、D0/D3/D4 重放与 D1/D2 共享状态。每条报告记录来源/提案/模型/配置哈希和证明器版本。现有探针只覆盖其中一部分，**尚未**把六模块→动作→数值/HTTP 适配→完整 Tamarin 模型接通；因此两例继续是 `incomplete`，正确输入组仍为 0。来源解释的逐字段签署与本任务充分性签署必须分别完成，不能通过修改 `reviewed` 标志或缩小核心目标替代。
