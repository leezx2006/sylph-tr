# TOTP / DPoP v9 来源核对与可执行建模方案

日期：2026-09-23。本页核对的是[冻结的 v9 第一层候选](../../artifacts/layer1-handoff-20260923/real-source-review-v9/)；建模范围固定为「已配置共享密钥的 TOTP 验证」与「使用 DPoP 绑定访问令牌的受保护资源请求」。更早版本仍保留。本文是分析者复核，不是另一名审阅者的独立签字，也不把候选改成已准入。

## 1. 来源核对结论与证据边界

[复核脚本](../../tools/evaluation/verify_rfc_v9_sources.py)从 RFC Editor 取得 [RFC 6238 原始文本](https://www.rfc-editor.org/rfc/rfc6238.txt)和 [RFC 9449 原始文本](https://www.rfc-editor.org/rfc/rfc9449.txt)，先核对全文 SHA-256 分别为 `82947ed9064450850547f55959dc79d2de775f0fa33f7b3f9622fb6c93e69a7a`、`3842c58e1f6043389416023b9bb8d765048266024982fbbd90640e05943f4e13`，再核对 v9 的输入、提案、草稿哈希、父文档字符范围、事实/陈述/关系引用片段及关系端点。[机器复核结果](../../artifacts/layer1-handoff-20260923/rfc-v9-source-verification-v1.json)：TOTP 15 个事实、14 条陈述、4 条关系和 40 处引用；DPoP 22 个事实、22 条陈述、4 条关系和 54 处引用，**94 处引用均在冻结输入的准确范围内，且在对应 RFC 全文中出现**。这证明来源绑定，不证明分析者的关系推断或字段解释正确。两份 `proposal_sha256` 分别是 `4171b98faec48779ce8894d1df26bced0b7b1a550d87db6c91d403798c05b1b5`、`6641ec29d823125046133b1ff9dc4232f3b7d2059b15e9134cacb18262f73c44`；换版后本页不得自动移用。

逐项语义复核采用四类结论：**原文足够且提案保留**、**原文足够但表示未完成**、**原文只允许条件/建议/备选**、**实验边界而非来源事实**。`unsupported` 不能笼统解释为 RFC 不明确。

| TOTP 来源陈述 | 此次核对与后续处置 |
|---|---|
| `r2_secret_alternatives` | [§3 R2](https://www.rfc-editor.org/rfc/rfc6238.html#section-3)是「共享同一秘密 **或** 知道生成共享秘密的秘密变换」。v9 文本保留 OR；扁平 key 字段仍无法表达两分支。当前任务只选择共享 K，属于显式实验范围。 |
| `r5_per_prover_uniqueness` | [§3 R5](https://www.rfc-editor.org/rfc/rfc6238.html#section-3)是**每个 prover 独有秘密**，不是每次会话换钥；提案措辞正确，状态构造尚未接到正式交接。 |
| `totp_equation`, `integer_time_step_count`, `r3_hotp_building_block` | [§3–§4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2)支持 `TOTP=HOTP(K,T)`、`T=floor((UnixTime−T0)/X)` 和 HOTP 构件；提案保留公式，但符号 `otp(K,T)` 不等同数值 HOTP。 |
| `r1_current_unix_time_requirement`, `same_x_requirement`, `provisioned_parameters` | [§3–§4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2)要求两端有时间来源、使用相同 X，并在配置时预设/传递 X 与 T0。原文足够；当前缺的是可信配置和两端时间的主机合同。 |
| `time_range_after_2038` | [§4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2)要求 T 超过 32 位时仍受支持；数值适配器使用 64 位 HOTP 计数器，须单测 2038 边界、上界和溢出拒绝。 |
| `provisioning_out_of_scope` | [§4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2)明确配置流程不在该 RFC 范围内；不能从收到 OTP 推断合法 K。可信配置必须列为外部前提。 |
| `validation_delay_window_recommendation`, `default_time_step_policy_statement` | [§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)的延迟窗口和 30 秒默认值是 SHOULD/RECOMMEND；实验采用当前及前一步、X=30、T0=0，均为**记录在任务配置里的选择**。 |
| `otp_retransmission_allowed`, `otp_second_acceptance_forbidden` | [§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)允许同一步多次提交，但首次**成功验证后**不可再接受同一 OTP。提案保留提交/接受之别；正式模型需要原子成功账本。 |

| DPoP 来源陈述 | 此次核对与后续处置 |
|---|---|
| `source_check_1`–`source_check_12b`, `jwt_signature_key` | [§4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)有 12 个编号、13 个原子条件；v9 的 13 项均有原文依据。第 1 项只说「不多于一个」；资源请求还须由 [§7](https://www.rfc-editor.org/rfc/rfc9449.html#section-7)要求至少一个。第 10 项条件是**服务器确曾提供 nonce**；第 12a/12b 项条件是**受保护资源携令牌**。本任务满足后者。 |
| `check_order_antecedent` | [§4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)中的任意顺序指向紧邻的完整检查清单；冻结输入已经含清单，不能再标为「选段缺少上文」。其 `unsupported` 是表示/执行缺口。 |
| `resource_all_checks_required`, `resource_dpop_authorization_scheme` | [§7–§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1)要求 DPoP proof 与 `Authorization: DPoP <token>` 共存、核对 proof 和令牌绑定，任一必需检查失败不授权。来源明确，但当前提案未表达同请求合取的可执行门槛。 |
| `client_jti_generation_requirement`, `server_jti_tracking_context` | [§4.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2)要求客户端在同一上下文/有效期内以可忽略碰撞概率分配 `jti`；[§11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1)允许服务器按目标 URI 在 proof 有效窗口内缓存 `jti`。客户端唯一性是必需的；服务器去重是可选部署选择。 |
| `client_nonce_reuse_permission`, `server_nonce_reuse_permission`, `conditional_token_replay_statement`, `server_nonce_replay_mitigation` | [§11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1)允许 nonce 重用；「没有额外 token 重放风险」严格以 nonce 有效期内跟踪并拒绝重复 `jti` 为条件。`server_nonce_replay_mitigation` 是定性说明，不应伪装成无条件不可重放定理。 |

**v9 关系复核**：`rel_totp_requires_time_step`、`rel_validation_window_uses_time_step`、`rel_repeat_acceptance_follows_submission` 方向可保留为候选；`rel_totp_requires_provisioned_parameters` 目前只指向 `parameters_Prover`，正式合同还须约束 Verifier 的 X/T0，不能凭这一条边宣称双方已绑定。`rel_signature_check_uses_proof_jwk` 可保留；`rel_token_binding_uses_proof_jwk` 只覆盖 proof 端，仍缺从可信发行方验证令牌绑定键的外部合同。`rel_ath_uses_submitted_token` 只覆盖提交事实，仍缺**本次请求的具体令牌值**绑定。`rel_nonce_replay_claim_requires_jti_tracking` 是条件依赖，不可转成 D0 的强制去重。8 条边仍为 `pending_independent_semantic_review`，本页的判断不能代替签字。

## 2. 第二层输入与建模合同

共同输入不是六段自由文本，而是 `source_sha256 + proposal_sha256 + fact_ids + statement_ids + relation_ids + 来源片段 + 字段状态/缺口 + task_profile`。完整六模块继续交给第二层；A/B/C 只改变 RAG 查询与卡片，不得改变来源事实。模型/LoRA 只能输出**语义动作计划**及带 ID 的缺口；RAG 卡片只解释操作接口；主机以确定性适配器实现检查、状态和 Tamarin 展开。以下状态、适配器和配置是**实验合同**，不回填为 RFC 原文陈述。

### TOTP：T1 先证明状态，T2 再接数值

`T1` 输入 `Provision(P,V,C,K,X,T0)`，只接受已选的共享 K 分支。配置适配器保证 `X>0`、同一 C 的两端 X/T0 相同，以及 `P1≠P2 ⇒ K1≠K2`；一次注册/单台验证器是有限实验假设。Prover 凭据与 Verifier 凭据分开产生，K 不从网络接收值导出。模型动作依次为 `Generate(P,C,T)`、`SendOTP(P,V,C,value)`、`ReceiveOTP(V,C,value,recv_time)`、`AcceptOTP` 或 `RejectOTP`。Verifier 从自己的时间源计算当前步，按确定顺序尝试 `{当前步, 前一步}`；它不能信任提交者提供的 T。成功时匹配、首次使用检查、消费和 `AcceptOTP` 必须发生在同一状态转移。失败不写成功账本，允许相同 OTP 再提交。现有[符号 T1 探针](../../artifacts/layer1-handoff-20260923/totp-t1-stable-prover-v3.spthy)仅使用自由构造函数；它可验证一凭据一步至多一次成功与合法路径可达，不能证明数值碰撞、实时时钟或网络猜测概率。

`T2` 由数值适配器计算 `T=floor((now−T0)/X)`、`value=HOTP(K,T,digest,digits)`，在配置中明确 digest、位数、X/T0、可接受延迟和时钟漂移。T 超过 32 位的测试不可缺；当前实现只支持 `0≤T<2^64`，超界必须拒绝而非回绕。有限位 OTP 可能在不同 T 上碰撞，所以已用状态按 `(verifier,credential,OTP 数字值)` 追踪至该值不再能在策略窗口中匹配；仅按 `(credential,T)` 消费不足以推出数字值一次性。正例应覆盖首次成功、跨步合法新值及失败后再试；反例应覆盖同值重放、并发双提交、相邻步碰撞、窗口过期、时钟回退、参数不一致和 2038 边界。已有[数值验证器](../../src/sylph_tr/verification/totp_t2_acceptance.py)是单进程开发实现；还需把它的配置/账本条件和生成的语义动作/Tamarin 事件绑定，不能把 Python 测试当成形式化证明。

**T2 三步形式化开发探针已完成，但只覆盖固定数值场景。** [v3 证明报告](../../artifacts/layer1-handoff-20260923/totp-t2-formal-projection-v3.json)把上述数值验证器的 `past_steps=1`、当前步优先匹配和按**首次成功所匹配的步**清理账本投影为一个线性 Tamarin 状态。标准 HOTP 值、三步全相同值，以及第 0/2 步相同而第 1 步不同的碰撞，分别得到 7 条已验证引理；移除已用值检查后，真实证明器找到同接收步重复接受轨迹。性质是「第一次匹配的步仍在当前窗口内时，同一数字不得再次接受」，而不是跨所有时间永久禁用该数字。第三种碰撞中，验证码可在相邻两次接收里接受：先在第 1 步匹配旧的第 0 步，再在第 2 步匹配新的第 2 步；这与[开发数值验证器](../../src/sylph_tr/verification/totp_t2_acceptance.py)一致。[v1](../../artifacts/layer1-handoff-20260923/totp-t2-formal-projection-v1.json)过度永久禁用数字，[v2](../../artifacts/layer1-handoff-20260923/totp-t2-formal-projection-v2.json)过度禁止相邻接收，均保留为已取代的开发记录，不作 T2 对齐证据。v3 也尚未连接生成的语义动作，不覆盖其他碰撞形态、无限时间、HOTP 安全性或独立来源审核；不改变任务准入状态。

[RFC 6238 §5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)明确禁止成功验证后的同一 OTP 再次接受，但围绕同一时间步窗口叙述；它没有为不同时间步恰好产生相同数字时的身份与账本保留期给出可直接执行的规则。因此“匹配步退出窗口后允许该数字再次接受”是**本实验的明确策略选择**，不是已核准的 RFC 唯一解释。正式正确输入审核须单独决定碰撞值应按数字永久禁用、按生成步区分，还是采用限定保留期；否则只能把这一点留为建模未知，不能用 v3 证明替代来源解释。

### DPoP：D0 基线与 D1–D4 分开的重放变体

每次接收分配 `request_id`，封装原始 HTTP 请求、DPoP proof 与**本次提交的 token 值**。可信令牌适配器须给出 `ValidatedToken(request_id,token,bound_key,issuer,audience,scope,expiry)`；JWT/HTTP 解析器给出与同一 `request_id` 绑定的签名输入、header、claims、方法和规范化目标 URI。来自 proof `jwk` 的公钥只用于验签和与可信令牌键比较，不能被当成令牌信任来源。`iat` 始终是必需 claim；若部署以服务器 nonce 判断时效，也不能删除 `iat`。`htu` 比较排除 query/fragment；RFC 推荐的 URI 规范化作为可配置 SHOULD，不升格成无条件 MUST。Nonce 适用性由服务器先前签发记录决定，不能由 proof 是否带 nonce 决定。

`D0` 的唯一 `Grant(request_id,proof_id,token_id)` 规则需要：合法且有且仅有一个 DPoP 头、单个良构 JWT、按上下文具备必需字段、`typ/alg/jwk/签名/htm/htu/时效` 检查通过；若服务器给过 nonce，额外要求其存在且匹配；`ath=base64url(SHA256(ASCII(本次 token 值)))`；proof 公钥等于可信验证过的令牌绑定键；令牌的有效期、目标资源和授权范围也由可信适配器判定。全部证据必须带**相同 request_id**，检查顺序可变。D0 没有服务器 `jti` 去重，不宣称 proof 一次性；同 proof 在有效窗口再次使用应允许构造对照轨迹。[§4.2、§4.3、§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1)

在 `D1` 中，成功授权与 `Seen(server_context,target_uri,jti)` 的检查/写入是原子的，账本覆盖 proof 接受窗口。`D2` 再允许同一有效 nonce 被不同 proof 复用，但在 nonce 生存期持续拒绝重复 `jti`；只有这一变体可评估 RFC 的条件性「无额外 token 重放风险」。`D3` 移除去重，要求同 proof 重放反例可达。`D4` 用两个不共享 `Seen` 的节点，要求跨节点双授权反例可达；因此 D1/D2 的结论明确依赖共享且原子的状态。[§11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1) 还要求 proof 接受时间有限。模型不声称覆盖 HTTP body、query 完整性、令牌签发、混合 Bearer 降级或恶意客户端已持有私钥后的行为。

现有[DPoP 修复草图](../../knowledge_base/verified_sketches-v2/families/oauth-dpop-resource-access/correct/model.spthy)把 nonce 设为必需且单次消费，并抽象了令牌签发；其[边界声明](../../knowledge_base/verified_sketches-v2/families/oauth-dpop-resource-access/literature-mapping.json)也明确不声称完整 RFC 9449 一致性。它不能作为 D0–D4 的正确标签或证明结果直接复用；新模型必须另行建档并跑对应正反例。

**DPoP 开发实现进度。** [资源端接受门槛](../../src/sylph_tr/verification/dpop_resource_gate.py)把同请求的 HTTP/JWT 解析结果、与受检 claims 绑定的验签结果、独立可信令牌证据、`ath`、键绑定、条件 nonce、有效期/范围/受众及可选 `jti` 账本合取；D0 无服务器去重，D1 用单实例原子账本，D2 允许同 nonce 不同 `jti`，D3 不去重，D4 用两个独立实例表示不共享状态。`iat` claim 始终必需；D0/D1/D4 默认用其时间，D2/D3 以**服务器记录的 nonce 签发时间和有效期**判定新鲜度，也可为其他变体显式选择 nonce 时间。这是 [RFC §4.3 第 11 项](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)允许的两种时间依据，不把客户端时钟一致性强加到 nonce 模式。该门槛接收**可信适配器输出**，尚未实现真实 HTTP/JWT 解析、签名验证或令牌可信验证，不能由模型伪造其 `SignatureEvidence`/`TrustedToken`。对应[v2 有界 Tamarin 重放投影](../../artifacts/layer1-handoff-20260923/dpop-resource-replay-projection-v2.json)只把已通过门槛的请求抽象为 `Grant` 前提，五个变体共 12 条状态引理已验证；移除 D1 去重后的负控找到重放轨迹。[v1 报告](../../artifacts/layer1-handoff-20260923/dpop-resource-replay-projection-v1.json)保留为旧时间策略的开发记录。Tamarin **没有**证明 13 项接收检查，也没有证明 nonce 时间、共享分布式原子状态或完整 RFC 9449 一致性。两部分尚未与第二层生成的语义动作及正式编译器相连，不改变 v9 来源与任务准入状态。

## 3. 准入与验收顺序

1. **来源审核**：按上表逐字段复核主体、对象、条件、量词和 MUST/SHOULD/MAY；将 `check_order_antecedent` 等「来源已明确但表示未完成」从 `source_context_missing` 中分开。v9 的 8 条关系逐条给出接受/修正/拒绝，修改时产生新候选和新哈希，不原地改 v9。
2. **任务充分性审核**：分别审 T1、T2、D0–D4 的外部前提、可信边界和抽象局限；T1 可作为状态抽象任务，但不能据此发给完整 TOTP 数值建模的正确输入标签。D0 不得偷偷借用 D1 的去重。
3. **主机门槛**：TOTP 检查 K/X/T0 与状态原子性，DPoP 检查 13 项适用门槛、同请求证据、可信令牌绑定、条件 nonce 与可选 `Seen`；每个缺口返回原文陈述 ID/事实 ID 和缺失操作，而不是让 RAG 补写 RFC。
4. **实测**：先证合法成功路径可达，再逐一翻转 TOTP 窗口/密钥/重复使用与 DPoP 13 项条件、令牌值/绑定键/nonce/时效；跑 D0 重放对照、D1/D2 去重、D3/D4 反例。每项结论绑定候选哈希、模型哈希、配置、工具版本和证明器结果。
5. **放行**：仅在另一名审阅者独立签署来源解释和任务充分性、主机实现及正反例通过后，才构造正式 `audit.task_scope` 并进入真实正确输入评测。当前[任务清单](../../artifacts/layer1-handoff-20260923/rfc-task-readiness-v2.json)仍为 `incomplete`，`runtime_admission_granted=false`；来源字节复核本身不改变此状态。

## 4. v9 逐条来源解释记录（分析者复核）

本节对照 [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html) 与 [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) 正文，以及上述 94 处已经机械绑定的引文。表中的「保留」只表示所述逻辑方向有来源依据；**不**改变提案中的 `mapped` / `unsupported` / `unresolved`，也不签发独立语义审核。所有条目绑定本页开头的 v9 提案哈希。发现字段需要改写时，产出 v10 候选及新哈希，保持 v9 冻结。

| TOTP 陈述 ID | 来源解释与候选处置 |
|---|---|
| `r2_secret_alternatives` | §3 R2 是共享 K **或**掌握秘密变换；文本保留 OR，单个扁平 `shared_secret_requirement` 不能表达分支。建模范围选择共享 K，不能把另一分支判为来源错误。 |
| `r5_per_prover_uniqueness` | §3 R5 以 prover 为唯一性作用域；不能改写成每次运行换 K。需在可信配置中约束不同 prover 的 K。 |
| `totp_equation` | §4.2 的 `TOTP=HOTP(K,T)` 明确；T1 的自由构造函数只能标「符号抽象」，T2 才能声称数值 HOTP。 |
| `integer_time_step_count` | §4.2 使用向下取整的 `(UnixTime−T0)/X`；来源充分，当前问题是整数时间运算的表示及执行。 |
| `time_range_after_2038` | §4.2 要求 2038 年后 T 超过 32 位时仍受支持；目前没有对应事实，属于提取/表示缺口，T2 的 64 位选择还须处理上界。 |
| `provisioned_parameters` | §4.2 要求 X/T0 预设并传达双方；`parameters_Prover` 和 `parameters_Verifier` 均须消费，单侧参数关系不足以证明一致。 |
| `provisioning_out_of_scope` | §4.2 把配置流程排除在规范范围外；可以作为任务边界陈述，不能由 OTP 报文推断已经安全配置。 |
| `otp_retransmission_allowed` | §5.2 允许同一步内重复**提交**，不表示服务器可以重复接受。 |
| `otp_second_acceptance_forbidden` | §5.2 的禁止从第一次**成功验证**后开始，对象是同一 OTP 的第二次接受；不能扩张为永久拒绝所有未来 OTP。 |
| `same_x_requirement` | §3 R4 要求两端 X 相同；来源明确，但当前没有配置一致性检查。 |
| `r1_current_unix_time_requirement` | §3 R1 允许「知道**或能推导**」当前 Unix 时间；两端各需时间来源，不能用请求中的 T 冒充验证方时间。 |
| `r3_hotp_building_block` | §3 R3 要求 HOTP 构件；自由函数及字符串相等不能替代 HOTP 运算。 |
| `validation_delay_window_recommendation` | §5.2 的窗口是 SHOULD，最多一步网络延迟是 RECOMMEND；`{当前,前一步}` 只作为本实验配置。 |
| `default_time_step_policy_statement` | §5.2 的 30 秒是默认值建议；本实验 X=30、T0=0 不回填成所有部署的 MUST。 |

DPoP 的检查编号对齐 [§4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)：第 6 项在候选中叫 `jwt_signature_key`，第 12 项拆成 12a/12b，因此是 13 个原子接收条件。下表中的「本次」要求所有证据共享同一个 `request_id`；这是一种防拼接的模型/主机约束，不是 RFC 使用的变量名。

| DPoP 陈述 ID | 来源解释与候选处置 |
|---|---|
| `source_check_1` | 至多一个 DPoP 头；[§7](https://www.rfc-editor.org/rfc/rfc9449.html#section-7) 对本资源路径另要求至少一个，合取后才是恰好一个。 |
| `source_check_2` | DPoP 头值是单个、良构 JWT；解析成功须绑定本次请求。 |
| `source_check_3` | 按 [§4.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2) 检查必需字段；资源路径的 `ath` 必需，曾发 nonce 时该 claim 也必需，`iat` 始终必需。 |
| `source_check_4` | `typ=dpop+jwt`；检查对象为本次 proof 的 JOSE 头。 |
| `source_check_5` | `alg` 为已注册、受支持且本地允许的非对称签名算法，不能是 `none`/对称算法。 |
| `jwt_signature_key` | 签名用 proof 的 `jwk` 公钥验证；这只证明对应签名，不令该 JWK 成为初始可信键。 |
| `source_check_7` | `jwk` 不含私钥；不能把私钥从收到的 JWK 导入主机签名环境。 |
| `source_check_8` | `htm` 等于本次 HTTP 请求方法。 |
| `source_check_9` | `htu` 与本次目标 URI 比较，忽略 query/fragment；额外规范化是 SHOULD 策略。 |
| `source_check_10` | 只有服务器曾提供 nonce 才要求本次 proof 的 nonce 匹配；不能因 proof 自报 nonce 就认为服务器曾签发。 |
| `source_check_11` | 创建时间在有限接受窗口内，可由 `iat` 或服务器管理的 nonce 时间确定；这不取消 `iat` 字段的存在要求。 |
| `source_check_12a` | 资源路径中 `ath` 是本次提交 token **值**的 ASCII 字节经 SHA-256 后 base64url 编码；不能只按 token 类型或 ID 比较。 |
| `source_check_12b` | proof 公钥要与可信令牌绑定键匹配；令牌绑定键可由已验证 JWT 或受信的 introspection 得到，不能取自 proof 自报值。[§6](https://www.rfc-editor.org/rfc/rfc9449.html#section-6) |
| `check_order_antecedent` | §4.3 的「任意顺序」直接指前述完整清单；不是原文缺上文。未完成的是清单合取的结构化表示。 |
| `resource_all_checks_required` | [§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1)禁止任一必需检查失败时授权；提案还没有可执行 `Grant` 事实和唯一授权规则。 |
| `client_jti_generation_requirement` | [§4.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2)要求客户端在相同上下文/有效期内以可忽略碰撞概率赋值 `jti`；它不蕴含服务器已启用去重。 |
| `resource_dpop_authorization_scheme` | [§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1)要求资源请求以 `Authorization: DPoP <token>` 提交；须与 DPoP proof 同请求绑定。 |
| `server_jti_tracking_context` | [§11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1)允许服务器按目标 URI、在 proof 接受窗口内保存 `jti` 并拒绝重复；这是可选部署路径。 |
| `client_nonce_reuse_permission`、`server_nonce_reuse_permission` | §11.1 允许两侧复用**同一 nonce**；不允许由此推断 proof 可以重复接受。 |
| `conditional_token_replay_statement` | §11.1 的「没有额外 token 重放风险」严格依赖 nonce 生存期内跟踪并拒绝重复 `jti`；它是条件性陈述，不能直接成为 D0 安全性质。 |
| `server_nonce_replay_mitigation` | §11.1 只是服务器 nonce 有助降低重放机会的定性论述；当前无事实映射，可保留为非证明性来源备注。 |

### 8 条关系的逐项判读

| 关系 ID | 判读与改写动作 |
|---|---|
| `rel_totp_requires_time_step` | 方向有 §4.2 直接依据；保留候选，审核 `T` 的整数时间定义是否完整。 |
| `rel_totp_requires_provisioned_parameters` | §4.2 支持依赖 X/T0，但终点只指向 `parameters_Prover`；下一版应同时连接 Verifier 参数及双方一致性，不能直接放行。 |
| `rel_validation_window_uses_time_step` | §5.2 将接收时刻、过去时刻和步长联系起来；保留候选，但窗口大小是策略。 |
| `rel_repeat_acceptance_follows_submission` | 提交与接受要区分；关系方向可保留，判定条件必须包含「首次成功后」。 |
| `rel_signature_check_uses_proof_jwk` | §4.3 第 6 项直接支持；该键来自 proof，标为待验证输入而非初始信任根。 |
| `rel_token_binding_uses_proof_jwk` | §4.3 第 12b 项支持 proof 端，但关系缺少可信令牌绑定键的另一端；下一版补对应证据依赖。 |
| `rel_ath_uses_submitted_token` | §4.3 第 12a 项及 §7.1 支持，终点目前只表示提交方案；下一版需显式绑定**本次请求的 token 值**。 |
| `rel_nonce_replay_claim_requires_jti_tracking` | §11.1 明确是条件依赖；保留为条件边，禁止把它解释成所有服务器都必须去重。 |

`ProofPublicKey` 放在候选的 `initial_trust` 模块会诱发错误推理：它是 proof 的公开 `jwk`，不是预先信任的授权键。第二层投影须为该事实加 `origin=untrusted_proof_header`，而可信令牌绑定键另由 `ValidatedToken` 提供；正式修正需产生新候选，不在 v9 原地补字。8 条关系至此仍为 `pending_independent_semantic_review`。

## 5. 可直接实现的主机合同与证明义务

以下接口是**拟实现的实验模型**，不属于来源提取。第一层的六模块、上述哈希与目标 ID 原样交给第二层；模型可以提出语义动作，不能制造 `ValidatedToken`、`ServerNonceIssued`、`Provision` 等可信证据。缺一个目标就返回绑定来源 ID 的缺口。

| 任务 | 可信输入和状态 | 唯一成功转移及禁止情形 |
|---|---|---|
| T1 | `Provision(P,V,C,K,X,T0)`；分开的 `CredentialP`/`CredentialV`；验证方自己的 `CurrentStep(V,t)`；线性 `Unused(V,C,t)`。一次注册权、`P1≠P2 ⇒ K1≠K2` 是配置合同。 | `ReceiveOTP(V,C,value)` + `t` 在配置窗口 + `value=otp(K,t)` + `Unused(V,C,t)` 一起触发 `AcceptOTP(V,C,t,value)` 并消费 `Unused`；失败和重复提交不消费。T1 的 `otp` 是符号函数。 |
| T2 | T1 的凭据，另有 `UnixTimeP`、`UnixTimeV`、`X>0`、`T0`、HOTP 的 digest/位数、允许过去步数、原子数值账本。 | 主机从 Verifier 时间算 `t=floor((nowV−T0)/X)`，按固定顺序匹配配置窗口；同一数字在仍可能匹配时，成功检查、账本写入和 `AcceptOTP` 必须不可分割。拒绝负时间和 `t≥2^64`，分别测试 2038 年 Unix 时间边界与 `t>2^32−1`；二者不是同一个数值边界。账本过期依赖实际窗口和时钟单调合同。 |
| D0 | `Receive(req,method,uri,proof,token)`；同 `req` 的 HTTP/JWS/JWT 解析证据；`ValidatedToken(req,token,bound_key,issuer,audience,scope,expiry)`；服务器 nonce 签发状态。 | 唯一 `Grant(req,proof,token)` 转移合取 §4.3 的 13 个适用条件、§7.1 的双头/令牌授权、`ath` 的**token 字节值**和可信键绑定。`Check10` 由服务器签发状态触发；没有全局 `Seen`。即使 proof 验签成功，只要 token 不可信或任何条件失败都不能 `Grant`。 |
| D1 | D0 + 目标 URI/接受窗口内的共享原子 `Seen(context,uri,jti)`。 | `Grant` 与 `Seen` 检查/写入为同一转移；同 URI、同有效窗口的重复 `jti` 不再授权。 |
| D2 | D1 + 有效服务器 nonce，可由不同 proof 复用；`Seen` 保留到 nonce 生存期结束。 | 同 nonce、新 `jti` 的合法请求可达；同 nonce、重复 `jti` 被拒。这里只验证所建条件下的重放性质，不把 RFC 的定性句升级为无条件定理。 |
| D3/D4 | D3 复用 nonce 但不存 `Seen`；D4 两节点各自持有独立 `Seen`。 | D3 必须存在同 proof 两次 `Grant` 的轨迹；D4 必须存在跨节点重复授权轨迹。这是 D1/D2 共享状态前提的反例对照。 |

形式化验收至少输出四类互不替代的证据：① 每个正向模型有一次合法成功可达；② T1 成功后同符号 OTP 在建模步内不能再次接受，T2 同一数字在**首次匹配的时间步仍可落入验证窗口时**不能再次接受，并单独检查数字碰撞和账本清除边界；③ D0/D3/D4 预期重放轨迹可达，D1/D2 在**明确的有效期、URI、共享原子状态**下重复授权不可达；④ 逐项移除 DPoP 必需检查、替换 token/绑定键、拼接不同 `req` 证据后，错误授权应在突变模型中可达而在完整模型中不可达。每项报告需绑定 `source_sha256`、`proposal_sha256`、模型和配置哈希、工具版本及判定范围。当前 T1 有符号探针，T2 有单进程数值探针和三步有限形式投影，DPoP 有开发接受门槛与有界重放状态投影；**13 项检查尚未与 Tamarin 的 `Grant` 转移组合证明**，这些实验也未打通真实第二层动作/编译链，故本页没有签发模型正确或真实评测准入结论。
