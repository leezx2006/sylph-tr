# TOTP / DPoP：逐项来源复核与建模合同 v6

日期：2026-09-23。本文是对 [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html) 和 [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) 正文的**分析者复核**，并给出两个限定任务的可实现合同。逐项原文、父文档字符范围、陈述 ID、事实 ID 和候选哈希见[任务清单 v1](../../artifacts/layer1-handoff-20260923/rfc-task-readiness-v1.json)。核对结果不修改 [v8 第一层候选](../../artifacts/layer1-handoff-20260923/real-source-review-v8/)的 `unsupported` / `unresolved`、审核签字或准入状态；本人与此前候选属于同一分析链，不能充当独立审阅者。

后续[来源候选 v9](rfc-source-bound-candidates-v9-20260923.md)已将本页建议的部分跨模块依赖写入版本化 `relations`；它仍待独立审核，不能倒推本页所绑定的 v8 候选已有这些关系。

本文采用 `totp_validation_core_shared_secret`：只建**已配置共享 K** 的 TOTP 验证，不声称覆盖 R2 的秘密变换分支、密钥配置协议、漂移重新同步或 RFC 全文；以及 `dpop_bound_resource_access`：只建持 DPoP 绑定访问令牌的资源请求，不声称覆盖令牌签发、混合 Bearer 部署或 HTTP body 完整性。来源是否明确、候选是否表达、主机是否实现是三项不同结论。

复核对象固定为以下 v8 哈希；来源或提案变更后本页结论须重新核对，不能自动移用：

| 案例 | `source_sha256` | `proposal_sha256` | `draft_sha256` |
|---|---|---|---|
| RFC 6238 | `fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b` | `19b4e800fd1348470401ad1874b730f6ef358f9fbc8e1e3796d00233658fb415` | `e884a142f4293e655d03353b4559cab695a25f1a42c78577391234ec17aa941b` |
| RFC 9449 | `a714302c737c9c227574404d732fd226849995750ec36c8a07ef2cd1c2edcfae` | `668c9882c7cb8f4ccac4d66fca5d7e43f8d818f9d043d291000e424dc946bf0b` | `c314125614f5f5006a915ab97de65eb6f3252a18f602ef1ac368f831bec360f8` |

## 1. 逐项来源结论

### TOTP：11 项核心义务及默认值

| 清单义务 / 陈述 | RFC 原文允许的约束 | 提案与模型处置 |
|---|---|---|
| `secret_alternatives` / `r2_secret_alternatives` | [§3 R2](https://www.rfc-editor.org/rfc/rfc6238.html#section-3)要求双方**共享同一秘密，或**掌握产生共享秘密的秘密变换。两分支是备选，不应被同时断言为既有事实。 | v8 陈述为 `unresolved`；本任务显式选择共享 K 分支，变换分支标为范围外。`Provisioned(P,V,C,K)` 是可信配置输入，不能由收到 OTP 推导。 |
| `current_unix_time` / `r1_current_unix_time_requirement` | [§3 R1](https://www.rfc-editor.org/rfc/rfc6238.html#section-3)要求 prover 和 verifier **知道或能推导**当前 Unix 时间；精度影响同步频率，但本句没有固定同步周期。 | v8 为 `unsupported`；模型分别接收两方时间源。T1 仅抽象步，T2 才接整数时间。时钟来源和最大漂移是外部合同。 |
| `hotp_building_block` / `r3_hotp_building_block` 与 `otp_formula` / `totp_equation` | [§3 R3、§4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2)要求以 HOTP 为构件，`TOTP=HOTP(K,T)`。 | R3 在 v8 仍 `unsupported`；T1 的自由函数 `otp(K,T)` 仅供状态证明，不代表 HOTP。T2 数值适配器必须另行通过公开向量及边界测试。 |
| `same_x` / `same_x_requirement` | [§3 R4](https://www.rfc-editor.org/rfc/rfc6238.html#section-3)要求两方使用相同 X。 | v8 为 `unsupported`；在配置边界固定 `X_P=X_V>0`。不能让模型为验证方临时猜 X。 |
| `per_prover_unique_secret` / `r5_per_prover_uniqueness` | [§3 R5](https://www.rfc-editor.org/rfc/rfc6238.html#section-3)要求**每个 prover 有唯一秘密**，没有要求每个会话换钥。 | v8 为 `unsupported`；注册状态约束 `P1≠P2 ⇒ K1≠K2`，同一 P 可以多次登录。每 P 一次注册权只是为有限模型固定配置的实验假设。 |
| `time_formula` / `integer_time_step_count` 与 `provisioned_parameters` | [§4.1–§4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2)给出 `T=floor((UnixTime−T0)/X)`；X、T0 在配置时预设并告知双方；实现须在 2038 年后支持大于 32 位的 T。 | 公式在 v8 为 `unsupported`，参数陈述为 `mapped`。T2 使用无界整数或足够宽整数，并拒绝 `X≤0`；`X=30,T0=0` 是实验配置，非普遍 MUST。 |
| `validation_delay_window` / `validation_delay_window_recommendation` | [§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)建议设可接受传输延迟窗口、比较当前与窗口内过去时刻，并推荐网络延迟最多一步；更宽窗口扩大攻击窗口。 | v8 为 `unsupported`；本实验选 `{当前步, 前一步}`，标为策略参数。不能把这个窗口写成所有部署的 MUST。 |
| `otp_submission` / `otp_retransmission_allowed` | [§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)允许 prover 在同一步重复发送同一 OTP。 | v8 为 `mapped`；发送尝试和成功接受分别建事件，重复发送不自动等于重复成功。 |
| `successful_otp_single_use` / `otp_second_acceptance_forbidden` | [§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)禁止第一次**成功验证后**再次接受同一 OTP。并非成功一次后拒绝所有后续 OTP。 | v8 为 `mapped`；T1 按凭据+步原子消费，T2 另处理有限位数值碰撞和重叠窗口。失败不消耗是模型的状态语义选择，应在审核记录中标出。 |
| `default_time_step` / `default_time_step_policy_statement` | [§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)推荐 30 秒默认值；[§4.1](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.1)还说明 X、T0 是系统参数。 | v8 `mapped`，只列为建议。当前实验固定 X=30、T0=0，必须记录为配置，不进入普遍安全定理前提之外的“来源事实”。 |

当前候选没有显式 `relations`。建议的新候选关系必须分别保存来源与强度：`R1 → 时间值可得`、`R2 的 shared-K 分支 → 两方凭据`、`R4 + provisioning → 相同 X`、`T=floor(...) → HOTP(K,T)`、`窗口 + 匹配 + 首次成功 → AcceptOTP`。最后一条是跨 §4.2/§5.2 的**模型合取规则**，不可伪装成单句原文。R6/R7、§5.1 的密钥产生/存储建议以及 §6 漂移重同步未纳入本限定任务；若目标扩展须补来源与模型范围。

### DPoP：共同路径 16 项义务

以下 `receiver_check_1`–`receiver_check_12b` 是 [§4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3) 的 12 个编号、13 个原子条件。它们在候选中逐项有陈述和事实，`mapped` 仅表示文本已关联，不表示通过了检查；第 10、12a、12b 项仍 `unsupported`。

| 清单义务 | 核对结论与建模边界 |
|---|---|
| `receiver_check_1`, `receiver_check_2`, `receiver_check_3` | 同一请求至多一个 DPoP 头、头值是单个良构 JWT、含 [§4.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2) 必需 claims。第 1 项自身不要求“至少一个”；**本资源访问任务**由[§7/§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1)另行要求 proof，合起来才恰好一个。 |
| `receiver_check_4`, `receiver_check_5`, `receiver_check_6`, `receiver_check_7` | `typ=dpop+jwt`；`alg` 为受支持且本地允许的已注册非对称算法；JWT 签名由头部 `jwk` 公钥验证；JWK 不含私钥。第 6 项只证持有相应私钥，不能单独证明令牌授权。 |
| `receiver_check_8`, `receiver_check_9` | `htm` 等于**本次请求**方法；`htu` 等于**本次请求**目标 URI，比较时忽略 query/fragment。[§4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)的 URI 规范化是 SHOULD，不能升为无条件 MUST。 |
| `receiver_check_10` | 服务器曾给客户端 nonce 时，proof 的 nonce 必须匹配。没有发 nonce 的 D0 分支不生成虚构的 nonce 前提；发了 nonce 却缺失或不匹配则拒绝。`_10` 在 v8 `unsupported`。 |
| `receiver_check_11` | 创建时间在可接受窗口内；可用 `iat` 或服务器管理的 nonce 时间判断。[§4.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2)仍要求 JWT 含 `iat` claim，不能把“通过 nonce 判断时效”误写为 `iat` 可不存在。[§11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1)要求接受时间有限。 |
| `receiver_check_12a`, `_12b` | 在资源端携令牌时，`ath` 等于**本次提交的访问令牌值**的 SHA-256/base64url 结果，且 proof 公钥与**可信验证过的令牌绑定键**相同。两项在本任务均必需，v8 均 `unsupported`；不能由请求自报键替代令牌验证。 |
| `honest_client_jti_generation` | [§4.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2)要求同一上下文及有效窗口内分配重复概率可忽略的 `jti`。符号新鲜值是更强的实验抽象，不是概率证明，也不意味着服务器已去重。v8 `unsupported`。 |
| `dpop_bound_token_authorization_scheme` | [§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1)规定绑定令牌通过 `Authorization: DPoP <token>` 送出，同时 proof 在 DPoP 头。v8 `unsupported`；解析与绑定同一请求由主机适配器承担。 |
| `all_applicable_checks_conjoined` | [§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1)禁止任一必需检查失败仍授予访问。检查顺序可变，`Grant` 的前提合取不可变。v8 `unsupported`，且当前无跨模块关系。 |

[§11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1)还明确区分：服务器**可**按目标 URI 在 proof 接受窗口内保存 `jti` 以拒绝重复；客户端和服务器**可以**多次使用同一 nonce；“没有额外 token 重放风险”仅在 nonce 生存期内跟踪并拒绝重复 `jti` 的前提下成立。清单的 `server_jti_tracking`、`client_nonce_reuse`、`server_nonce_reuse` 已映射，`conditional_token_replay` 未解决，`server_nonce_replay_mitigation` 未映射。D0 不启用去重且不宣称一次性；D1–D4 是分开的部署对照。混合 Bearer/DPoP 降级见[§7.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.2)，本任务不对此给出结论。

### 未知字段的处置建议

这是对[任务清单](../../artifacts/layer1-handoff-20260923/rfc-task-readiness-v1.json)中“字段范围待审”的**逐组分析者判断**，不是直接修改 v8 JSON。它把“原文没有说”“其他句子能约束”“当前表示不足”和“实验选择”分开，供独立审核后生成新候选。

| 对应义务 / 未知字段 | 建议处置 |
|---|---|
| TOTP `secret_alternatives` 的 `key_kind/knowers/owners/paired_with/trust_basis/uses` | 原文只给共享或秘密变换的备选关系；这组扁平 key 字段不能忠实表达 `OR`。先增加备选关系类型；本任务在外部范围选择共享 K。配置的信任来源另列，不从 R2 推出。 |
| `same_x` 的 `exceptions/when`；`per_prover_unique_secret` 的 `exceptions/peer/when` | R4/R5 是无条件的算法要求，但没有逐次会话更新语义。把“同一配置下双方相同 X”“每 prover 一份不同 K”关联到外部配置；未写出的例外保持未述，不填“无例外”的来源字段。 |
| `time_formula`、`otp_formula`、`hotp_building_block` 的 `actor/binds/key/scope` | 公式和构件可直接核对，谁在何时计算需要结合 R1、配置及验证流程。新增跨陈述关系；主机负责把 Prover 生成、Verifier 验证分别接到同一 `K,T`。不能把 T1 自由函数记成 HOTP 数值实现。 |
| `successful_otp_single_use` 的 `on_failure/on_success/scope`；`otp_submission` 的 `checks/on_failure/on_success/scope` | §5.2 约束成功后的第二次**接受**，允许同一步多次**提交**，没有规定失败时的具体状态转移。`on_failure` 用“不写成功账本”作模型选择；成功消费按凭据与有效数字范围实现。提交事实自身不应被提升为接受规则。 |
| `current_unix_time` 的 `exceptions`；`validation_delay_window` 的 `exceptions/peer` | R1 未列例外；窗口是验证系统的 SHOULD 策略，`peer` 可据原文判为验证方，但窗口大小仍由本实验配置。不能把例外空白解释为新增免责分支。 |
| DPoP 13 个 `receiver_check_*` 的 `scope/on_success/on_failure`，及 `all_applicable_checks_conjoined` 重复引用的同一字段 | [§4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)把每项限定为接收方对**当前 proof/请求**的检查；[§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1)才给出“全部成功方可 Grant”。逐项布尔证据和同请求三元组是主机合同；单独一项成功不是授权，单项失败阻止合取。用来源支持的跨陈述关系表达，不必在每个事实里臆造独立 `on_success=Grant`。 |
| DPoP `honest_client_jti_generation`、`dpop_bound_token_authorization_scheme` 的 `peer/exceptions` | 前者由客户端在同一上下文与有效期生成，不能填服务器去重；后者为资源请求中客户端提交、资源服务器接收的路径。两项的例外不在所选段落，保持未述；混合 Bearer 场景另行建任务。 |

因此，当前 10 项 TOTP 与 16 项 DPoP“含未知字段的义务”并不等于 26 条 RFC 空白。真正需要补的是：备选关系、跨陈述合取、任务范围的外部前提、以及主机无法表达的运算/状态；字段结论经过独立审核后才能落入下一候选。

## 2. 六模块到第二层的具体交接

第一层六模块为 `participants`、`cryptography`、`initial_trust`、`interaction`、`state_and_threat`、`goals`。当前两个 v8 候选的 `state_and_threat` 均为空，`relations` 也均为空；这意味着不能仅凭“查询投影无遗漏”认定足以生成状态模型。下一来源候选要保存**原文支持的事实与跨模块关系**；实验策略、外部可信边界和模型状态另外放在任务范围/主机合同，不能回填为 RFC 明示事实。

| 任务 | 第一层输入的确定内容 | 第二层应提出的语义动作 | 主机必须确定性处理 |
|---|---|---|---|
| TOTP | Prover/Verifier、R1–R5、X/T0 与公式、OTP 发送和重复接受规则、各事实来源 | 选择已授权的共享 K 分支，安排计算/发送/验证/成功消费；如缺时间源或配置证据则返回带事实 ID 的缺口 | 时间与 HOTP 适配器、凭据归属、X 一致性、窗口、一次性账本、状态原子性、类型和变量作用域 |
| DPoP | Client/ResourceServer、proof 字段、13 项接收检查、令牌提交、§7.1 合取、§11.1 条件陈述 | 安排 proof 生成、同请求的 proof/令牌验证、D0 或经审核选择的去重变体；缺可信令牌证据时停止 | HTTP/JWS/JWT 解析、`ath`/JWK thumbprint、同请求 ID、每项检查适用条件、`Grant` 合取及可选原子去重状态 |

RAG 只可补**操作知识**：例如 HOTP 数值接口、线性资源一次性消费、JWS 验签、`ath`/键绑定的检查接口。每张卡带适用条件、禁用条件、输入输出、来源和审核版本。RAG 不能给 RFC 补一句不存在的规定，不能将 D1 的去重复制到 D0，也不能把 T1 的自由函数伪装成数值 HOTP。LoRA 输出语义动作计划及显式缺口；λ-DSL 可作为有类型的结构/组合视图，但编译后的主机约束仍是最终接口。

## 3. 可实现的状态与验收规则

**T1（符号抽象）：** 外部 `Provision(P,V,C,K,X,T0)` 只在共享 K 分支产生 `CredentialP(P,C,K)` 与 `CredentialV(V,P,C,K,X,T0)`；不同 P 的 K 必须不同。验证方从自己的抽象当前步选择 `{current, previous}`，不得从网络输入取得被信任的步。`AcceptT1` 同一状态转移内要求 `CredentialV`、匹配的 `otp(K,T)`、允许窗口和线性 `Unused(V,C,T)`，消费 `Unused` 后才发出 `AcceptOTP(V,C,T,otp)`。`Reject` 不消费。已有[三步 Tamarin 探针](../../artifacts/layer1-handoff-20260923/totp-t1-stable-prover-v3.spthy)可回归这个受限模型，不能证明实时时钟或数值碰撞。

**T2（数值验证）：** `T(now)=floor((now−T0)/X)`，`X>0`，T 超过 32 位时不溢出；`value=HOTP(K,T)` 使用明确的哈希/位数配置。Verifier 按固定顺序检查 `{T(now),T(now)−1}`，同一数字匹配多个步时采用预注册的优先级。成功检查与 `(V,C,value,有效候选范围)` 账本写入必须原子化；该值在仍能匹配当前策略窗口时不可再次成功，旧值不再可能匹配后才可淘汰。因为有限位 OTP 可能碰撞，**仅** `Unused(V,C,T)` 不足以证明数值层一次性。当前[单进程数值探针](../../artifacts/layer1-handoff-20260923/totp-t2-numeric-acceptance-v1.json)是开发证据；还需把数值适配器与状态规则连接并独立验证。

**D0（共同基线）：** 每个 `Receive(req,proof,token)` 分配不可混用的三个 ID。解析器返回同一请求的头部、JWT 字段、签名输入、方法和 URI；可信令牌适配器返回 `ValidatedToken(token,bound_key,scope,audience,expiry)`。`Grant(req,proof,token)` 的唯一产生规则要求：proof 与 token 同请求，`Authorization: DPoP`，可信令牌授权有效，`Check1∧…∧Check9∧Check11∧Check12a∧Check12b`；若服务器曾提供 nonce 再要求 `Check10`。所有证据携带同一三元组，不能跨请求拼接。D0 不缓存 `jti`，在有效窗口内应可找到同 proof 重放的对照轨迹。

**D1–D4（独立变体）：** D1 在接受规则中原子检查并写入共享 `Seen(server_context,target_uri,jti)`，覆盖 proof 有效窗口。D2 允许同一有效 nonce 被不同 proof 复用，`Seen` 覆盖 nonce 生命周期。D3 保留 D2 nonce 但移除 `Seen`，同 proof 重放反例应可达。D4 使用两个不共享账本的节点，同 proof 跨节点重复成功反例应可达。任何声称“无额外重放风险”的性质，前提必须写出目标 URI 上的去重、原子共享状态和 nonce 有效期，不能从 nonce 本身推出。

实现顺序固定为：① 新候选记录来源支持的关系，并逐字段标记 `source_context_missing` / `source_unspecified` / `representation_unsupported` / `extraction_error`；② 独立审阅者绑定 v8 或新版本的三项哈希，分别签“来源解释”和“本任务充分性”；③ 主机补 T1/T2、D0–D4 的类型/状态/外部适配合同，保持正例可达；④ 对每项适用门槛做单点破坏反例，再跑合法接受、并发/重放、窗口与碰撞边界；⑤ 只有版本、审阅、实现和证据同时满足时，才由存储审核构造 `audit.task_scope` 和正式第二层输入。当前仍是开发清单，`runtime_admission_granted=false`，真实正确输入组为 0。
