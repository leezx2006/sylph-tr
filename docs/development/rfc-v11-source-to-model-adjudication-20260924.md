# v11 来源逐项核对与 TOTP/DPoP 建模交接

后续更正：网络收到的 DPoP proof JWK 已在 [v12 候选](rfc-v12-network-key-reclassification-20260924.md)从 `initial_trust` 移入 `interaction`。本页仍记录冻结 v11 的解释及开发模型，涉及 v11 模块位置的描述按历史状态阅读；独立审核和正式准入仍未完成。

2026-09-24 适配器更新后，当前 TOTP 探针/证明报告是[宽时间数值 v2](../../artifacts/layer1-handoff-20260923/totp-wide-time-probe-v2.json)、[宽时间 Lean v2](../../artifacts/layer1-handoff-20260923/totp-wide-time-formal-v2.json)与[T2 三步 Tamarin v6](../../artifacts/layer1-handoff-20260923/totp-t2-formal-projection-v6.json)。下文 v1/v4 链接是历史证据，不验证当前适配器。R5 的“每个 prover 独有密钥”未被升级成“同一 prover 只能有一份凭据”；本地按凭据记重放账本，故额外要求凭据之间密钥不重复，这属于明确的适配策略而非已独立审核的 RFC 解释。

日期：2026-09-24。对象固定为 [v11 TOTP/DPoP 六模块候选](../../artifacts/layer1-handoff-20260923/real-source-review-v11/)，任务分别是 `totp_validation_core_shared_secret` 和 `dpop_bound_resource_access`。提案哈希：TOTP `b59f376f1d6b232e631bad89eb98eeb0b2b61e948c709776cf93f47904225a7e`；DPoP `fae81699981f20637f17f3aa161fb8dba0510867b810d193921f2dfc28482f38`。以下是**分析者来源解释与待实施的模型合同**，不是另一位审阅者的独立签署，不能签发 `reviewed_correct` 或运行准入。

2026-09-24 重跑 `verify_rfc_v11_sources.py`：两案共 36 条来源陈述、9 条解释关系，116 次引用与固定的 RFC Editor 父文档、选段和候选版本一致。报告见 [来源位置验证](../../artifacts/layer1-handoff-20260923/rfc-v11-source-verification-v1.json)。逐项的语义判断依据 [RFC 6238 §3–§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-3)、[RFC 4226 §5.3](https://www.rfc-editor.org/rfc/rfc4226.html#section-5.3)、[RFC 9449 §4.2–§4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)、[RFC 9449 §7–§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7)、[RFC 9449 §11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1) 和 [RFC 7638 §3](https://www.rfc-editor.org/rfc/rfc7638.html#section-3)。下表的“支持”仅指该解释在所引原文中有依据；“待实现”与“待独立审核”另算。

供下一位审阅者逐项填写的[版本化审核数据包 v2](../../artifacts/layer1-handoff-20260923/rfc-v11-review-packet-v2.json)由 `build_rfc_v11_review_packet.py` 重建，列全 36 条陈述、9 条关系、对应事实与任务义务。它绑定[任务充分性清单 v6](../../artifacts/layer1-handoff-20260923/rfc-task-readiness-v6.json)：把 `time_range_after_2038` 补为 TOTP 核心强制义务；v5 清单和 v1 待审包保留为历史版本。`review_decision`、`review_rationale` 均为空；没有自动填充接受结论，不能作为正式 `task_scope_review` 或 `relation_review` 使用。提案或任务充分性报告变化时，旧包会失效。

## TOTP：14 条陈述的逐项裁决

| v11 陈述 ID | 原文支持的准确解释 | 建模处置及不能偷加的前提 |
|---|---|---|
| `r1_current_unix_time_requirement` | 双方必须知道**或能推导**当前 Unix 时间；未保证两时钟相等。 | `Clock(P)`、`Clock(V)` 分别由环境给出；可配置偏差。不得假设天然同步。 |
| `r2_secret_alternatives` | 共享同一个 K，**或**掌握生成共享 K 的秘密变换。 | 本任务显式选“共享 K”分支；另一分支不被同时断言为已发生。 |
| `r3_hotp_building_block` | HOTP 是必需构件。 | T1 可用理想 `HOTP(K,T)` 抽象；T2 数值适配须实现 RFC 4226 的 HMAC、动态截断和位数。普通 MAC 值不可直接当 OTP。 |
| `same_x_requirement` | Prover 与 Verifier 的 X 相同，是值相等而非仅字段均存在。 | `Provision` 产出的 `X_P=X_V>0`；错配必须拒绝。 |
| `r5_per_prover_uniqueness` | 每个 prover 有独有 K。 | 拒绝不同 prover 复用 K；不要求同一 prover 每次会话换 K。 |
| `totp_equation` | `TOTP=HOTP(K,T)`。 | T1/T2 均保留 K 与整数 T 的依赖；具体密码学安全不由等式自动证明。 |
| `integer_time_step_count` | `T=floor((UnixTime−T0)/X)`。 | 有界整数计算，不用浮点四舍五入；`X>0` 和支持范围写入适配合同。 |
| `time_range_after_2038` | 原文明确要求支持较宽的 T。 | 分开测试“2038 年后的 Unix 时间”和“实际 `T>2^32−1`”；不把两者混为同一数值边界。超上界应显式拒绝，禁止静默回绕。 |
| `provisioned_parameters` | X、T0 在配置阶段预设并传达双方。 | 可信配置适配器给同一凭据的两端赋值；提案目前有两端参数事实但未表达值相等。 |
| `provisioning_out_of_scope` | RFC 没定义配置消息流程。 | 把配置作为声明的外部前提；不凭 RAG 杜撰一轮配置协议。 |
| `otp_retransmission_allowed` | 同一时间步可多次**提交**相同 OTP。 | 保留多个 `SubmitOTP` 事件，不加“发送即消耗”规则。 |
| `otp_second_acceptance_forbidden` | 首次成功验证后，Verifier 不得再次接受该 OTP。 | `Match+CheckUnused+RecordUsed+Accept` 必须原子化；失败尝试不记为已用。账本身份按凭据与 OTP 值及有效窗口建模，不做永久全局数字黑名单。 |
| `validation_delay_window_recommendation` | 设置合理的延迟窗口属 SHOULD；至多一步延迟属 RECOMMENDED。 | `past_steps` 是配置。只能证明选择的窗口，不能把建议写成所有部署的 MUST。 |
| `default_time_step_policy_statement` | 30 秒是 RECOMMENDED 默认值。 | 样例可取 `X=30`，接口仍允许其他合法 X。 |

这里的“支持”不表示 v11 已可编译：`r2_secret_alternatives` 仍为 `unresolved`，时间计算/宽计数器/每 prover 唯一性等仍为 `unsupported`。尤其 `otp_second_acceptance_forbidden` 虽标 `mapped`，也只说明第一层有对应事实，**不说明**原子账本已接到正式编译器。

## DPoP：22 条陈述的逐项裁决

| v11 陈述 ID | 原文支持的准确解释 | 建模处置及不能偷加的前提 |
|---|---|---|
| `resource_dpop_authorization_scheme` | 此任务使用 `Authorization: DPoP <token>`，且同一受保护资源请求携 proof。 | `ParsedRequest(req)` 同时绑定授权头、DPoP 头与 token **值**；Bearer 混用另立任务。 |
| `source_check_1` | 接收方检查 DPoP 头至多一个。 | 本任务 §7 又要求 proof 存在，故授权路径须恰好一个；证据绑定同一 `req`。 |
| `source_check_2` | 头值是单个良构 JWT。 | 解析器出具可信结构证据；模型不能自报“良构”。 |
| `source_check_3` | §4.2 的必需头字段/声明均存在。 | `typ,alg,jwk,jti,htm,htu,iat,ath` 必需；已提供 nonce 时还需 `nonce`。nonce 时间模式不删除 `iat` 字段。 |
| `source_check_4` | `typ=dpop+jwt`。 | 与签名覆盖的 JWT 字段同源核对。 |
| `source_check_5` | `alg` 是已注册、支持且本地允许的非对称签名算法。 | 拒绝 `none`、MAC 和未获本地策略允许的算法；实际算法注册/验签由适配器负责。 |
| `jwt_signature_key` | proof JWT 用头部 `jwk` 公钥验签。 | `jwk` 是**网络收到的候选键**；验签成功不使其变成令牌信任根。 |
| `source_check_7` | proof `jwk` 不含私钥。 | 解析与键规范检查。 |
| `source_check_8` | `htm` 等于本次 HTTP method。 | `req` 绑定，不允许别的请求证据拼接。 |
| `source_check_9` | `htu` 对本次目标 URI，比较时忽略 query/fragment；规范化是 SHOULD。 | 显式记录 URI 规范化策略，不能默默扩大比较相等条件。 |
| `source_check_10` | **若服务器已提供 nonce**，proof 必须带匹配值。 | `ServerNonceIssued` 必须来自可信服务器状态；未发 nonce 不强加 nonce 检查。 |
| `source_check_11` | 创建时间在有限可接受窗口，可由 `iat` 或服务器管理的 nonce 时间判断。 | 两种时效 profile 分开；无论用哪种，`iat` 作为必需声明仍存在。 |
| `source_check_12a` | 资源请求中 `ath` 对本次 access token **值**取 ASCII→SHA-256→base64url。 | 不比较 token ID，也不对旧请求 token 计算。 |
| `source_check_12b` | proof 公钥与令牌已绑定公钥匹配。 | 令牌侧绑定值只来自独立验证的 token/introspection；`cnf.jkt` 路径用 RFC 7638 公钥指纹。 |
| `check_order_antecedent` | §4.3 清单的检查次序任意，清单前文已经明确执行者。 | 全部适用检查是合取；次序自由不等于任一项可省。 |
| `resource_all_checks_required` | 资源服务器在所有检查成功前不得授权。 | 一个 `Grant(req,proof,token)` 出口；任一适用检查失败无 Grant。 |
| `client_jti_generation_requirement` | 客户端分配 `jti` 时，同上下文/有效期复用概率须可忽略。 | 符号模型可用 fresh `jti` 作为明确抽象；随机性概率本身另测。此项不推出服务器已去重。 |
| `server_jti_tracking_context` | 服务器**可以**按目标 URI 和 proof 接受窗口保存 `jti`、拒绝重用。 | D1/D2 启用共享原子账本；D0 不启用，因此不宣称 proof 单次使用。 |
| `server_nonce_replay_mitigation` | 服务器 nonce 有缓解重放的定性效果。 | 保留定性说明；未定义攻击者/时间性质前不能用作已证明的安全结论。 |
| `client_nonce_reuse_permission` | 客户端可复用服务器 nonce。 | nonce 本身不设一次性消耗；仍需按 profile 检查有效期与 `jti`。 |
| `server_nonce_reuse_permission` | 服务器可多次接受同一个 nonce。 | 同 nonce、新 `jti` 可通过 D2；复用整份 proof 不是被允许的对象。 |
| `conditional_token_replay_statement` | “无额外 token 重放风险”以 nonce 生存期内跟踪 `jti` **且**拒绝重复为前提。 | D2 检查此前提，D3 删除账本找反例；不把这句提升成 D0 的无条件安全性质。 |

`source_check_12a/b` 共属清单第 12 项的两个子检查，加上第 1–11 项构成这里的 **13 个原子检查**。现有 [开发门槛](../../src/sylph_tr/verification/dpop_resource_gate.py)以可信解析、验签与令牌结果为输入，能执行本地决策；它尚不是 HTTP/JWT/令牌验证的端到端实现，也尚未由第二层正式动作编译得到。`proof_public_key` 在 v11 的 `initial_trust` 模块但 `acquisition=network`：运行时必须按“不受信网络值”投影；下一版 schema 应把它移出初始信任根。

## 九条 `depends_on` 关系如何处理

这些边在 v11 都标为 `model_interpretation`。以下给出**待独立审核的裁决建议**，不能用本文给 `relation_review.verdict=accepted`：

| 关系 ID | 建议和审核时必须追问的条件 |
|---|---|
| `rel_totp_requires_time_step` | 公式依赖整数 T；核对两端的时间推导来源。 |
| `rel_totp_requires_provisioned_parameters`、`rel_totp_requires_verifier_parameters` | 依赖两端配置，但边只连到各自参数事实；补审 `X_P=X_V`、相同凭据的 `T0` 与 K 选择。 |
| `rel_validation_window_uses_time_step` | 窗口依赖 T；不能把 SHOULD/RECOMMENDED 当成必须取单一窗口。 |
| `rel_repeat_acceptance_follows_submission` | 禁止的是首次成功后的第二次**接受**，不是第二次**提交**。 |
| `rel_signature_check_uses_proof_jwk` | 验签依赖收到的 JWK；不推出该 JWK 已获令牌授权。 |
| `rel_token_binding_uses_proof_jwk` | 还缺来自可信令牌的绑定键及其比较关系；单边不足以表达完整检查。 |
| `rel_ath_uses_submitted_token` | 必须是同一 `req` 的 token **字节值**，不是仅有提交 token 的事实。 |
| `rel_nonce_replay_claim_requires_jti_tracking` | 是条件关系，须同时有 nonce 生存期和重复拒绝；D0 不启用。 |

## 第二层具体建模合同

输入为冻结的 `source_sha256 + proposal_sha256 + 六模块对象/事实/陈述/关系 + task_id + profile + unresolved + 经审核知识卡哈希`。LoRA 只选语义动作并引用来源 ID；主机验证引用、类型、变量来源与同请求绑定，确定性展开为 Tamarin；RAG 只能解释可用操作，不得补写 RFC 或覆盖已确认约束。缺任一任务核心前提返回 `missing_information`，附缺失陈述 ID/外部证据/受影响动作。

| 模型/适配器输入 | 主机状态转移及可检验不变量 | 第一阶段验收 |
|---|---|---|
| T1：`Provision(P,V,C,K,X,T0)` 与双方 `Clock` | `Provision` 是外部可信事件，同一 C 的双方参数一致、不同 P 不共 K；`T=floor((now−T0)/X)`；理想 `HOTP(K,T)`。 | 合法成功可达；错 K/X/T0、越窗失败；失败后同 OTP 重试可成功。 |
| T1：`SubmitOTP(C,value)`、`ValidateOTP(C,value)` | `AcceptOTP(C,matched_step,value)` 与查重写账本同一原子规则；已成功且仍在适用窗口的同 OTP 不再被接受。 | 首次成功后再提交被拒；并发双提交至多一次接受。 |
| T2：数值 `HOTP` 适配 | 8 字节大端计数器、HMAC、动态截断、位数与摘要配置；对数值碰撞按第一次成功所匹配的步及实际有效窗口核算账本。 | RFC 6238 向量、相邻/隔步碰撞、2038/宽计数器、窗口边界；负控删除账本须出现重复接受。 |
| D0：`ParsedRequest(req)`、`VerifiedProof(req,proof,jwk)`、`ValidatedToken(req,token,rights,jkt)` | 三份证据与本次 `req`、签名覆盖的声明绑定；13 项适用检查、可信 token 有效性/权限、`ath(token_value)` 和 `thumbprint(jwk)=jkt` 合取后才 `Grant`。 | 成功可达；13 项逐个破坏、换 token/绑定键、跨 `req` 拼接均无 Grant；同 proof 重放不能被 D0 误报为不可能。 |
| D1/D2：D0 加 `Seen(context,uri,jti)`；D2 加 `ServerNonceIssued(context,nonce,time)` | `Grant` 与查重写账本同一次状态转移；D2 由服务器 nonce 时间判新鲜度，仍检查 `iat` 存在。 | 重复 `jti` 拒绝；同 nonce、新 `jti` 可成功；不同 URI/时间窗口的账本范围明确。 |
| D3/D4：分别删除账本、分节点不共享账本 | 与 D2/D1 保持其余条件一致。 | 预期找到跨相同目标或跨节点重放轨迹，作为账本必要性的负控。 |

正式链路应记录 `statement_id → fact_id → semantic_action_id → compiler_rule_id → event/property_id` 的双向映射，并保存来源、提案、动作、模型、配置哈希和证明器原始结果。现有 [TOTP T2 有界投影](../../artifacts/layer1-handoff-20260923/totp-t2-formal-projection-v4.json)与 [DPoP 重放投影](../../artifacts/layer1-handoff-20260923/dpop-resource-replay-projection-v4.json)只覆盖明确写入的有限状态与前提；DPoP 投影尤其未证明 13 检查已进入 Tamarin `Grant`。

新增的 [TOTP 宽时间数值探针](../../artifacts/layer1-handoff-20260923/totp-wide-time-probe-v1.json)绑定 v11 原文陈述、v6 任务义务与当前数值适配器：在 2038 Unix 时间边界附近计算 T，并实际生成 `T=2^32+1` 的 HOTP；该值与截成 32 位后的值不同，验证器首次接受、再次拒绝。它是一个固定公开密钥与参数下的**有限数值证据**，没有证明所有密钥、所有时间、密码学安全性或正式第二层编译结果。

先做 T1/D0 的动作到正式规则接线与正反例，再做 T2/D1–D4。独立审阅者随后在**当前 v11 哈希**上分别签来源解释、九条关系、任务范围与外部证据充分性；有异议时出 v12 候选，不改冻结 v11。完成这些步骤之前，两案仍属 `incomplete`，真实正确输入 A/B/C 组仍为 0。
