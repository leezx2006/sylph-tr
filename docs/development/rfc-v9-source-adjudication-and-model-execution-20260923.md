# RFC v9 来源裁决与建模执行单

日期：2026-09-23。对象是冻结的 [v9 候选](../../artifacts/layer1-handoff-20260923/real-source-review-v9/)：TOTP 提案 SHA-256 为 `4171b98faec48779ce8894d1df26bced0b7b1a550d87db6c91d403798c05b1b5`，DPoP 提案 SHA-256 为 `6641ec29d823125046133b1ff9dc4232f3b7d2059b15e9134cacb18262f73c44`。本单把[逐条来源解释](rfc-v9-source-review-and-model-blueprint-20260923.md)转为可审核的裁决与实施门槛。它是同一分析者的复核，不是独立审阅者签字，也不改变 `runtime_admission_granted=false`。

## 一、来源核对：哪些可以确定，哪些必须改候选

[RFC 6238 §3–§5.2](https://www.rfc-editor.org/rfc/rfc6238.html)与 [RFC 9449 §4.2–§4.3、§7、§11.1](https://www.rfc-editor.org/rfc/rfc9449.html)是解释依据；[机器核对](../../artifacts/layer1-handoff-20260923/rfc-v9-source-verification-v1.json)只确认 94 处引文、字符范围与固定原文相符。以下判断不能由引文匹配自动推出。

| 裁决 | v9 对象 | 依据与具体处置 |
|---|---|---|
| 保留原文逻辑，限定任务分支 | `r2_secret_alternatives` | RFC 6238 §3 R2 是共享 K **或**掌握产生共享 K 的秘密变换。T1/T2 明确只建共享 K 分支；不能把另一分支改成也必须成立，亦不能声称已覆盖 R2 的全部允许实现。 |
| 保留作用域，增加配置不变量 | `r5_per_prover_uniqueness`、`same_x_requirement`、`provisioned_parameters` | R5 是不同 prover 的秘密唯一，不是每次会话换钥；R4 是两端相同 X；§4.2 的 X/T0 在配置阶段传给双方。正式模型需要可信配置证据同时绑定 Prover/Verifier，不能只从 `parameters_Prover` 推出两端一致。 |
| 来源明确，表示尚缺 | `r1_current_unix_time_requirement`、`integer_time_step_count`、`r3_hotp_building_block` | 两端知道或可推导 Unix 时间；`T=floor((UnixTime-T0)/X)`；数值 TOTP 使用 HOTP。T1 的 `otp(K,T)` 是有标签的符号抽象；T2 才承接数值适配器。请求提交的 T 不能替代 Verifier 自身时间。 |
| 明确区分两个数值边界 | `time_range_after_2038` | §4.2 原文要求实现支持 2038 年以后且 `T` 超过 32 位的情形。采用 X=30、T0=0 时，Unix 秒数跨有符号 32 位边界 `2^31`，`T` 仍只有 `71582788`；`T>2^32-1` 是另一测试（例如 Unix 秒数 `128849018910` 得 `T=4294967297`）。两项都要测，不能把前者通过说成后者通过。当前候选没有对应事实，应留为提取/表示缺口。 |
| 保留许可与禁止的区别 | `validation_delay_window_recommendation`、`default_time_step_policy_statement`、`otp_retransmission_allowed`、`otp_second_acceptance_forbidden` | §5.2 的延迟窗口是 SHOULD，30 秒及最多一步延迟是建议；重复**提交**允许，而首次成功验证后的同一 OTP 再次**接受**禁止。`X=30`、当前及前一步是实验配置。有限位 OTP 在不同步发生数字碰撞时的账本保留期需要单独建模选择。 |
| 原文已给前件，表示未完成 | `check_order_antecedent`、`resource_all_checks_required` | RFC 9449 §4.3 的“任意顺序”指紧邻的完整检查清单；§7.1 要求必需检查全通过才授权。不得继续归因于选段缺上文。主机必须把 13 个适用的原子条件与同一请求的令牌验证合取为唯一 `Grant` 门槛。 |
| 纠正信任来源 | `proof_public_key`、`rel_token_binding_uses_proof_jwk`、`rel_ath_uses_submitted_token` | proof 的 `jwk` 是未受信的报文输入，只能在验签后与可信令牌绑定键比较；令牌键来自已验证 JWT 或可信 introspection。`ath` 必须绑定**本次请求的 token 字节值**。v9 的 `proof_public_key` 位于 `initial_trust`，两条关系也未含上述完整证据链；下一版候选须显式修订，不能以本页文字代替结构化修正。 |
| 不把条件句变强制 | `server_jti_tracking_context`、`conditional_token_replay_statement`、`client_nonce_reuse_permission`、`server_nonce_reuse_permission` | §11.1 允许服务器按目标 URI 和 proof 接受窗口跟踪 `jti`；nonce 可重用。只有在 nonce 生存期内跟踪且拒绝重复 `jti`，才可评估“无额外 token 重放风险”的条件句。D0 不启用去重，D1/D2 启用；D3/D4 专门展示前提缺失的反例。 |

### 未解决字段的处理，而不是要求用户重写 RFC

v9 审计列出 TOTP **44** 个、DPoP **73** 个未解决字段/对象作用域；它们不是 117 条互相独立的协议疑问，也不能直接相加为任务阻断数。TOTP 的原因计数为 `source_unspecified=13`、`representation_unsupported=16`、`unassessed_missing_information=15`。DPoP 为 `source_unspecified=34`、`representation_unsupported=25`、`unassessed_missing_information=13`，另有 **1 项缺失原因元数据**：`server_jti_tracking/peer`。

| 字段组 | 本次裁决及下一动作 |
|---|---|
| DPoP `dpop_check_* / on_success`、`on_failure` | 每项检查没有独立授权效果，不应凭空补 13 个局部成功事件。§7.1 给的是**全部适用检查合取后的资源授权/拒绝**。保留原字段未知，增加一个跨陈述的 `Grant` 规则；逐字段审查它们是否对本任务不适用。 |
| `proof_public_key/{owners,knowers,trust_basis,...}` | 不可把 proof JWK 填成预先信任的客户端身份或授权键。来源能确定其为 proof header 输入；其私钥持有者与令牌绑定的可信性是不同问题。下一候选将 `origin=untrusted_proof_header` 放进结构化交接，令牌绑定键由可信适配器提供。 |
| TOTP `totp_computation/{actor,binds}`、`time_step_computation/actor`、`shared_secret_requirement/*` | 按 R1–R5 和 §4.2 的上下文分别核对 Prover/Verifier、K、X、T0，不用“原文未规定”一笔带过；R2 的 OR 仍需分支表示。 |
| 所有对象 `scope` 和 DPoP `*/scope` | 大多是当前六模块表示能力或本次任务实例化范围问题，不能自动视为 RFC 不明。任务范围内由主机显式给出实例和请求 ID；正式候选仍保留来源状态，不能把实验实例伪装成 RFC 明文。 |
| `server_jti_tracking/peer` | v9 审计此项没有 `cause`；先判定该字段对“服务器按 URI 跟踪”的事实是否适用，再在新版本补 `not_applicable` 或有依据的原因。不得在冻结 v9 原地改 JSON。 |

RFC 6238 §3 R6/R7、§5.1 的密钥生成/存储建议和 §6 的重同步，以及 RFC 9449 §7.2 的 Bearer 混合部署，均不由当前两个限定任务的形式化结论覆盖；它们不是已验证性质。若评测改为完整部署，必须扩展来源选段和任务范围，再产生新哈希。

## 二、可以照着实现的模型合同

共同交接：`source_sha256 + proposal_sha256 + 原文陈述/事实/关系 ID + 完整六模块 + 字段未知原因 + task_profile`。模型或 LoRA 只提出带来源目标 ID 的语义动作；RAG 只能提供适用的操作知识。`Provision`、可信 HTTP/JWS/JWT 解析、`ValidatedToken`、服务器签发 nonce 及共享账本均只能由主机/可信适配器出具，不能让生成模型自报成功。

| 顺序 | 需要交付的实现件 | 通过条件；失败时的反例 |
|---|---|---|
| 1. T1 配置与符号状态 | `Provision(P,V,C,K,X,T0)`；一次注册、`P1≠P2 ⇒ K1≠K2`、两端相同 X/T0；Verifier 自己的步；线性 `Unused(V,C,t)`。 | 合法 OTP 首次接受可达；错误 K、错误 X、已成功后的同一步再次接受均不可达；失败提交不消耗状态。T1 报告必须标 `symbolic_otp_only`。 |
| 2. T2 数值连接 | RFC 6238 公开向量校验的 HOTP 适配器；`T=floor((nowV-T0)/X)`；固定匹配顺序；按 `(V,C,OTP 数字)` 原子记成功，并记录首次匹配步以判定淘汰。 | 分开通过 Unix `2^31`、计数器 `2^32`、`2^64` 拒绝边界；相邻/隔步碰撞、同值并发、窗口过期、时钟回退均有预期结果。数字再次匹配的策略在评测标签前须审核。 |
| 3. D0 单请求授权门槛 | `Receive(req,method,uri,proof,token)`；同 `req` 的 parser、签名、nonce、时间、令牌证据；对 §4.3 的 13 项按适用条件判定；唯一 `Grant(req,proof,token)`。 | 合法请求可授权；逐项翻转条件、替换 token、换可信绑定键或拼接两个 `req` 的证据均不能授权。D0 内同 proof 在有效窗口内重放可达，不能被误报为安全失败。 |
| 4. D1/D2/D3/D4 状态对照 | D1 的 `(context,uri,jti)` 检查/写入与授权同一原子转移；D2 同 nonce 不同 `jti` 可用且旧 `jti` 被拒；D3 移除账本；D4 两节点无共享账本。 | D1/D2 在明确的 proof/nonce 窗口及共享状态下无重复授权；D3/D4 必须给出重复授权轨迹。若改用 nonce 时间，`iat` 字段仍须存在。 |
| 5. 正式链路连接 | 把上述门槛接到六模块→第二层动作→确定性编译→Tamarin；每个接受事件都绑定来源/提案/配置/模型哈希。 | 正例可达、单点破坏反例和目标安全引理同一模型运行；来源审核与任务充分性分别签结论，不能仅凭开发探针或引文校验签发 `reviewed_correct`。 |

当前已有 T1 符号探针、T2 单进程数值验证器及三步有限 Tamarin 投影、DPoP 接受门槛及有界重放状态投影；[v9 建模方案](rfc-v9-source-review-and-model-blueprint-20260923.md)逐项注明证明范围。**仍缺** T2 数值/账本与生成动作的正式连接、DPoP 13 项检查与 Tamarin `Grant` 的合成证明、真实 HTTP/JWT 适配器、v9 的结构化修订和独立语义审核。正确输入评测组保持 0，A/B/C 不得把这些开发探针当成完整协议正确标签。
