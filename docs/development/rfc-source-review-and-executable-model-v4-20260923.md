# TOTP / DPoP：来源核对结论与可执行模型交接 v4

日期：2026-09-23。本文以 [v7 六模块候选](rfc-source-bound-candidates-v7-20260923.md)及其 request、proposal、draft、audit 为当前输入，对照 RFC Editor 的正式文本，给出**本次工程采用的模型范围和可验收规则**。这是分析者的来源核对及实施规格，不是第二位独立审阅者的签署。v7 仍为 `accepted=false`、`independent_semantic_review=false`、`runtime_admission_granted=false`；本文不改变这些状态，也不把历史 L1 提取错误计作已修复。

本次明确采用两个固定任务：`totp_validation_core_shared_secret`（已配置共享秘密的 TOTP 验证）与 `dpop_bound_resource_access`（携带已绑定令牌的 DPoP 资源访问）。现有 audit 的 `complete_protocol_model` 是历史任务标记，其阻断结论继续有效；它**不能**解释成当前选段已覆盖两份 RFC 全文。若未来要宣称完整 RFC 模型，必须先建立新的全文覆盖清单和独立审核记录。

## 1. 来源核对与 v7 输入的差距

下表的“已记录”只说明提案保存了来源关系；`mapped` 不等于编译器已经实现该规则。[矩阵 v3](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v3.json)逐行绑定来源字符范围、事实 ID、陈述 ID 和拟议门槛，所有门槛仍为 `machine_enforced=false`。

| 官方依据与强度 | v7 中的对应项 | 本次核对后的约束与处置 |
|---|---|---|
| [RFC 6238 §3 R2、R4、R5](https://www.rfc-editor.org/rfc/rfc6238.html#section-3)，MUST | `r2_secret_alternatives` / `shared_secret_requirement`；`same_x_requirement` / `same_time_step`；`r5_per_prover_uniqueness` / `per_prover_key_unique` | 共享 K **或**掌握产生共享 K 的秘密变换；两方 X 相同；不同 prover 的秘密应唯一。T1 明示选择共享 K 分支。每次登录换钥不是来源要求，`Provision` 的一次性注册是实验假设。R2/R4/R5 的逻辑范围仍需独立核对，不能把 `unsupported` 改为已实现。 |
| [RFC 6238 §4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2)，算法定义与 MUST | `totp_equation`、`integer_time_step_count`、`time_range_after_2038`、`provisioned_parameters` | `T=floor((UnixTime-T0)/X)`；需要支持**T 本身**超过 32 位。`X=30`、`T0=0` 是本文固定配置，非所有部署强制值；T1 的 `s0/s1/s2` 抽象不实现取整。 |
| [RFC 6238 §5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)，SHOULD／RECOMMEND／MUST NOT | `otp_retransmission_allowed`、`otp_second_acceptance_forbidden` / `reject_second_acceptance` | 同一步可重发；**同一 OTP 首次成功验证后**不得再次接受。当前步＋前一步只是本文选定的推荐窗口；失败不应消耗。不能改成成功一次后拒绝所有后续 OTP，也不能把永久数值黑名单说成 RFC 明定策略。 |
| [RFC 9449 §4.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2)，MUST | `client_jti_generation_requirement` / `client_jti_generation_uniqueness`；`jwt_signature_key` | 诚实客户端分配 `jti` 时，同一上下文及有效期内重复概率须可忽略；JWK 是 proof 中的公钥。`Fr(jti)` 只能是符号模型的较强假设，不能声称证明了概率界，更不能代表服务器已缓存 `jti`。 |
| [RFC 9449 §4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)，MUST；URI 规范化为 SHOULD | `source_check_1`…`source_check_12b`，第 6 项对应 `jwt_signature_check`；`check_order_antecedent` | 12 个编号要求展开为 13 个原子门槛。第 10 项在服务器提供 nonce 时启用；第 12a/b 项在资源请求携令牌时启用，本任务中必需。检查可任意排序，但最终接受必须合取所有适用结果；建议的 URI 规范化不能无条件升级为 MUST。 |
| [RFC 9449 §7、§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1)，MUST／MUST NOT | `resource_dpop_authorization_scheme` / `client_dpop_authorization_scheme`；`resource_all_checks_required` | 本路径同时提交 access token 与 proof；绑定令牌使用 `Authorization: DPoP`，proof 位于 `DPoP` 头。服务器确认同一请求的 proof、已验证令牌及公钥绑定后才可 `Grant`。收到的 JWK 自签成功本身不授予身份或资源访问。 |
| [RFC 9449 §11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1)，有限时效 MUST；去重可选；结论有前提 | `server_jti_tracking_context`、`client_nonce_reuse_permission`、`server_nonce_reuse_permission`、`conditional_token_replay_statement` | 服务器必须限制 proof 可接受时间；按目标 URI 跟踪 `jti` 是可选的强化部署。nonce 可复用。“没有额外 token 重放风险”仅在 nonce 生存期内跟踪并拒绝重复 `jti` 的条件下讨论，不能作为无条件安全性质。 |

**v7 仍缺少的来源上下文，不能靠模型补写。** 当前 TOTP request 选了 R2/R4/R5、§4.2 和 §5.2 的重复接受段，却没有纳入 [§3 R1/R3](https://www.rfc-editor.org/rfc/rfc6238.html#section-3) 的明确时间知识与 HOTP 构件要求，也没有纳入 [§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2) 对验证窗口及 30 秒默认值的上文。T1 可以把窗口当作**单独标记的实验配置**继续做开发探针；若要把这些内容作为已审核 L1 输入，须从同一父 RFC 新建来源版本并逐项绑定，不能在 v7 提案中无出处地填成已知。

当前 DPoP request 纳入 §4.2/4.3、§7.1 的提交方案与检查、§11.1；没有纳入 [§7.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.2) 的混合 Bearer/DPoP 降级场景。本任务限定为 DPoP 资源访问路径；如要宣称混合部署安全，另建来源版本及拒绝 Bearer 降级的模型。资源令牌的签发与可信验证也未在当前选段建模，必须作为明确的外部可信边界，不能从请求自报的 `bound_jkt` 得到 `ValidatedToken`。

## 2. TOTP 的具体模型

模型分两个层级，防止理想项的证明被误当成数值 OTP 的证明。

| 层级 | 状态与输入 | 接受规则 | 当前证据与待补 |
|---|---|---|---|
| T1 理想项 | 稳定 `P,V,C`；双方持同一 K；不同 P 的 K 不同；一个 P 多次会话复用 C/K；抽象的 `s0,s1,s2`；窗口为服务器当前步及前一步。`CredentialP`、`CredentialV` 分角色，`Unused(V,C,T)` 是线性资源。 | `Generate(P,C,T)` 产生理想 `otp(K,T)`；验证方以自己的时钟选候选步，收到的 T 不可信。只有凭据、匹配、窗口、`Unused(V,C,T)` 同时满足时，原子消费 `Unused` 并发 `AcceptOTP(V,C,T,otp)`。失败不消费。 | [稳定身份 Tamarin v3](../../artifacts/layer1-handoff-20260923/totp-t1-stable-prover-v3.spthy)及[证明记录](../../artifacts/layer1-handoff-20260923/totp-t1-stable-prover-v3-proof.json)是开发探针；有限三步、无数值碰撞、非正式 L1→L2 编译。 |
| T2 数值项 | `X>0`、`T0`、至少 64 位或无界 T；`HOTP(K,T)` 的算法、位数及服务器数值 OTP 账本。 | `T=floor((nowV-T0)/X)`。服务器计算候选步的数值 OTP；成功时对 `(V,C,otp)` 原子登记，重复值在仍可能被当前接受窗口匹配期间拒绝。若同一数字匹配多个步，先固定确定性的匹配顺序；清理账本前证明旧成功值不可能再次落入可接受集合。 | [数值探针](../../artifacts/layer1-handoff-20260923/totp-numeric-rfc6238-v1.json)只核对 RFC 6238 附录 B 的 18 个公开向量及整数边界；没有与 Tamarin 状态机合并，碰撞与账本生命周期未通过验证。 |

**T1 的规则骨架：** `Provision(P,V,C,K)` 消耗该 P 的一次注册权，产生两方凭据和每个抽象步的未用许可；该注册权是实验假设，不是 RFC 的配置协议。`Advance(V,C,T→T+1)` 只推进服务器窗口，不重置旧步的已用状态。`Accept` 在同一状态转移内消费许可；如果成功事件和账本更新分离，会出现并发双重接受。现有 v3 对两名稳定 prover、一次性接受和重新配置均有正例/移除守卫反例，不能据此声称真实数值实现安全。

**T2 必须单独选择数值碰撞策略。** 本文选“同凭据、仍可接受期间的已成功数值不得再接受”。这是为满足 §5.2 一次性接受而设计的保守实现策略，RFC 没规定具体存储键、保留期或匹配顺序。实现要记录数值及可再匹配的最后窗口，而非永久黑名单；数值碰撞反例和账本提前淘汰反例是上线门槛。若无法把数值适配器与状态模型建立可复核的连接，T2 仍为未实现，不得用 T1 代替。

## 3. DPoP 的具体模型

固定三种不同身份：`Client` 生成 proof；`AuthorizationServer` 的令牌签发在本任务以可信边界抽象；`ResourceServer` 验证本次请求。每份证据统一携带 `(req_id, proof_id, token_id)`，单独在绑定键上记录收到 JWK 与已验证令牌的 `bound_jkt`。HTTP/JWS/JWT 解析、`ath=base64url(SHA256(ASCII(token)))`、JWK thumbprint 和 URI 规范化分别有外部适配测试；Tamarin 符号元组不证明这些编码器正确。

`Grant(req,proof,token)` 必须有：本请求的 `Authorization: DPoP` 与 token、一个 DPoP 头和合法 JWT；矩阵 v3 的 1–9、11、12a、12b 全部通过；若服务器曾发 nonce，再有第 10 项；可信令牌验证、audience/scope/expiry 授权检查及令牌公钥绑定都通过。每张门槛证据的三个 ID 必须相同，不能将两个请求的检查结果拼接成一次成功。第 1 项本身只说“至多一个头”，**本路径要求有 proof**来自 §7/§7.1，故合取后恰为一个；不要把第 1 项单独改写成 RFC 的“恰好一个”断言。`iat` 或服务器管理的 nonce 时间是两种允许的时效依据，不应误设两者同时必需。

| 变体 | jti/nonce 状态 | 应观察到的结果 |
|---|---|---|
| D0 基线 | 诚实客户端仍产生新 `jti`；资源服务器只检时效，不缓存 `jti`。 | 捕获的**同一 proof**在可接受窗口内可能被同端点重复使用；这是有意保留的反例，不把可选去重冒充 RFC 强制项。 |
| D1 严格去重 | 原子共享账本按服务器上下文、目标 URI、`jti` 记录；保留覆盖 proof 可接受窗口。 | 同账本下同一 proof 至多一次 `Grant`；合法不同 `jti` 请求仍可达。共享性与原子性均为部署假设，要在证据中明示。 |
| D2 复用 nonce＋去重 | D1 基础上加入服务器有效 nonce，允许不同 proof 复用 nonce；账本保留覆盖 nonce 生存期。 | 同 nonce、不同 `jti` 可成功；同 proof 重放被拒。只在这些前提下讨论 §11.1 的条件陈述。 |
| D3 复用 nonce、无去重 | D2 去掉账本。 | 应能找出同 nonce、同 proof 在窗口内重复成功的反例，显示 nonce 本身不提供一次性。 |
| D4 双节点独立账本 | D2 拆成两个没有共享状态的资源节点。 | 同一 proof 可跨节点重复成功的反例应可达；不能宣称跨节点严格去重。 |

客户端生成 `jti` 与服务端记录 `jti` 是两条独立义务；本任务将诚实生成抽象成新鲜值，另在模型局限中声明未证明“可忽略概率”。`ath` 必须绑定**本次实际提交的 token**；公钥绑定从可信 `ValidatedToken(token,bound_jkt,...)` 得到，不能仅凭 proof 自带 JWK 验签。DPoP 仅覆盖方法和去掉 query/fragment 的目标 URI，不自动保证 HTTP body 或其他请求头的完整性。[RFC 9449 §4.2–4.3、§11.7](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.7)

## 4. 可交付的实施与验收顺序

1. **固定来源与任务范围。** 保留 v7 原件；为上述两个固定任务建立逐项审核记录，分别标记“原文有据”“实验选择”“外部可信边界”“表示不支持”“超出本任务”。TOTP 若要把 R1/R3、窗口及默认值纳入 L1，创建新来源版本；DPoP 若扩到混合部署，单独纳入 §7.2。逐字段审核必须绑定当前 proposal/draft 哈希；同一实现者的复跑不能充当独立语义签名。
2. **先补主机合同，再让 L2 规划。** TOTP 增加凭据唯一初始化、服务器时间窗口和原子成功账本，再接数值 HOTP 及碰撞清理；DPoP 先实现同请求 ID、可信令牌边界和 JWS/HTTP 解析证据，再接 `ath`、JWK 绑定、方法/URI/时效、条件 nonce、原子 `jti` 账本，最后将所有适用检查合取为 `Grant`。来源未支持的条件必须由第二层返回带事实 ID 的 `unsupported`，RAG 卡片不得替代主机检查。
3. **每个规则有正例和单点破坏对照。** T1/T2：诚实成功、重复与并发最多一次、失败不消耗、未用前一步可用、下一步新值可用、过期拒绝；T2 加相邻步数值碰撞、账本提前淘汰及官方向量。DPoP：合法请求能 `Grant`；每个适用接收门槛分别失效不得 `Grant`，移除对应守卫应使错误成功可达；另做跨请求拼接、换 token、缺 nonce、过期、同 nonce 不同 `jti`、同 proof 重放及双节点对照。正例保证“全拒绝”不会空真地通过安全性质。
4. **分开登记结果。** 每次验收保存来源版本及哈希、模型/适配器/编译器版本、攻击者能力、Tamarin 输出、正反例和审核人结论。`verified` 只覆盖明确写出的模型与性质；`falsified`、超时、工具错误和未执行分别记录。当前可复跑的是 T1 有界抽象模型与独立数值向量；T2 整合、D0–D4 可执行模型和正式六模块→动作→Tamarin 路径尚未完成。

在来源解释独立审核、任务充分性、编译与正反例均通过以前，这两份案例只进入**不完整输入／拒绝行为**评测组，不能成为 `reviewed_correct` 样本或正常生成 A/B/C 的成功样本。用户无需替 RFC 补写需求；本次已固定上述实验配置，若研究目标将来改变，再另起模型版本即可。
