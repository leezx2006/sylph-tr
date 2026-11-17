# TOTP / DPoP 来源到模型合同（2026-09-23）

本合同补充 [来源逐项核对与建模方案](../../../output/rfc-source-modeling-20260922/来源核对与建模方案.md) 和 [RFC 来源约束候选 v5](rfc-source-bound-candidates-v5-20260923.md)。它把 RFC 原文要求、选择的实验配置、模型动作和验收性质逐一对齐，供后续独立保真审核与实现使用。它仍是**分析者方案**：v5 的 `human_confirmation`、`independent_semantic_review`、`runtime_admission_granted` 均为 `false`。下文的 T1 独立开发模型已用 Tamarin 执行，但正式的第一层到完整 TOTP／DPoP 模型的编译和保真审核仍未完成。

当前 v6 的来源核对与实施顺序已整理在[建模方案 v2](rfc-source-review-and-model-plan-v2-20260923.md)，并由[门槛矩阵 v2](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v2.json)单列客户端 `jti` 生成义务。本页保留 v5 合同和开发探针的历史上下文；v1 矩阵仍作为旧 TOTP 探针的来源绑定，不被 v2 覆盖。

后续[建模方案 v3](rfc-source-review-and-model-plan-v3-20260923.md)和[门槛矩阵 v3](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v3.json)另纳入 §7.1 的 DPoP `Authorization` 提交方式；本页“当前 v6”表述保留该版本的历史状态。

## 1. 来源核对结论与作用范围

此次对照 RFC Editor 的完整 [RFC 6238 §3–§6](https://www.rfc-editor.org/rfc/rfc6238.html#section-3) 与 [RFC 9449 §4.2–§4.3、§7.1、§11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)，并检查 v5 候选的原文字符位置及父文档位置。既有逐项审计记录有 35 条来源陈述；本表只列对两份固定模型有决定作用的约束，不声称覆盖两份完整 RFC 的全部要求。

| 来源 | v5 事实／陈述 | 核对后的模型含义 | 边界 |
|---|---|---|---|
| RFC 6238 §3 R2 | `shared_secret_requirement`、`r2_secret_alternatives` | 共享 K **或**掌握产生共享 K 的秘密变换 | 先选共享 K 配置；不得写成两者同时发生 |
| §3 R4–R5、§4.2 | `same_time_step`、`per_prover_key_unique`、`time_step_computation` | 双方相同 X；秘密按 prover 唯一；`T=floor((UnixTime-T0)/X)` | 唯一范围不是每次登录；模型需表示时间及凭据作用域 |
| §5.2 | `otp_submission`、`reject_second_acceptance` | 同一步可重发；**成功验证后**不得再次接受同一 OTP | 失败尝试不消耗 OTP；不可改为“一次成功后永久禁用账号” |
| RFC 9449 §4.2–§4.3 | `dpop_check_1`…`dpop_check_12b`（第 6 项为 `jwt_signature_check`） | 12 个编号要求拆成 13 个原子门槛，均保留同一请求／proof 绑定 | 10、12a、12b 有启用条件；检查顺序可变不等于可以跳过 |
| §4.3(6)、§6、§7.1 | `jwt_signature_check`、`dpop_check_12b`、`resource_all_checks_required` | 使用收到的 `jwk` 验签；另用**已验证令牌**中的绑定键确认授权 | 自签有效不等于预期客户端身份或资源访问授权 |
| §11.1 | `server_jti_tracking`、`nonce_replay_condition` | jti 跟踪是可选的严格去重机制；nonce 可复用 | “无额外重放风险”只在跟踪 jti 且整个 nonce 生存期拒绝重复时适用 |

`unsupported` 表示来源已明确、现有表示／编译尚不能执行；`unresolved` 需要继续判定来源、配置或抽象，不等同于让用户补写 RFC。v5 的 `source_checks[*].machine_enforced=false`，因此“候选保存了文字”不能算“模型已实现检查”。

[v6 来源候选](rfc-source-bound-candidates-v6-20260923.md)另将 RFC 9449 §4.2 的客户端 `jti` 生成义务单列为 `client_jti_generation_uniqueness`：它要求同一上下文和有效窗口内重复概率可忽略，与 §11.1 的服务器可选 `jti` 跟踪不同。v6 只增加待审文字事实，不改变本合同的 D1–D4 准入或 v5 的 13 个接收侧检查；概率语义尚无编译合同。

[来源到建模门槛矩阵 v1](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v1.json)逐项绑定 TOTP 的 5 个核心要求和 DPoP 的 13 个原子检查。每行保留来源引文、候选事实 ID、原文适用条件或逻辑关系、拟产生的证据及单项失效反例；原文谓词是正例条件。构建器 `tools/evaluation/build_rfc_model_gate_matrix.py` 重新校验 v5 草稿、提案、选段和父 RFC 文本哈希与字符位置；产物仍标为分析者提案，所有 `machine_enforced=false`。矩阵不替代完整 RFC 覆盖或独立语义审核。

## 2. TOTP 固定模型 T1：窗口内成功验证与重复接受

**选定配置（均是实验选择）：** 已完成凭据配置；双方共享同一 K，`X=30` 秒、`T0=0`、服务器允许当前步及前一步，初始时钟漂移为 0。此模型不覆盖秘密变换分支、配置协议、重新同步、凭据撤销或实际存储泄漏。客户端向服务器提交账号与 OTP；服务器不能信任客户端提供的时间步。

| 阶段 | 必需输入／状态 | 允许的状态迁移与事件 |
|---|---|---|
| `Provision` | prover P、verifier V、未配置的凭据标识 C | 只初始化一次 `Credential(P,V,C,K,X,T0)`；不同 P 的 K 不同；多次登录复用 C/K。不得通过另一个新账本重新开放旧 OTP |
| `Generate` | P 所持 K、当前 Unix 秒数 | 本地算 `T=floor((now-T0)/X)`，产生 `otp(K,T)`；生成本身不消耗服务器账本 |
| `Receive` | V 收到 `(P,otp)`、V 的时钟 | V 计算候选步集合 `{current,current-1}`，对每一步重算并找匹配；不读取客户端声称的 T |
| `Accept` | 匹配步、凭据存在、当前窗口内尚未成功使用 | 原子检查并更新按 `(V,C)` 唯一的使用账本，之后产生 `AcceptOTP(V,C,T,otp)`；失败和并发败者不产生接受事件 |

**T1 的密码抽象必须单独标记。** 若符号函数 `otp(K,T)` 被当成不同 T 必有不同输出，则按 `(V,C,T)` 记录已用步足以验证“同一步最多一次”，但这不证明真实 6/8 位 OTP 不发生跨步数值碰撞。此前方案若直接把“已用步”性质写成 RFC 对**同一 OTP 数值**的完整实现结论，就超出了抽象。实际数值实现还需 T2：在同一凭据的有效性重叠期间，按已成功的 OTP 值及其可接受期限原子记录；若某个值同时对应多个候选步，先规定确定的匹配与拒绝策略。记录不能无论何时都永久封禁这个数字值，淘汰则必须证明旧成功值已不可能再被当前窗口接受。T2 需用 [RFC 6238 附录 B](https://www.rfc-editor.org/rfc/rfc6238.html#appendix-B) 的向量检验具体计算，并加入受控碰撞用例。

T1 的验收条件：诚实未用 OTP 有成功轨迹；同一 `(V,C,T)` 两次成功不可达；两个并发重复提交最多一次成功；失败提交不消耗；未用的前一步 OTP 在窗口内仍可接受；下一步的不同 OTP 可继续成功；过期值拒绝。还需分别测试 `UnixTime=2147483647/2147483648` 与 **T 本身**超过 32 位的输入。此组只证明选定抽象和窗口配置，不能外推为猜测安全、抗钓鱼或数值碰撞安全。[RFC 6238 §4.2、§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)

**T1 固定模型探针已执行。** [角色分离的 Tamarin 理论 v2](../../artifacts/layer1-handoff-20260923/totp-t1-ideal-window-v2.spthy)将 Prover 的生成凭据与 Verifier 的验证凭据分开，服务器窗口只含三段抽象时间步中的当前步和前一步。[绑定证明记录](../../artifacts/layer1-handoff-20260923/totp-t1-ideal-window-v2-proof.json)显示真实 Tamarin 1.12.0 对 9 条范围内的可达性、一次性、过期和角色来源性质均给出 `verified`；[去掉一次性资源的对照理论](../../artifacts/layer1-handoff-20260923/totp-t1-broken-replay-v2.spthy)使重复接受性质被 `falsified`，找到反例。构建与复跑入口为 `tools/evaluation/run_totp_t1_probe.py`。v1 探针作为历史保留，其共享凭据事实不区分生成与验证角色。v2 **仍不包含** Unix 秒数、取整、HOTP 截断、短口令碰撞、在线猜测、漂移和真实配置流程；该结果不授予第一层审核或正式模型准入。

**v2 注册唯一性证明的局限已修正。** v2 的 `Provision` 每次用 `Fr(~p)` 生成全新 prover，因此 `OneProvisioningPerProver` 的 2 步证明没有实际检验一个既定身份能否被重复配置。新 [稳定身份 T1 v3](../../artifacts/layer1-handoff-20260923/totp-t1-stable-prover-v3.spthy)固定 Alice、Bob 两个可复用身份和同一 verifier；一次受信任的 bootstrap 为每人发出线性注册权，`Provision` 消耗该权并生成各自新密钥。模型另有两人都可配置、Alice 可跨时间步生成 OTP 的存在轨迹，避免仅靠无人配置的空真命题。真实 Tamarin 1.12.0 的 [v3 记录](../../artifacts/layer1-handoff-20260923/totp-t1-stable-prover-v3-proof.json)中 11 条范围内性质均为 `verified`；分别移除[一次性使用门槛](../../artifacts/layer1-handoff-20260923/totp-t1-stable-prover-replay-v3.spthy)和[线性注册门槛](../../artifacts/layer1-handoff-20260923/totp-t1-stable-prover-reprovision-v3.spthy)，对应性质均产生反例。复跑入口是 `tools/evaluation/run_totp_stable_prover_probe.py`。单次可信 bootstrap 是**明确的实验假设**，不是 RFC 给出的配置流程；v3 仍不覆盖数值 OTP、密钥泄露、任意主体和完整来源保真。

**数值核对单独执行。** [RFC 6238 附录 B 数值记录](../../artifacts/layer1-handoff-20260923/totp-numeric-rfc6238-v1.json)用 `tools/evaluation/run_totp_numeric_probe.py` 重新计算 6 个时间点 × SHA-1/SHA-256/SHA-512 共 18 个官方公开向量，并核对 Unix 秒数越过有符号 32 位边界及时间步计数本身越过 32 位边界。它绑定本地完整 RFC 6238 来源哈希和来源门槛矩阵；计算依据是 [RFC 6238 附录 B](https://www.rfc-editor.org/rfc/rfc6238.html#appendix-B) 与 [RFC 4226 §5.3](https://www.rfc-editor.org/rfc/rfc4226.html#section-5.3)。这只验证独立数值适配层，尚未把秒数、截断或短口令碰撞接进 T1 Tamarin 模型，也没有验证 T2 的数值重放策略。正式交接状态仍是未准入。

门槛矩阵中的 T1 `proposed_not_implemented` 特指第一层到正式语义动作／编译路径尚未实现；独立开发探针的可验证性不改变这项工程状态。

## 3. DPoP 固定模型 D1：已绑定令牌的资源请求

**选定范围：** Client、AuthorizationServer、ResourceServer 是不同角色。令牌发行流程先作为有来源的可信验证边界：`ValidatedToken(token, subject, bound_jkt, expiry, audience, scope)` 只能由合法令牌验证产生，不能从请求自报字段产生。资源服务器在同一次请求里收到访问令牌、DPoP proof、实际 HTTP 方法和目标 URI。真实 JWS 编码／JWT 解析与 URI 规范化先由外部适配合同承担，符号元组不证明编码器正确。

| 阶段 | 产出的证据 | 准入条件 |
|---|---|---|
| `ParseProof` | `ParsedProof(req,proof,header,claims)` | 单一 DPoP 头、单一合法 JWT、所有当前适用字段存在；签名覆盖完整受保护头与载荷 |
| `CheckSignature` | `ProofSignatureValid(req,proof,jwk)` | 头内公钥验签，alg 为允许的非对称算法，typ 正确，jwk 不含私钥；不能把收到的 jwk 偷换成预先注册身份键 |
| `CheckRequest` | `RequestBound(req,proof)` | `htm` 等于实际方法，`htu` 等于按规范比较的请求 URI（忽略 query 与 fragment） |
| `CheckFreshness` | `FreshProof(req,proof)` | 按服务器窗口检查 `iat` **或**服务器管理的 nonce 时间；若服务器已提供 nonce，proof 必须携带且匹配 |
| `CheckToken` | `TokenValid(req,token)`、`TokenBindingValid(req,token,jwk)` | 可信令牌验证、`ath` 等于本次提交令牌的哈希，`thumbprint(jwk)` 等于已验证令牌的 `bound_jkt`，资源的 audience/scope 等授权条件满足 |
| `AcceptResource` | `Grant(req,token,proof)` | 本次适用的 13 门槛与令牌条件**全都**对同一个 `req/proof/token` 成立；不能输入自由布尔量 `all_checks_passed` 代替门槛 |

第 10 项门槛在服务器提供 nonce 时启用。第 12a/b 项在携访问令牌访问受保护资源时启用；D1 正是该场景，因此二者在 D1 中实际必需。§4.3 的检查允许以任意顺序执行，但 `Grant` 是合取后的终点。[RFC 9449 §4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)、[§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1)

**去重对照不是来源强制项。** D0 只有时间窗口，不启用 jti 去重，应允许查找同一 proof 在窗口内重复成功的反例。D1 在资源服务器上下文、目标 URI 与 jti 上使用共享原子账本；此作用域是本实验选择，另测不共享账本的双节点 D4。D2 在 D1 上加可复用的服务器 nonce；同一 nonce 下不同 jti 应可成功，同一 jti 不得重复。D3 关闭 D2 的 jti 去重，用来验证 nonce 本身不能替代去重。账本至少覆盖 proof 可接受窗口；在 D2 中须覆盖 nonce 生存期。只有验证这些前提和相同攻击者能力后，才可讨论 §11.1 的条件风险语句；“绝对无重放”不是来源结论。[RFC 9449 §11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1)

D1 的正例是合法请求可到达 `Grant`；每个适用门槛各有一个单独失效的拒绝反例，另测替换访问令牌、不同请求的成功证据混用、过期 proof、nonce 缺失、重复 HTTP 头、不同节点重复接受。修改 query/body 不能仅凭 DPoP 签名产生额外拒绝，因为该证明只覆盖方法和无 query/fragment 的 URI；应用可有额外完整性要求，但须单独建模。[RFC 9449 §11.7](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.7)

## 4. 工程依赖与交接判断

语义动作合同需要覆盖：时间步与窗口比较；`Provision` 的唯一初始化；按收到公钥验签但不赋予身份信任；可信令牌绑定证据；同一请求的条件门槛合取；原子去重账本；独立的一次性接受性质。收到公钥验签的**基础动作**现已实现，但其余动作仍未组成 DPoP 完整模型。每个新增算子要分别检查类型／拥有者／来源、可编译性、诚实轨迹、单门槛失效反例以及与原文的对应关系。完整模型能力未实现之前，第二层对未支持的来源条件应返回指明事实 ID 与原因的 `unsupported`，不能靠 LoRA 或检索文字掩盖。

六模块交接保留完整原文和上述来源条件。2026-09-23 的 [A/B/C 检索预览 v3](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v3.json) 在相同 24,000 字符查询预算、同一开发知识快照下，两份 RFC 各三路查询均未遗漏结构化事实；C 加入了 TOTP 4 个、DPoP 5 个建模问题，其余省略 ID 已记录。此预览没有模型或证明器调用，不能作为 RAG 提升建模质量的证据。两份 v5 输入仍未通过独立保真审核与任务充分性检查，不能进入正常生成组；既有协议的 `model_existing` 还需要冻结候选模型及来源合同。

## 5. 来源复核后的可实现模型合同

以下是对官方全文的再次核对和**拟采用的工程合同**，不是给 RFC 增添义务，也不是对 v5 候选签发独立保真结论。来源引文、候选事实 ID、条件和单项失效情形的逐项记录见[门槛矩阵 v1](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v1.json)。构建器复核候选、选段、父 RFC 的哈希和精确字符位置；逻辑解释仍需独立审阅。

| 来源已确定 | 模型决策（单独标记为实验配置） | 禁止的语义跃迁 |
|---|---|---|
| [RFC 6238 §3 R2/R4/R5、§4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-3) | T1 取共享秘密分支，固定 `X=30`、`T0=0`；每个 prover 首次配置一个凭据，多次会话复用该凭据 | 把“或”改成“且”；按每次会话重新换钥；把时间顺序当作秒数取整 |
| [RFC 6238 §5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2) | 验证方只使用自己的接收时间，窗口取当前与前一步；成功账本按凭据共享 | 失败也消耗 OTP；一次成功后拒绝所有未来不同 OTP；用理想项按步去重冒充短数字 OTP 的完整结论 |
| [RFC 9449 §4.3、§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3) | D1 只研究已绑定令牌的资源请求：13 个原子门槛与可信令牌条件在同一请求上合取 | 只用自带 JWK 验签就授予身份/访问；混用不同请求的门槛证据；把条件门槛删除 |
| [RFC 9449 §8.2、§11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1) | D2 允许有效的服务器 nonce 在多个不同 proof 中复用，严格去重由共享的 jti 账本承担 | 将 nonce 一次一用当成 RFC 要求；将“无额外重放风险”的条件句当成无条件安全定理 |

**TOTP 的动作与验收。** `Provision(P,V,C,K,X,T0)` 对同一个 prover 的初始配置最多一次，并约束不同 prover 的 K 不同；这个唯一初始化要由状态控制，不能仅靠每次生成新 K。`Generate(P,C,now)` 在主机数值层算 `T=floor((now-T0)/X)`，`Receive(V,P,C,otp,nowV)` 在验证方枚举当前/前一步。`AcceptOTP(V,C,T,otp)` 只能在凭据、匹配、窗口和未成功使用均成立时，与账本更新在同一原子状态迁移中发生。每一条事件必须引用同一个 C 和同一个匹配 T；攻击者提交的 T 不得充当验证方时钟。T1 用 `otp(K,T)` 的理想项，只验同一步一次性；T2 用短数字值，在有界时间区间记录 `(V,C,otp)` 的成功与可接受期限，并加入相邻步数值碰撞。T2 清理账本前必须证明已成功的该值不可能在仍开放的窗口再被接受。验收包括诚实成功、重复及并发至多一次、失败不消耗、未用前一步仍可接受、下一步新值可接受、越界拒绝，以及附录 B 的公开数值向量。T1 的独立 Tamarin 探针与数值适配层已有结果，但两者尚未合成为正式 L1→L2 模型。

**DPoP 的动作与验收。** 为同一 `(req,proof,token)` 产生 `ParsedProof`、`ProofSignatureValid`、`RequestBound`、`FreshProof`、`TokenValid`、`TokenBindingValid` 等具名证据；实现时每张证据必须携带请求和对象 ID。`Grant(req,token,proof)` 的产生规则要求[门槛矩阵](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v1.json)中的 1–9、11、12a、12b 全部通过；若该服务器已发 nonce，还要求 10。对本资源访问配置，12a/b 总是适用。13 个门槛各需单独移除或破坏的拒绝测试，另测换令牌、换请求拼接证据、过期、同 nonce 不同 jti、同 proof 重放和无共享账本的跨节点重放。D0 不启用 jti 去重，须允许窗口内重复 proof 的反例；D1 使用共享原子账本；D2 在 D1 上增加可复用 nonce；D3 关闭去重；D4 用两个独立节点账本。严格一次性仅能对指定账本配置下的 `Grant` 事件声称，不能推出整个 OAuth 流程或 RFC 所有部署均防重放。

**旧知识的来源冲突。** [旧 DPoP 草图](../../knowledge_base/verified_sketches-v2/families/oauth-dpop-resource-access/correct/model.spthy)在资源服务器接收规则里消费线性 `Challenge(tok,nonce)`；其[需求记录](../../knowledge_base/verified_sketches-v2/families/oauth-dpop-resource-access/requirement-ast.json)明写“此抽象中的 nonce 一次一用”。[语义 v3 目录](../../knowledge_base/semantic_sketches-v3/profiles.json)还将 `server_nonce_policy=single_use` 标为安全、`reusable` 标为故障。RFC 9449 §8.2/§11.1 则允许同一有效 nonce 在多份 proof 中使用；只有跟踪 jti 且在 nonce 生存期拒绝重复等前提下，才作出无额外重放风险的条件判断。旧草图可保留为其自定规则的历史对照，不能当作 RFC 忠实模型或 DPoP 的通用 RAG 建议。旧[来源映射](../../knowledge_base/verified_sketches-v2/families/oauth-dpop-resource-access/literature-mapping.json)写的是“授权服务器 nonce 必需且一次一用”，而模型规则是资源服务器发起挑战；这处角色范围也待单独审核。旧签名材料保持原样，新[开发目录 v2](../../artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v2.json)把该旧族 ID 映射为 DPoP 目标族，检索在排序前排除同族材料；[v2 检索证据](../../artifacts/layer1-handoff-20260923/rfc-rag-development-retrieval-v2.json)仅证明隔离路径和当前三张公开卡片的结果，不证明所有将来导入的卡片都语义适用。

**工程准入顺序。** 先实现唯一凭据初始化、时间步/窗口、收到的公钥验签与令牌信任分离、同请求证据合取、原子去重账本这些操作合同；每项同时给出合法成功轨迹和单点失效轨迹。然后固定 T1/T2、D0–D4 的输入、模型、攻击者能力和性质，分别运行数值/编码检验、语义动作编译、Tamarin、来源保真复核。只有完整 L1 输入通过独立来源审核、任务充分性检查且模型合同可执行，才能进入正常第二层生成 A/B/C；当前 v5 继续处于待审与不完整输入组，未获得训练正确标签或运行时准入。

## 6. 已落地的验签边界与剩余工程项

收到公钥验签现有一个独立的 `verify_received_signature` 动作：输入为签名、被签消息、请求中收到的公钥和网络来源密钥描述，输出类型为 `SignatureValid`。编译器对**实际收到的公钥**执行签名检查，不把它等同于预注册公钥；主机要求公钥与签名来自**同一次消息接收**，或保留该接收来源的内部延续状态。分别从两条消息接收后再拼接，甚至先放入同一状态，均被拒绝；从同一条接收消息的结构化字段投影则可保留此关联。这只是消息接收实例的绑定，尚不能替代“单一合法 DPoP 头／proof”的解析检查。`SignatureValid` 不能当作身份接受事件的 `Verified` 守卫，也不能在消息或初始状态里伪造。第一层到第二层的对齐按来源键的 `acquisition` 选择验签动作：明确 `network` 才匹配收到公钥验签；明确 `initial`、`registered` 或 `certificate` 才匹配原有注册密钥验签；未说明来源保持 `pending`。`verifies` 关系的机械对齐仅说明消息与签名项一致，收到公钥路径的原因标为 `signature_integrity_only`，**不签发身份信任**。

高层 `RequirementSemanticPlan` 现可用单独的可选 `signature_checks` 关系声明签名、随消息携带的公钥与本地 `SignatureValid` 结果；主机确定性生成类型及网络来源密钥描述，并要求动作计划实际完成签名产生和接收侧检查。原有 `authentications` 仍只接受已建立信任的密钥，`SignatureValid` 不能充当身份一致性目标的守卫。此声明是第二层可用的语义合同，尚未自动把第一层原文翻译为已审核的 `signature_checks`，也不自动生成整份动作计划。

两类签名关系现在都可成对引用第一层已审核的签名私钥 ID 和验签公钥 ID，避免主机派生名与来源对象名不一致；身份一致性目标也可成对引用来源中明示的运行/接受事件 ID。宿主仍负责类型、密钥归属和守卫检查，缺少一侧 ID、重名或跨对象别名会被拒绝。[合成签名计划](../../examples/layer1-structured-handoff/registered-requirement-plan.json)已机械对齐到六模块来源事实及原有动作计划，且能编译；其对齐报告仍不授予自然语言语义保真。DPoP v5 的来源事实尚未独立审核，不能仅因这些可引用字段存在就自动填充它们。

这项落地仅覆盖 DPoP §4.3(6) 中“用 proof 携带的 JWK 验签”的通用密码核心，尚未覆盖完整 JWS 受保护头、算法/`typ`/私钥字段合法性，也没有生成 `TokenBindingValid` 或 `Grant`。D1 必须继续阻断正常生成准入；不能把本段动作测试、来源位置重查或 T1 独立探针记成完整 DPoP/TOTP 模型通过。

下一批应按以下可核验依赖落地：先给 DPoP 的请求、proof、token 配同一对象 ID 和可信令牌验证边界；再实现 `ath`、JWK thumbprint 与已验证令牌 `bound_jkt` 的绑定、HTTP 方法/URI 与时间门槛；最后实现条件 nonce、原子 jti 账本和 13 个适用门槛的同请求合取。每新增一个门槛，分别测一个诚实成功轨迹与一个单门槛失效拒绝轨迹。TOTP 则先把 `Provision` 唯一初始化和服务器时间窗口接入正式语义动作，再接数值 T2 与碰撞/账本有效期，不能把理想 T1 证明外推到短 OTP 数值。上述检查仍须逐条对照[门槛矩阵](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v1.json)和来源正文；审核签名应由独立审阅者给出，而非由本次实现者自签。
