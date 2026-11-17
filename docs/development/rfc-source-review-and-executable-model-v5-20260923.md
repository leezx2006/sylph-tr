# TOTP / DPoP：来源核对与具体建模交接 v5

日期：2026-09-23。本版把 [v4 核对](rfc-source-review-and-executable-model-v4-20260923.md)指出的 TOTP 缺失上下文补成独立的 [v8 六模块候选](../../artifacts/layer1-handoff-20260923/real-source-review-v8/)。v7 及更早的输入不改写；DPoP 在 v8 与 v7 逐文件相同。以下是**分析者的来源解释与模型设计**，不是第二位审阅者的签字，也不是已运行的协议证明。v8 的 `accepted`、`independent_semantic_review`、`runtime_admission_granted`、`normal_generation_eligible` 均为 `false`。

本次固定两个有边界的任务：`totp_validation_core_shared_secret`（已配置共享秘密的验证）和 `dpop_bound_resource_access`（携带 DPoP 绑定令牌的资源请求）。它们均非对应 RFC 的全文模型。v8 的 TOTP `source_sha256=fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b`，`proposal_sha256=19b4e800fd1348470401ad1874b730f6ef358f9fbc8e1e3796d00233658fb415`，`draft_sha256=e884a142f4293e655d03353b4559cab695a25f1a42c78577391234ec17aa941b`；审核意见必须绑定这三项，不能移用到旧候选。

[限定任务准入清单](rfc-task-readiness-v1-20260923.md)进一步把本页的来源义务、字段范围待审、模型未实施和外部可信边界分开列账；[逐项来源复核与建模合同 v6](rfc-task-source-verification-and-model-contract-v6-20260923.md)给出每项对应的实现边界。它们是待独立确认的分析者提案，不签发真实 `audit.task_scope`。

## 来源核对结论

[v8 构造器](../../tools/evaluation/prepare_rfc_source_candidates_v8.py)从冻结的 RFC 6238 父文本截取四段原文，逐段保存父文档字符范围及选段范围。[门槛矩阵 v4](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v4.json)绑定 `source → statement → fact → proposed evidence`；`machine_enforced=false` 表示目前只是可审查的实现合同。原文、事实和建议方案必须分开读：

| 来源及强度 | v8 陈述 → 六模块事实 | 来源允许的判断；仍需的建模工作 |
|---|---|---|
| [RFC 6238 §3 R1](https://www.rfc-editor.org/rfc/rfc6238.html#section-3)，MUST | `r1_current_unix_time_requirement` → `current_unix_time_requirement` | Prover 与 Verifier **知道或能推导**当前 Unix 时间；二选一关系保留。Prover 时间精度影响时钟同步频率，但 RFC 这句话本身未给固定同步周期。T1 尚未实现真实时钟和同步，不能称已验证 R1。 |
| [RFC 6238 §3 R3](https://www.rfc-editor.org/rfc/rfc6238.html#section-3)，MUST | `r3_hotp_building_block` → 既有 `totp_computation` | HOTP 是 TOTP 的构件。理想函数 `otp(K,T)` 只作 T1 抽象；T2 必须以 HOTP 数值适配器及公开向量核对。 |
| [RFC 6238 §5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)，SHOULD／RECOMMENDED | `validation_delay_window_recommendation` → `validation_delay_window_policy` | 验证系统通常应设可接受传输延迟窗口，并考虑接收时刻及窗口内过去时刻；最多一步网络延迟是建议。更宽窗口增加攻击窗口。不能把“当前步＋前一步”冒充每个部署的 MUST。 |
| [RFC 6238 §5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)，RECOMMENDED | `default_time_step_policy_statement` → `default_time_step_recommendation` | 30 秒是**默认值建议**，不是任意部署都必须使用的 X；本实验选择 X=30，须标为配置。 |
| [RFC 6238 §3 R2/R4/R5、§4.2、§5.2](https://www.rfc-editor.org/rfc/rfc6238.html)，MUST／MUST NOT 等 | v7 的共享秘密备选、相同 X、每 prover 唯一秘密、时间公式、成功后同一 OTP 拒绝 | v8 保留这些既有来源绑定。秘密唯一的作用域是 prover，而非每次会话；重复拒绝作用于**已成功接受过的同一 OTP**，不是从此拒绝所有值。 |
| [RFC 9449 §4.2–4.3、§7.1、§11.1](https://www.rfc-editor.org/rfc/rfc9449.html)，不同强度与条件 | DPoP v7 事实与 13 项接收检查 | v8 不重写 DPoP。客户端 `jti` 生成与服务器可选去重分别建模；`Authorization: DPoP` 提交义务与 proof 接收检查分别建模；条件性防重放论断不能改为无条件保证。 |

这解决了“选段缺少 R1/R3、窗口上文和默认值”的**来源覆盖缺口**，并没有解决所有语义和表示缺口。TOTP v8 审计仍有 44 个未解决字段/作用域及 16 个任务阻断目标；每项还需判明是来源未规定、表示不支持，还是提取遗漏。三项新增事实和四项陈述的独立逐字段解释审核均未签署。DPoP 的 §7.2 混合 Bearer/DPoP 降级场景不在当前任务内；如果评测改为混合部署，须另建来源版本。

## 可执行模型的输入与规则

下表是拟实现的最小合同，命名是**模型设计**，不是 RFC 原文用语。所有接受事件必须有合法成功轨迹，不能靠拒绝一切来满足安全性质。

| 模型 | 输入/状态 | 接受前必须成立 | 成功时的原子动作 |
|---|---|---|---|
| T1 理想 TOTP | 稳定的 `Prover, Verifier, Credential, K, X`；已配置共享 K 分支；双方的时间知识/抽象时间步；服务器配置的当前步及允许过去步；`Unused(Verifier,Credential,T)` 线性资源 | 凭据对应同一 prover；不同 prover 的 K 不同；双方用相同 X；Verifier 从自己的时间求候选步；收到的步数不被当作可信输入；`otp(K,T)` 匹配；该步尚未成功接受 | 消费 `Unused`，发出 `AcceptOTP(Verifier,Credential,T,OTP)`。失败保持资源。T1 不证明真实时间取整、HOTP 或数值碰撞。 |
| T2 数值 TOTP | T1 的凭据与窗口，加 `T0`、正数 X、足够宽的整数步数、HOTP 数值适配器及成功值账本 | `T=floor((nowV-T0)/X)`，对当前及配置允许的过去步计算候选数值；按预先固定的顺序处理同一数字匹配多个步；已成功值在仍可匹配期间不得再次接受 | 原子写入 `(Verifier,Credential,OTP)` 的成功记录并发出接受事件。账本淘汰前须证明旧值不再可匹配；不宣称 RFC 要求永久数字黑名单。已有单进程 Python 开发模型，尚无对应 Tamarin 编译或证明。 |
| D0 基线 DPoP | `(req_id,proof_id,token_id)`；可信的 `ValidatedToken`；HTTP/JWS/JWT 解析证据；资源服务器时效配置 | 同一请求满足矩阵中的全部适用 proof 检查、令牌有效性/授权及键绑定；曾发 nonce 时检查 nonce；`ath` 绑定本次令牌 | `Grant(req,proof,token)`。本变体不缓存 `jti`，故在有效窗口内可出现同一 proof 重放。 |
| D1–D4 去重对照 | D1 共享原子 `jti` 账本；D2 再允许复用有效 nonce；D3 去掉账本；D4 改为两个独立账本 | D1/D2 在所声称的上下文和有效期内核查 `jti` 未用；D3/D4 不得享有跨请求或跨节点唯一性结论 | D1/D2 将检查与记录合成一次状态转移；D0/D3/D4 保留预期反例。 |

T1 中“每 prover 一次注册权”、服务器窗口选为“当前步＋前一步”、同凭据成功数值账本及 D1 共享原子状态，均是显式**实验/部署选择**；R1 仅要求时间可知或可推导，不能由这些选择推出时钟同步已正确。T2 中 X=30、T0=0 是本实验配置。DPoP 的可信令牌边界必须由签发/验证适配器提供，不能从 proof 自带 JWK 或请求自报 `bound_jkt` 生成。DPoP 的 HTTP body 完整性、混合 Bearer 降级和“`jti` 碰撞概率可忽略”的数值证明均不属于这些符号模型的结论。

## 实现及验收门槛

1. **审核来源。** 独立审阅者逐字段核对 v8 四段新增原文、R2/R4/R5 及 DPoP 条件句，记录主体、对象、条件、强度、备选关系、作用范围和不适用范围，并绑定本版三个哈希。发现遗漏时新建 v9，不覆写 v8。来源审核与任务充分性分别签结论。
2. **实现主机门槛。** 先将 T1 的配置唯一性、时间可得性抽象、窗口和原子成功消费编译为状态规则；再实现 T2 数值适配及碰撞账本。DPoP 先建立同请求 ID 和可信令牌输入，再加入解析/签名/`ath`/键绑定/时效/条件 nonce 的证据，最后把全部适用检查合取到 `Grant`。六模块产生动作计划，主机检查和编译；RAG 仅提供有适用条件的知识卡，不能填成来源事实。
3. **同时验正反例。** TOTP 必须有诚实接受、失败不消耗、成功后同值重复拒绝、并发至多一次、下一时步新值可用、过期拒绝；T2 再覆盖公开数值向量、相邻步数字碰撞和过早账本淘汰。DPoP 必须有合法 `Grant`；逐个移除适用门槛时使相应错误成功可达，另验跨请求拼接、换 token、缺 nonce、过期、同 nonce 新 `jti`、同 proof 重放及双节点独立账本。
4. **分别报告证据。** 记录候选与来源哈希、模型/适配器/编译器版本、攻击者能力、Tamarin 结果、正反例和审阅结论。现有 T1 有界抽象证明与 [T2 数值接受开发探针](../../artifacts/layer1-handoff-20260923/totp-t2-numeric-acceptance-v1.json)分开：后者复用已核对的 HOTP/时间步计算，完成单进程状态下 10 项正反例与异常原子性检查，但**不是**形式化模型或线上服务。T2 到 Tamarin 的状态连接、D0–D4 可执行模型和正式六模块→动作→Tamarin 路径尚未完成。`verified` 仅对应实际运行的模型与性质。

[v8 A/B/C 离线预览](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v7.json)显示两份案例各三路均未在查询投影中遗漏事实，新增三项 TOTP 事实可见于查询；预览入口复核父 RFC 字符范围。它没有调用模型或证明器，也没有证明检索收益。两份案例仍只进入不完整输入/拒绝行为评测组；既有协议的 CLI 比较只保存检索结果，不导出生成请求。只有独立来源审核、任务充分性、主机门槛、正反例和目标解释通过后，才可考虑正常生成评测。
