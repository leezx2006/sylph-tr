# RFC v11 来源核对与具体建模执行单

后续更正：DPoP 网络 proof JWK 的模块位置已在 [v12 候选](rfc-v12-network-key-reclassification-20260924.md)修正。本文列出的 v11 来源、任务与有界开发证据保留为历史版本；v12 没有自动取得语义审核、模型验证或生成准入。

2026-09-24 适配器更新：当前 TOTP 证据为[数值接受探针 v2](../../artifacts/layer1-handoff-20260923/totp-t2-numeric-acceptance-v2.json)、[三步 Tamarin 投影 v6](../../artifacts/layer1-handoff-20260923/totp-t2-formal-projection-v6.json)、[宽时间数值探针 v2](../../artifacts/layer1-handoff-20260923/totp-wide-time-probe-v2.json)与[Lean 算术报告 v2](../../artifacts/layer1-handoff-20260923/totp-wide-time-formal-v2.json)。此前报告仍留档，但相关旧版本绑定旧数值适配器哈希或未记录本次配置边界，下文相关段落应按历史证据阅读。验证器现在允许同一 prover 登记不同密钥的多个凭据；为保持按凭据分账的一次性语义，开发适配器额外拒绝任意两个凭据共用密钥。这是本地建模策略，不声称 RFC 6238 R5 强制每个凭据都使用不同密钥。T2 的单凭据 Tamarin 投影未证明多凭据行为；独立来源解释审核及任务准入仍未完成。

日期：2026-09-24。范围固定为 `totp_validation_core_shared_secret`（RFC 6238）与 `dpop_bound_resource_access`（RFC 9449）。本页审核 [v11 六模块候选](../../artifacts/layer1-handoff-20260923/real-source-review-v11/)，不改变冻结的 v10；是分析者的逐项来源解释和实施方案，**不是独立语义签署、正确输入标签或生成准入**。

补充的 [36 条陈述、9 条关系逐项裁决与建模交接](rfc-v11-source-to-model-adjudication-20260924.md)把每一条来源要求连接到第二层动作、主机门槛及正反例验收；本页保留执行状态与证据边界。

## 来源核对结论及剩余裁决

[v11 来源验证报告](../../artifacts/layer1-handoff-20260923/rfc-v11-source-verification-v1.json)把 RFC Editor 父文档、冻结选段、提案与草稿哈希、116 次片段引用重新绑定；TOTP 51 次、DPoP 65 次。这个数字只表示位置/字节复核。v11 唯一的语义结构改动是把九条 `depends_on` 关系的 `source.kind` 从 `original_explicit` 改为 `model_interpretation`，仍保留精确引文和支持陈述 ID。五条 TOTP、四条 DPoP 关系均须逐条审核其**边的含义**；引用本身不能批准边。来源陈述、六模块事实、原始模型输出和 v10 历史文件未改。参见 [RFC 6238 §3–§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-3)、[RFC 9449 §4.2–§4.3、§6–§7.1、§11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3) 与 [RFC 7638 §3](https://www.rfc-editor.org/rfc/rfc7638.html#section-3)。逐陈述的原文/候选解释见 [v10 裁决表](rfc-v10-source-decisions-and-model-bridge-20260924.md)；本页将其落到任务充分性和动作合同。

| 来源问题 | 当前裁决 | 必须保留的边界 |
|---|---|---|
| TOTP 的 R2、R5 | 本任务选择 R2 的共享 K 分支；R5 为**每个 prover**有独有 K。 | 不把“或”改成“两者同时成立”，也不要求每个会话换 K。配置流程是可信外部前提，不虚构协议轮次。 |
| TOTP 的 R1/R3、公式、R4 与时间范围 | 双方需知道或推导 Unix 时间；HOTP 是构件；`T=floor((time−T0)/X)`；同一 X；大时间值不得发生 32 位回绕。 | 双方时钟可有偏差；X/T0 的默认值与延迟窗口建议不能升格为所有部署的强制项。Unix 时间越过 2038 与计数器 `T>2^32−1` 是不同边界。 |
| TOTP 的重复提交/重复接受 | 同一步可重复**提交** OTP；首次成功后不得再次**接受同一 OTP**。 | 失败尝试不消耗 OTP；账本粒度和保存期须按验证凭据、数值及仍可匹配的窗口定义，不能简化成永久全局黑名单。 |
| DPoP 的收到公钥、已绑定令牌公钥 | proof `jwk` 是网络收到的验签材料；授权绑定值来自独立验证后的令牌或可信 introspection。 | proof 签名有效不等于令牌有效；网络 JWK 不能进入初始信任根。现有候选的 `proof_public_key` 虽标 `acquisition=network`，仍位于 `initial_trust` 栏，第二层适配必须显式纠偏，下一结构版本再迁移栏目。 |
| DPoP 的请求与检查清单 | 本任务是 DPoP 保护资源访问：本次请求的 DPoP proof、`Authorization: DPoP <token>`、`ath`、方法/URI、签名、时间和适用 nonce 一并检查。 | §4.3 “任意顺序”指清单内检查顺序，不允许任一失败后授权；混合 Bearer 模式不在此任务。`cnf.jkt` 需依 RFC 7638 计算收到公钥的指纹。 |
| DPoP 的 nonce、`jti` 与条件安全句 | 只有服务器先给 nonce 时才要求 proof 携带匹配 nonce；客户端 `jti` 唯一性是生成义务。服务器去重是选定部署的额外条件。 | 可复用的是 nonce，不是整份 proof；“无额外令牌重放风险”以前提“nonce 生命周期内跟踪并拒绝重复 `jti`”为限，不成为 D0 的无条件安全结论。 |

[v11 任务充分性报告 v6](../../artifacts/layer1-handoff-20260923/rfc-task-readiness-v6.json)保持两任务 `incomplete`。TOTP 的 12 项核心义务中，八项仍为未解决或当前表示不支持；新增项是原文 MUST 支持的宽时间计数，v5 曾漏列。DPoP 的 17 项核心义务中，六项当前表示不支持，另有一项是已映射但仍需单独核对的 proof 公钥信任边界；DPoP 的五项 profile 专属义务中有两项未映射或不支持。所有任务义务与九条解释关系仍须分别做独立语义审核，即使某个陈述的 `source_status=mapped` 也不例外。`source_review_needed` 是历史复核标志，合并了映射/表示缺口和显式信任边界；`independent_interpretation_review_needed` 及阻塞 ID 专门表示尚未签署的解释。报告还保留外部配置/时钟及 HTTP/JWT/令牌/nonce 合同。此前 [v5 报告](../../artifacts/layer1-handoff-20260923/rfc-task-readiness-v5.json)作为历史保留，不能用于声称当前任务义务完整。[v11 门槛矩阵](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v7.json)列 TOTP 五项、DPoP 十三项拟建模门槛，`machine_enforced=false`，不能当成可执行模型。

[v11 A/B/C 离线检索预览](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v10.json)绑定上述来源候选、门槛矩阵与未审核开发目录，固定 24,000 字符查询预算及全局 3/8/8 条知识选择上限。两案三路均无遗漏事实；DPoP 的 A 整体查询遗漏四条关系并逐项记账，B/C 保留全部关系。C 分别增加五、六个派生问题，但两案 B/C 的最终知识条目集合相同。这是零模型、零证明器调用的待审材料检索观测，不能证明 C 改善第二层建模，也不能提升真实案例准入。

## 第二层输入、可信边界和动作接口

每次调用把 `source_sha256`、`proposal_sha256`、六模块对象/事实/陈述/关系、任务 ID、部署 profile、未解决项、经审核知识卡及其哈希一起冻结。模型仅提出动作与所依赖的陈述/关系 ID；主机把动作编译成状态规则，并对来源、可用输入、类型、跨请求绑定和部署条件作确定性检查。`missing_information` 是正常结果：核心条件缺失或未能审核时停在该结果，不以 RAG 检索内容冒充 RFC 要求。

| 接口 | 输入/产物 | 来源与权限 |
|---|---|---|
| `Provision(P,V,C,K,X,T0)` | 同一凭据 C 的双方配置和唯一 K 登记；`X>0`。 | 可信配置适配器。须显示“选择共享 K 分支”，并拒绝不同 prover 共用 K、双方 X/T0 不一致。 |
| `Clock(P|V, now)` | 各自 Unix 时间与配置的漂移/接受窗口。 | 可信时钟适配器；只对选择的窗口作性质，不假设时钟天然相同。 |
| `GenerateOTP` / `SubmitOTP` / `ValidateOTP` | T1 理想 `HOTP(K,T)`；T2 有界数值 HOTP 的真实算法产物；提交可重复。 | 模型可选择合法动作，主机算 `T`、匹配窗口并检查消息/密钥可用性。 |
| `AcceptOTP(V,C,matched_step,value)` | 匹配、查账本、写账本、接受同一原子转移。 | 每次成功保留匹配时间步与数值；失败不写账本。缓存保存到该数值不再处于允许窗口，清除策略须经边界测试。 |
| `ParsedRequest(req,...)` / `VerifiedProof(req,proof,key)` | 同一 HTTP 请求、单个 DPoP JWT、公开 JWK 和验签证据。 | 可信解析/验签适配器；key 是收到的网络值，不能自证令牌绑定。 |
| `ValidatedToken(req,token,rights,bound_key,expiry)` | 令牌本次**字节值**、授权范围、可信 `cnf.jkt` 或绑定公钥。 | 可信发行方验证/introspection 适配器；与 proof 同一 `req`。`ath` 对提交的令牌值计算。 |
| `ServerNonceIssued(context,nonce,time)` / `Seen(context,uri,jti)` | 仅 profile 启用时提供服务器 nonce 与共享去重状态。 | D0 无去重结论；D1 为共享 `jti` 账本；D2 加服务器 nonce 时间；D3 删账本；D4 分节点不共享。 |
| `Grant(req,proof,token)` | 单一资源授权事件。 | 13 项适用检查、有效令牌、授权范围、proof 与令牌绑定全部通过后才能发生；启用去重时查重/写入与 Grant 原子化。 |

## 可执行顺序与验收证据

1. **冻结来源判定。** 对 36 条来源陈述、九条解释关系逐项记录“原文支持/仅分析推断/超出选段/不适用”，记录精确源 span、候选哈希与异议。分别签来源解释和本任务充分性；不改原始模型错误记录。先把 `proof_public_key` 投影为未受信的网络键，并为双方参数相等、令牌绑定来源补显式合同。
2. **接 T1 与 D0 的正式输入。** T1 走 `Provision→Clock→Generate/Submit/Validate→Accept`；D0 走 `ParsedRequest+VerifiedProof+ValidatedToken→13 项适用合取→Grant`。主机拒绝缺少任何必要可信证据、跨 `req` 拼接、错 K/错 X/错 `ath`/错 `cnf.jkt`。现有 [DPoP 门槛探针](../../src/sylph_tr/verification/dpop_resource_gate.py)已增加 RFC 7638 JWK 指纹路径，但仍需真实 HTTP/JWT/令牌验证适配器。
3. **接 T2 与 D1–D4。** T2 使用 RFC 4226 HOTP 算法和 RFC 6238 向量、边界与碰撞样例；D1/D2 用共享原子账本，D3/D4 作为负控。六模块陈述 ID、动作 ID、编译规则、Tamarin 事件和性质 ID 要有双向映射，不能只把探针结果贴到生成输出上。
4. **做正反例验收并留档。** TOTP：合法成功、失败后重试、首次成功后拒重、不同 prover 同 K、参数不一致、窗口、相邻/隔步数值碰撞、并发提交、2038 Unix 时间与宽计数器分别测。DPoP：合法资源访问、十三项逐项破坏、换令牌或绑定键、跨请求拼接、nonce 有/无/过期、同 nonce 新 `jti`、重复 `jti`、D3/D4 预期重放。每例记录来源/提案/动作/模型/配置哈希、证明器版本和原始结果；成功可达与负控必须同时出现。
5. **分账评测。** 实际第一层输出组保留失败和冲突；经独立审核且任务充分的正确输入组再跑 A/B/C，固定同一输入、模型、知识快照和预算。现阶段正确输入真实组仍为 0；两组不能互相补算。T2 数值探针与 DPoP 有界状态探针只能证明各自已形式化的场景，不能证明完整 RFC 一致性。

TOTP 的[三步数值证明 v5](../../artifacts/layer1-handoff-20260923/totp-t2-formal-projection-v5.json)现绑定 v11 来源候选、任务充分性 **v6** 与当前数值适配器哈希，并重跑真实 Tamarin：标准值、连续碰撞、隔步碰撞三组各七条引理通过，跳过已用值检查的负控找到重复接受轨迹。v4 保留为绑定旧任务清单 v5 的历史记录；新报告明确把宽时间计数列为未覆盖范围。它只覆盖三个时间步和列出的数值模式，不能证明无限时间、宽时间计数、HOTP 密码学性质或配置流程。

DPoP 的[有界重放证明 v4](../../artifacts/layer1-handoff-20260923/dpop-resource-replay-projection-v4.json)已绑定 v11 来源候选、任务充分性 v6 与当前门槛适配器哈希，并重跑真实 Tamarin：D0–D4 共 12 条状态引理通过，删除去重账本的负控找到重放轨迹。旧 v2/v3 报告保留；v2 绑定 JWK 指纹路径修改之前的代码，v3 绑定畸形 URI 处理修复之前的代码，均不能验证当前适配器。TOTP v4 与 DPoP v4 的 `source_to_model_mapping_reviewed=false` 与 `task_readiness_status=incomplete` 明确表明：开发探针没有完成六模块到动作计划的正式接线；DPoP 证明只覆盖假设门槛已通过后的有界重放状态，未证明 13 项检查已编译进 Tamarin `Grant`。

TOTP v5 与 DPoP v4 的报告都已绑定当前任务清单 v6，但有界投影均未证明完整来源到动作的正式接线。尤其 TOTP v5 的三步场景不包含大于 32 位的时间计数，不能因其引理通过而把该强制义务标为已验证。后续正式模型须单列宽计数器边界，并将来源、动作、编译规则和证明事件连成可复核映射。

[v6 绑定的宽时间数值探针](../../artifacts/layer1-handoff-20260923/totp-wide-time-probe-v1.json)已经实际运行当前 HOTP/验证器适配器：`T=2^32+1` 不按 32 位回绕，首次成功后第二次提交被拒。该证据只针对固定公开测试密钥和选定参数，`formal_model_verified=false`；它补数值边界，不填补上述形式化接线缺口。

[宽时间 Lean 算术投影](totp-wide-time-formal-20260924.md)现独立核查自然数时间步公式、具体宽计数器和 32/64 位边界，并绑定现有数值探针与任务清单 v6。它没有证明 Python 实现与 Lean 模型等价，也未将宽计数器接入 T2 Tamarin 接受规则；T2 v5 的排除项和两任务 `incomplete` 状态保持不变。

当前无需用户另写新协议需求。待独立审核的具体对象已固定为 v11 候选、逐陈述解释和任务充分性；我们可以继续完成形式模型接线与测试，但在审核记录和适配证据齐备前不得把这两案标成“已核准的正确输入”。
