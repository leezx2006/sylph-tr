# TOTP / DPoP：来源核对与建模决策检查点

日期：2026-09-23。本检查点复核官方 RFC 的关键段落，并把已有 [v5 六模块候选](rfc-source-bound-candidates-v5-20260923.md)、[来源门槛矩阵](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v1.json)和[模型合同](rfc-source-to-model-contract-20260923.md)合成两份可实施的固定范围。它是分析者核对记录，不是独立保真签署，也不授予生成或训练准入。

最新逐项结论与实施顺序见[来源核对与可执行建模方案 v2](rfc-source-review-and-model-plan-v2-20260923.md)。v2 绑定 DPoP v6 候选及[门槛矩阵 v2](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v2.json)，单列客户端 `jti` 生成义务；本页和矩阵 v1 保留历史版本。

后续已发布[建模方案 v3](rfc-source-review-and-model-plan-v3-20260923.md)，将 §7.1 的 DPoP `Authorization` 提交方式纳入 v7 来源候选。本页的“最新”指当时 v6 检查点；现以 v3 为当前实施参考。

## 来源核对：什么能作为约束

| 来源与强度 | 本次确认的含义 | v5／当前模型状态 |
|---|---|---|
| [RFC 6238 §3 R2](https://www.rfc-editor.org/rfc/rfc6238.html#section-3)，MUST | prover 与 verifier 共享秘密，**或**掌握产生共享秘密的秘密变换。 | v5 保存二选一；所选 T1 只采用共享秘密分支。不能断言两支同时发生。 |
| [RFC 6238 §3 R3–R5、§4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2)，MUST／算法定义 | HOTP 是构件；双方采用相同的 X；每个 prover 有唯一秘密；`T=floor((UnixTime-T0)/X)`，实现要支持超过 32 位的 T。 | v5 保存来源文字；T1 只用理想 `otp(K,T)` 和三个抽象步。现有数值向量探针与 T1 尚未合成正式模型。 |
| [RFC 6238 §5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)，SHOULD／RECOMMEND／MUST NOT | 接收方应设传输延迟窗口，推荐至多往前一步；同一 OTP 可以重发，但首次成功后不能再次接受它。 | “当前＋前一步”是选定的推荐配置；一次性接受必须由共享原子状态保证，失败不能消耗。 |
| [RFC 9449 §4.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2)，MUST | 每份诚实 proof 的 `jti` 在同一上下文和有效窗口内应具备可忽略的重复概率；`iat` 是必需字段。资源请求还需要 `ath`；服务器提供 nonce 时需要 `nonce`。 | v5 只检查了字段存在性；[v6 待审候选](rfc-source-bound-candidates-v6-20260923.md)已单列客户端生成义务，但仍 `unsupported`、未编译。不能从服务端可选去重反推客户端可复用 `jti`。 |
| [RFC 9449 §4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)，MUST；URI 规范化为 SHOULD | 接收服务器执行 12 个编号要求；末项含两项检查，共 13 个原子门槛。第 10 项取决于已发 nonce，第 12a/b 项取决于资源访问并携令牌。检查顺序可变。URI 的语法及 scheme 规范化属于 SHOULD，不应无条件提升成 MUST。 | v5 的 13 个来源谓词均有位置记录，但 `machine_enforced=false`。D1 固定为资源请求，第 12a/b 项必需；具体 URI 比较策略仍须在适配器配置中声明。 |
| [RFC 9449 §7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1)，MUST NOT | 资源服务器只有在 proof 检查、令牌及公钥绑定检查均成功后才能授予访问。 | v5 保存合取要求，尚无可执行的同请求 `Grant` 守卫。收到的 JWK 验签只能产生签名有效证据，不能产生令牌可信或身份认证。 |
| [RFC 9449 §11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1)，MUST／可选机制／条件结论 | proof 只能在有限时间内接受；服务器**可**存储 `jti` 防重放。nonce 可复用；“无额外 token 重放风险”依赖跟踪 `jti` 且在 nonce 生存期拒绝重复。 | D0 不启用去重作为反例配置；D1/D2 启用共享账本。不可把去重写成所有部署的 RFC 强制项，也不可把条件句写成无条件安全定理。 |

这份核对限于所列关键段落和当前两个固定任务，不能用已有 35 条来源记录声称两份 RFC 全文覆盖。哈希与字符位置确认材料对应性；字段含义和模型保真仍须独立审阅。尤其要把“原文明确但表示不支持”同“原文没有规定”分开：TOTP 时间公式和 DPoP 检查合取属于前者。

## 固定建模方案与来源边界

**T1：已配置凭据的理想 OTP。** 固定 prover `P`、verifier `V`、凭据 `C`、共享 `K`、`X=30` 秒、`T0=0`、零漂移及验证方当前步／前一步窗口。这些参数和单次可信注册权是**实验配置**；RFC 要求每个 prover 的秘密唯一，但没有规定同一 prover 一生只能配置一次，也没有规定本项目的注册流程。`Provision` 用稳定身份和线性注册权产生 `CredentialP(P,C,K)`、`CredentialV(V,P,C,K)`；`Generate` 根据本机时间求步数；`Receive` 只接收账号和 OTP；`Accept` 按服务器时间匹配并在同一个原子迁移中消费 `(V,C,T)` 的未用许可。失败保持许可，下一步新 OTP 仍可成功。现有稳定身份 Tamarin v3 只覆盖三段抽象时间和理想 `otp(K,T)`，不能证明数值时钟、截断碰撞或完整 RFC 保真。

**T2：数值 OTP。** 在 T1 的接口上接入 `HOTP(K,T)` 的数值适配器，使用 RFC 6238 附录 B 向量核对 SHA-1/256/512 输出，单测秒数和 T 各自跨越 32 位边界。短数字值可能在不同步碰撞，因此服务器应在该凭据的仍可接受窗口内记录**已经成功接受的数值**，规定一个值匹配多个候选步的处理顺序，并在清理账本前证明旧成功值已不可能再次匹配。该记录策略是为落实来源的一次性接受要求而提出的模型决策，不能当成 RFC 指定的存储算法。

**D1：已绑定令牌的资源请求。** Client、AuthorizationServer、ResourceServer 分开。授权服务器发行与资源服务器可信验证在第一版作为明确的外部边界，`ValidatedToken(token, bound_jkt, expiry, audience, scope)` 不能来自请求自报字段。每个 `Check_i(req,proof,token)` 必须绑定同一三元组；收到的 `jwk` 只能用于 proof 签名检查，之后还要比较 `thumbprint(jwk)` 与**已验证令牌**中的绑定键。`Grant(req,token,proof)` 只在 13 个当前适用门槛、有效令牌、授权条件全部成立时产生。真实 HTTP/JWS/JWT 解析、`ath` 的 ASCII+SHA-256+base64url、JWK 指纹和 URI 规范化由各自适配合同验证；符号项不证明这些编码细节。诚实客户端每次新请求生成新的 proof/jti，即使 D0 服务器不保存去重记录。

**D0–D4 对照。** D0 只做时间窗口与绑定，预期存在窃取并重放同一 proof 的轨迹。D1 增加共享原子 `(server-context, target-URI, jti)` 账本；D2 在 D1 上加入可复用 nonce，并保持同一 proof 不可重复接受；D3 去掉 D2 的去重以检验 nonce 单独不足；D4 将 D2 改为两个不共享账本的节点，以检查跨节点重复接受。账本键和保留期限是实验选择：至少覆盖 proof 接受窗口；D2 还覆盖 nonce 生存期。只有在固定相同攻击者能力与资源访问语义后，才能比较这些配置的重放轨迹。

## 逐项实现与验收

1. **来源输入：** 为上述每个来源约束保存 `RFC 段落 → 原文范围 → L1 事实/陈述 ID → 规范强度 → 适用条件`。补入 DPoP 的诚实 `jti` 生成唯一性；检查 TOTP 的 HOTP 构件和大 T 要求在交接对象中可追踪。未知原因标记为选段缺上下文、来源未规定、表示不支持或提取错误。
2. **操作合同：** T1 先实现稳定身份注册、服务器时间窗口及原子成功账本；T2 再接数值输出与碰撞规则。D1 先实现同请求对象 ID、收到公钥验签和可信令牌边界，再接 `ath`／指纹、方法／URI／时间、条件 nonce、原子 `jti` 账本与合取 `Grant`。每个操作区分来源要求和实验配置。
3. **反例优先的模型验收：** T1/T2 各需诚实成功、重复及并发至多一次、失败不消耗、仍有效前一步可接受、下一步可接受、过期拒绝；T2 加碰撞和边界数值。D1 每个适用门槛单独失效都不得 `Grant`，另测换令牌、跨请求拼接证据、无效签名、过期、同 nonce 不同 jti 与两节点重放。性质不能仅靠限制句直接排除坏轨迹，需有改变一个守卫便出现反例的对照。
4. **准入：** 来源逐字段审阅、任务充分性、语义动作编译、诚实轨迹、负例和 Tamarin 结果分别记录。现有 v5、T1 探针及检索预览尚不足以签发完整模型的 `reviewed_correct`、正常生成 A/B/C 或 RFC 安全结论。既有协议仍按 `model_existing` 冻结输入与候选模型。
