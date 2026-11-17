# DPoP 真实候选：§4.3 检查清单的来源与任务充分性探针

本页以 [RFC 9449 §4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)、[§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1) 和冻结的[分析者候选 v2](../../tests/fixtures/rfc_v22_dpop_network_key_candidate_v1/README.md)为对象，固定任务为“已绑定访问令牌的资源访问”。它是**分析者缺口定位**，不是独立来源解释签署、任务范围审核或生成准入。v2 提案哈希为 `43ee4a489a6ee4a823ad5f3c948ba02daae070f9465f186a54580418e1cf5fa6`。

2.1 原始提取把整份 §4.3 清单放在 `source_0022`；因此 `fact_local_check_dpop` 只有“满足全部规则”的概括谓词。为了逐条定位，本页只读生成[提取 2.2 的 72 段来源目录](../../artifacts/layer1-handoff-20260924/rfc-v22-dpop-source-catalog-v1.json)，目录哈希 `667890d07ff37a82cbc7307ccf6aeb70b8528c3a44eed325753e46e0f290ea23`。这不是一次新模型提取。2.2 的 `source_0037` 等 ID **不能直接替换** 2.1 候选中的旧 ID；需要新版本提案和重新审核。

| RFC §4.3 门槛 | 2.2 来源段 | v2 当前结构 | 为本任务还缺什么 |
| --- | --- | --- | --- |
| 1：最多一个 DPoP 请求头 | `source_0037` | 总括 `fact_local_check_dpop` | 单项检查及失败阻断。 |
| 2：单个格式良好的 JWT | `source_0038` | 同上 | 解析结果须绑定本次请求。 |
| 3：所有必需 claims | `source_0039` | 同上 | 逐项必需性及条件 claims，不能只做字符串存在。 |
| 4：`typ=dpop+jwt` | `source_0040` | 同上 | 单项检查。 |
| 5：`alg` 为允许的非对称签名算法 | `source_0041` | `fact_operation_verify_dpop` 仅说明 JWS 验签 | 算法注册、支持与本地策略检查，不得接受 `none`／对称算法。 |
| 6：用 proof `jwk` 公钥验签 | `source_0042` | `fact_operation_verify_dpop`＋交互模块的 `fact_key_client_public` | 验签证据须绑定同一 proof；该收到的公钥不自带身份信任。 |
| 7：`jwk` 不含私钥 | `source_0043` | 有公钥对象，无独立检查 | 显式拒绝私钥材料。 |
| 8：`htm` 等于本次请求方法 | `source_0044` | 总括检查 | 方法与同一请求 ID 的比较。 |
| 9：`htu` 等于本次目标 URI，忽略 query／fragment | `source_0045` | 总括检查 | URI 比较合同；规范化是另列的 SHOULD，不能升为无条件 MUST。 |
| 10：仅在服务器提供 nonce 时比较 | `source_0046` | 总括检查及 nonce 对象 | 已发 nonce 的来源、适用上下文和条件分支。 |
| 11：创建时间在可接受窗口 | `source_0047` | 总括检查 | `iat`／服务器 nonce 时间的可信输入与窗口策略。 |
| 12a：`ath` 等于本次提交令牌的哈希 | `source_0048` | `fact_local_check_resource_access` 总括谓词 | 对令牌**值**做 ASCII→SHA-256→base64url，并绑定同一请求。 |
| 12b：proof 公钥与令牌绑定键一致 | `source_0048` | 同上；proof 公钥已标为网络输入 | 从已验证令牌或可信 introspection 取得绑定键，不能由 proof 自报。 |

原文列出 12 个编号，第 12 项有两项并列检查，因此本任务按 **13 个原子门槛**验收。§7.1 还要求资源服务器收到 proof，完成上述检查和令牌键绑定，并且只有全部成功才可授权；`Authorization: DPoP <token>` 的传输与 token68 解析也需适配。候选的 `fact_local_check_resource_access` 目前只是总括文字，不等于 13 项已经进入语义动作、Tamarin 规则或 `Grant` 守卫。

[可复现的逐项探针](../../tests/fixtures/rfc_v22_dpop_atomic_gate_probe_v1.json)把 2.2 原文切片与冻结的 v2 候选绑定，报告哈希 `3a891ccc861a6d5b6758053663b89e4a32f6e8ba16a8d5203885233f230d88d9`。就**第一层候选到第二层动作计划的接线**而言，结果是 **13 项来源门槛、0 项独立 local check、1 项单独的验签 operation、0 项经验证的授权守卫**。验签 operation 对应第 6 项的一部分，因此不能说 13 项全部都没有任何结构；但它没有证明验签失败会阻止资源授权。另有[开发用资源端门槛适配器](../../src/sylph_tr/verification/dpop_resource_gate.py)及单项失败测试，它接受可信解析、验签和令牌结果作为输入，尚未从此候选经第二层编译生成，不能用其测试通过填补这条接线。探针拒绝被改动的来源目录或候选版本，不把 2.2 来源 ID 偷换进 2.1 提案。它是分析者交叉表，逐项语义解释仍待独立审核。

**下一步实施**：先把上述每项对应到独立的来源陈述／局部检查或明确的外部解析合同，保持第 10 项条件性和第 12a/b 项的同请求、可信令牌前提。随后让主机逐项检查“该项失败则不能授权”，再验证一条合法成功轨迹和 13 条单项破坏反例。§11.1 的服务器 `jti` 跟踪是可选部署选择，应在 D0（不跟踪）与 D1（跟踪）分别建模；不能让“能验签”或“nonce 可复用”替代防重放条件。整个过程保留原始失败、v1、v2 和新版本哈希分账。
