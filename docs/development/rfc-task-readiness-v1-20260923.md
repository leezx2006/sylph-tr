# RFC 真实案例：限定任务的来源与建模准入清单 v1

日期：2026-09-23。[可重建清单](../../artifacts/layer1-handoff-20260923/rfc-task-readiness-v1.json)由 [v8 来源候选](../../artifacts/layer1-handoff-20260923/real-source-review-v8/)和[门槛矩阵 v4](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v4.json)生成，逐项带原文位置、事实/陈述 ID、提案及草稿哈希。它是分析者为 `totp_validation_core_shared_secret` 和 `dpop_bound_resource_access` 提出的**审核清单**，不是 `audit.task_scope`、独立语义签字、完整 RFC 覆盖表或运行时准入凭据。旧审计里的 `complete_protocol_model` 阻断结论保留，不能直接改名为这两个较窄任务的通过结论。

[逐项来源复核与建模合同 v6](rfc-task-source-verification-and-model-contract-v6-20260923.md)说明每条核心义务的原文含义、候选缺口、T1/T2 与 D0–D4 的具体状态和反例；本文的计数以机器清单为准。

| 限定任务 | 核心来源义务 | 原文陈述仍未映射/不支持/未解决 | 字段是否必需仍待范围审核 | 拟议模型门槛已实施 | 明示跨模块关系 |
|---|---:|---:|---:|---:|---:|
| TOTP 已配置共享 K 的验证（T1/T2） | 11 | 7 | 10 项义务含未知字段 | 0/11 | 0 |
| DPoP 绑定令牌资源访问（D0–D4 的共同路径） | 16，其中 13 项接收检查 | 6 | 16 项义务含未知字段 | 0/16 | 0 |

“字段范围待审”不是又一组自动阻断：例如 DPoP 检查的 `on_success` / `on_failure` 在当前片段中未逐项声明，但共同的 §7.1 接受规则可能提供跨陈述约束。审核者应逐字段决定它是否为本任务必需，或能否从明确的其他陈述合法关联；不能仅因该字段为空就说 RFC 未规定，也不能自行补成已知。报告中的 `machine_enforced=false` 取自门槛矩阵，表示这些门槛尚未接入正式六模块→动作→Tamarin 路径；T1 形式化开发探针和 T2 Python 数值探针不改变这个状态。

TOTP 的 7 项来源阻断是共享秘密的“或”备选、双方相同 X、每 prover 唯一秘密、整数时间公式、当前 Unix 时间、HOTP 构件以及验证延迟窗口。此处“阻断”主要指**候选表示/映射尚不足**，并非 RFC 原文没有这些要求。[RFC 6238 §3–§5.2](https://www.rfc-editor.org/rfc/rfc6238.html)给出了依据。30 秒默认值作为建议单列，不升级成全部部署的强制条件；本实验选择 X=30 属显式配置。T1 抽象不证明 R3 的数值 HOTP，T2 的正式模型仍需把数值计算与接受状态接上。

DPoP 共同路径的 6 项来源阻断是条件 nonce 检查、第 12a 项 `ath`、第 12b 项令牌公钥绑定、诚实客户端 `jti` 生成、绑定令牌的 `Authorization: DPoP` 提交方式，以及所有适用检查合取后才 `Grant`。[RFC 9449 §4.2–§4.3、§7.1](https://www.rfc-editor.org/rfc/rfc9449.html)是当前选段依据。第 1–9、11 项虽然已有映射，仍须接入同请求的证据链；映射本身不是实施或保真审核。

D1/D2/D4 的服务器 `jti` 跟踪及 D2/D3 的 nonce 复用另列为**变体义务**，不冒充 D0 的强制基线。变体中“在 nonce 生命周期内跟踪并拒绝重复 `jti` 时没有额外 token 重放风险”仍为条件性未解决陈述；“nonce 减少重放机会”当前未映射。这两项不能被抹去，也不能改写成所有部署都必须缓存 `jti`。[RFC 9449 §11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1)

两份 v8 候选的 `relations` 均为空。六模块事实和原文陈述已有 ID 关联，但尚未把跨模块依赖写成明确、来源支持的关系。下一个来源修订应逐条判断哪些关系由原文支持，例如 TOTP 的时间步与 HOTP 计算、DPoP 的 proof/令牌/请求绑定；不确定的关系留待审核，不通过别名或模型常识自动补齐。新增关系必须建新候选版本并重新计算来源、草稿和交接哈希。

正式进入正确第一层输入组之前，还需：独立逐字段来源审核；审核这份限定任务清单是否覆盖任务必需条件；决定外部可信边界（TOTP 配置与时钟，DPoP 可信令牌与 HTTP/JWS/JWT 解析）；实现并验证正例及单点破坏反例；由主机从存储审核构造真实 `layer1_output` 和 `audit.task_scope`。目前这些条件未同时满足，`runtime_admission_granted=false`、`normal_generation_eligible=false`。旧版错误提取仍在实际第一层输出组独立计分，不由分析者候选替换。
