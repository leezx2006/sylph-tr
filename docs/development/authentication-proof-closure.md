# SignedChallenge 认证证明与未闭合连接

本阶段针对 `examples/lora-v7/request.json` 的原始完整 v3 草案，证明实际
canonical 候选在项目自定义执行核心中的 InjectiveAgreement，并转移到已有源事务
解释。它不是官方 Tamarin 语义下的完整协议安全证明，也不授予生产接受资格。
原需求、动作计划、攻击者、目标和用户确认状态保持不变。

## 具体保证

`AuthenticationOriginV6` 从完整实际规则清单、登记/私钥保密检查和主动 DY
推导得到：每个 Commit 的四个参数均与一个严格更早的 Running 相同。证明区分
新鲜私钥、诚实签名输出、旧知识重发和攻击者构造；终态登记私钥的不可推导性也
作用于此前知识，因此不假设登记只执行一次或必须先于所有其他会话。

`ChallengeUniquenessV6` 从实际 fresh 分配和线性 PendingChallenge 消费证明
同一认证参数不能出现在不同时间的两个 Commit。其充分检查轮廓要求选中的
owner/challenge 状态为二元线性事实，每条规则对该类状态至多单次生产或消费；
静默规则、生产规则和消费规则分别检查。它不覆盖任意状态协议，也不把持久状态
当作线性状态。该限制是证书适用范围，不会删除输入规则使证书通过。

`AuthenticationFormulaV6.authentication_and_uniqueness` 将两条结论合成为
**实际解析出的** InjectiveAgreement AST 的解释。事件参数为双方身份、challenge
和 transcript；Running 严格早于 Commit；相同参数的第二个 Commit 时间必须与
第一个相同。实际 AST 与该公式的相等由闭合证明检查，不另换更弱公式。

以上定理量化所有合法有限核心运行，含任意数量会话、并发交错、重放、主动网络
消息组合及重复密钥登记；没有加入单会话、固定调度、轨迹长度或唯一登记前提。
具体实例另有 `actualOperationalExecutability` 与实际存在轨迹公式的见证。
该见证与全称认证证明分别核验，不能用全称性质代替非空执行。

## 实际候选证据

生产清单仅提议认证位置和输入字段证书，`proof_authority=none`。
独立复核入口重建整个请求、规则与公式，比较候选和源码身份，然后运行现有 Lean。
`--require-authentication` 要求所有声明目标和源操作落在明确轮廓内，并要求实际
编译输出包含每个目标的以下四条声明；缺失不能被静默视为完成：

- `actualAuthentication0`：目标核心 Running/Commit 对应及严格时间顺序。
- `actualUniqueCommit0`：目标核心 Commit 时间唯一性。
- `actualInjectiveAgreement0`：实际目标公式在目标核心所有运行成立。
- `actualSourceInjectiveAgreement0`：经既有源行为模拟与公式对应，实际公式在源核心成立。

```powershell
$env:PYTHONPATH='src'
.\.venv\Scripts\python.exe -B -X utf8 tools/evaluation/export_source_stateful_v6.py INPUTS.json --output NEW-BUNDLE
.\.venv\Scripts\python.exe -B -X utf8 tools/evaluation/check_source_proof_bundle.py INPUTS.json --bundle NEW-BUNDLE --output NEW-CHECK --timeout 120 --require-authentication
```

`INPUTS.json` 恰含实际 `environment`、`plan` 和 `projection`；不能以手写模型代替。
成功标志 `custom_core_authentication_proved` 仅对应上述闭合内核命题；独立非空
执行声明须另行检查。`accepted`、`protocol_security_proved` 和
`official_tamarin_refinement_proved` 仍为 false，`discharged_blockers` 为空。
保存的报告不能直接导入生产取得资格。源码、需求、计划、模型、检查器、语义或
工具身份变化必须重新导出与复核。

## 输入连接与 restriction 的真实进度

[AuthenticationInputV6](authentication-input-contract.md) 对实际声明引用表和
有序字段建立独立检查，并证明命名字段读取与数字引用读取、tuple 构造在对应
运行环境下相同。当前公开实例有 24 条字段证书。Python 读取 JSON、选取声明、
生成字面量和完整操作转换仍受信；这不是完整 JSON 语义正确性定理。

`GuardRestrictionV6.run_equivalence` 在每个守卫有精确 Eq 事件、每个 Eq 事件有
精确守卫的双向检查前提下，证明“带守卫的核心运行”等价于“去守卫核心运行且
整个事件轨迹满足核心等式有效性”。只检查一个方向不足以使用此定理。
它是官方 restriction 连接中的一个中间结果；尚未证明官方量词域、事件隐藏和
官方轨迹解释到该有效性谓词的双向对应。

## 尚未关闭的命题与可信计算基

| 义务 | 仍缺的内容 |
| --- | --- |
| JSON/命名声明完整翻译 | 原始字节、schema、默认值、规范化、全部操作到形式字面量的健全性 |
| `actual_surface_decode_sound` | 实际 `.spthy` 官方解析/展开结构到有限模型的逐声明对应 |
| `admitted_equational_semantics_adequate` | 官方签名/pair 方程、sort 和 ground 替换与核心规范形的双向对应 |
| `official_core_run_coverage` | 官方 DY/Fr/In/Out 辅助步骤、fresh 和线性重数的完整运行覆盖 |
| `equality_restriction_guard_equivalence` | 官方 restriction 解释到已证明核心 guard/trace 关系的连接 |
| `official_formula_satisfaction_preserved` | 隐藏内部步骤后量词域、事件参数、严格时间关系的保持 |
| 实际官方目标安全 | 本轮没有执行真实 Tamarin 协议实验；核心定理不能代替其结果 |
| 独立保真、用户确认 | 公开输入仍未确认，不能由导出器、测试或本轮形式实验授予 |

Python 解析/编码/独立检查、文件与摘要绑定、执行适配器、Lean 内核和运行时、
操作系统均明确列入可信计算基；官方工具结果还依赖其精确工具身份与适配。
Lean 标准逻辑公理按逐声明输出记录；`#eval`、进程成功、哈希一致和内核证明
分别报告，不互相替代。`typed_signature_key_identity.concrete_refinement_unproved`
继续存在。这里的核心认证进度不解除其他 feature 的研究义务。

## 回归与复现

新增 Python 单元测试登记 Core，实际 compiler/kernel/HTTP 串联测试登记 API。
四个新增 Lean 规格模块及所有新命名定理登记 `RefinementV6Audit.lean`，随正式
`tools/reproducibility/reproduce.py formal` 构建并审计。负例区分输入拒绝、独立
目标偏离、证书前提失败、具体公式反例和工具生命周期异常；不将它们均称为协议攻击。
具体命令、当前冻结摘要、原始失败与成功日志在本轮 artifact 中保存；文档不继承
历史快照的测试通过数。

## 后续输入执行对应

[完整执行合同连接](input-semantics-bridge.md)复用本页既有认证、源性质转移和
非空见证，新增命名可执行合同与实际数值源程序的双向同迹定理及实际实例。
原始 JSON/Python 提取和官方语义仍未证明；既有认证成果未重复登记为新增。
