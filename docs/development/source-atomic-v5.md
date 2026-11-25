# 源签名原子块 lowering V5

V5 给完整、无状态的签名原子块增加源操作语义、纯 Lean 符号 lowering，
以及源执行到实际 V4 规则的一步模拟证明。它是独立离线检查入口，
不改变 canonical 生产准入、现有报告版本、攻击者、目标和冻结需求。
全部 `refinement_policy.py` blocker 保留。

## 定义、检查前提与未完成连接

| 层次 | 已定义的对象与结论 | 实际检查前提 | 仍未完成 |
| --- | --- | --- | --- |
| 源操作 | `Program` 保留源引用、声明 key_ref、角色与操作顺序；`evaluate` 执行整个原子事务 | 原始完整块；`receive/build/sign/verify/compare/emit/send/terminate`；结束标记后不得有源操作 | JSON/声明/变量名到数字映射的形式健全性、完整源 DSL |
| 纯 lowering | `lower` 使用消息变量符号执行；`evaluate_lowering` 证明任意替换下的求值相容 | 不从旧 Python 源项、目标 let 表达式或目标消息重构期望项 | 状态、新鲜分配、初始化、块间生命周期和调度 |
| 密钥身份 | 查询原始数值 key_ref；签名必须使用该声明且 actor=owner；不同登记身份或公私钥种类不能混同事实签名 | `KeysValid` 检查引用唯一、完整事实头、配对声明 owner、登记身份与类型分离 | 源声明的外部信任、全轨迹密钥来源、保密、诚实签名来源；完整 typed-key 功能 |
| 实际规则 | `checkB` 检查源 lowering 与实际解析的 V4 规则，字段和参数均完整 | 四个状态/新鲜字段必须为空；输入、输出、事件、守卫按重数匹配；持久前提双向成员对应 | 官方 parser、MSR、方程、sort、builtin、restriction 和性质公式 |
| 执行连接 | `checked_execution_simulates_encoded` 构造实际目标核心的一次规则执行 | 任意 ground 替换；世界中有实际所需持久密钥事实；接收消息有 DY 推导；全部验签/比较守卫成立 | 任意协议的安全、可执行性、自然语言保真；跨块运行的最终组合 |

源求值核对消息声明中的 sender/receiver 与当前 actor，先累积原子事务的前提、守卫、输出和事件；全部 `Admissible` 条件满足
才有 `Execution`。签名构造不会凭 owner 名字生成私钥，验签返回值也不能绕过
`verify(...)=true` 守卫。事件的 `guard_verified` 必须由本块的显式验签操作提供，
对该输出重新赋值会撤销其本地验证标记；普通绑定不能生成验证能力。
`terminate` 之后再加源操作会被拒绝，宿主完成观察在
事务结束后单独产生。

源/目标事件批次允许序列化顺序不同，检查完整事实的排列，**不允许参数换序、
丢失事件或更改批次时间**。输出顺序的差异只表现为攻击者知识列表排列；
线性状态、持久状态和已用名字保持相等。持久密钥前提允许同一个事实服务多次
签名，因此检查双向成员对应；没有把持久事实误当线性资源按重数消耗。

## 实际源码与见证

`verification/source_atomic_instance.py` 直接读取已冻结原始计划，逐操作编码源引用。
它从声明计算字段、精确密钥配对和宿主接口观察，只读取实际目标的数字身份与
绑定位置；不调用 Python 求值器计算源期望项。实际目标单独取自解析模型。
已有独立源/目标准入仍会先执行，不能用此入口绕过旧检查。

`prepare_source_atomic_instance` 完整登记每一个源块。含 fresh/state 等范围外操作
的块完整列在 `boundaries`，不会从中摘出少量赋值冒充整个块覆盖。公开
SignedChallenge 的 `AliceResponse` 是实际完整实例；`BobChallenge` 和带状态的
`BobAccept` 保留未覆盖。不得删除冻结接受状态，改造一个更弱样例来声称覆盖。

`verify_source_atomic_binding` 重新构建整份记录，绑定冻结环境、原始计划、IR、
模型字节、声明引用表、全部程序、未覆盖清单和检查器源码。修改数据后重新
计算摘要也不能重新绑定原输入。数值序列化拒绝 bool、负数和 Lean 文本注入。

导出保存 `.lean`、完整请求和输入文件，拒绝覆盖原文件。请求始终标为
`proof_status=not_compiled`、`proof_authority=none`；真实编译回执单独记录。
`by decide` 是闭合候选检查前提，随后应用一般模拟定理。仅导出、`#eval` 布尔值、
进程退出或内容摘要都不能代替这些证明项。

每份具体导出都内联核对当前 `MessageTheoryV4`、`AdversaryV4`、
`CanonicalTraceV4` 和 `SourceAtomicV5` 的实际证明体，只导入已有固定版本的
构造基础模块。修改源码后，旧 V5 `.olean` 不能替代当前证明。渲染前后都核对
源码身份；普通形式化构建与独立审计仍需执行。

## 失败模型与结论边界

`SourceAtomicV5Tests.lean` 保留一个明确失败模型：两把私钥 owner 相同，甚至使用
同一材料变量；源操作改用另一 key_ref 时，既有核心规则相等检查仍可为真，
新的源 lowering 检查会因精确登记事实不同而拒绝。这说明旧核心检查接口没有
源操作语义前提，并不是已确认的生产准入漏洞；旧 Python 独立检查已约束此类修改。

同文件检查重复使用持久密钥、验签真/假、错误 owner、以及终止后继续操作。
实际候选正负例保留模型字节、程序、输入/源码/输出摘要和真实编译日志。
同 owner 的不同密钥及显式共享同一密钥分别验证，不能把它们合并解释。

本模块不需要 `TargetSafe` 来证明一步模拟；它也不产生 `TargetSafe`。
实际实例另以闭合成员证明将该规则执行嵌入完整候选规则集合，保留模型的其余规则。
既有安全转移方向仍是目标核心安全推出源核心安全。性质公式和官方模型的连接
以及真实候选的安全前提继续阻断最终接受，不解除任何 feature blocker。

## 复验

在仓库根目录使用已有本地 Lean，无下载：

```powershell
Set-Location D:\sylph-tr\formal
..\tools\environment\lake-wsl.cmd build SylphTRFormal.SourceAtomicV5 SylphTRFormal.SourceAtomicV5Tests
..\tools\environment\lake-wsl.cmd env lean SourceAtomicV5Audit.lean
Set-Location D:\sylph-tr
.\.venv\Scripts\python.exe -m pytest tests/unit/test_source_atomic_instance.py -q
```

导出已有候选输入，不执行模型、Tamarin 或 Lean：

```powershell
.\.venv\Scripts\python.exe tools/evaluation/export_source_atomic.py INPUTS.json --output artifacts/NEW-SOURCE-PROOF
```

`INPUTS.json` 必须含 `environment`、`plan`、`projection`，投影须来自该候选的
真实编译结果。随后单独运行 `lake env lean` 检查导出的文件并保存执行回执。
