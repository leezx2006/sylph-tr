# 编译器双向迹改造 V4

V4 已接入候选检查流程，新增**签名 MSR 核心的双向有限迹对应**。
这是一阶段实现，尚未闭合“原始动作 DSL → 官方 Tamarin”的完整正确性证明。
原有 V1–V3 模块、独立证据和历史产物保留。新父报告和 witness 使用 `4.0`，
旧报告不能继承新证明；内部 V3 证据仍使用原版本。

## 已实现的合同

沿用现有 `canonical_source_obligations.py` 的签名片段准入，不扩大密码算法、
初始知识、初始状态、妥协、密钥初始化和性质范围。非法原子块拆分、增加、
删除或合并仍被拒绝。语法大小限制不限制会话数和运行迹长度。

| 方面 | V4 精确定义 |
| --- | --- |
| 函数 | `pk/1`、`sign/2`、`verify/3`、`pair/2`、`fst/1`、`snd/1` 与 `true/0`；没有任意数值函数标签。 |
| 名字 | 公开名字与新鲜名字使用不同构造器；攻击者可以使用任意公开名字，包括模型文本中没有出现的名字。 |
| 方程 | 自底向上归约签名验证与两个配对投影等式，包含任意嵌套位置；已证明归约判等与独立定义的方程同余闭包等价，尚未连接官方实现。 |
| 实例化 | 一个规则使用同一基替换；先替换再归约。线性/持久事实及事件参数使用归约后的实例。 |
| 状态 | 线性多重集按重数消耗；持久事实可重用；攻击者知识与全局新鲜名字账本显式记录。 |
| 网络 | 输入必须可由主动攻击者推导；攻击者能构造、重放、投影配对、按等式转换，并自行分配新鲜名字。 |
| 观测 | 保留每次规则执行的事件批次、重数、完整参数与参数顺序。批次内事实采用规范清单顺序，不赋予额外时间先后。当前没有隐藏辅助事件的观测商。 |
| 量化范围 | 任意有限运行；反向定理覆盖任意目标迹和目标状态，无需预先假设处在编码像内。 |

V3 的 `app3` 编码为二参数应用与配对，只证明源到目标模拟。
V4 的目标项保留实际函数元数，独立定义源项与目标项，并证明编码、解码互逆。
这解决了该核心中目标攻击者构造非像消息导致反向模拟失效的问题。
V4 没有把“输入处在编码像内”作为攻击者限制。

`fst/snd` 是 Tamarin 默认提供的公开函数，参见[官方消息理论定义](https://tamarin-prover.com/manual/master/book/004_cryptographic-messages.html)。
V4 也保留 `fst(pk(x))` 等不可归约投影项，并允许攻击者构造它们。
这部分扩展消息域与攻击者语义，不改变当前诚实端动作 DSL 的准入集合。

## Lean 实现与已有证明

| 文件 | 已闭合的义务 |
| --- | --- |
| `formal/SylphTRFormal/MessageTheoryV4.lean` | 编码/解码双逆、单射/满射、替换相容、嵌套签名与投影归约相容、归约幂等、判等对方程同余闭包的健全性与完备性、变量保留。 |
| `formal/SylphTRFormal/AdversaryV4.lean` | 两套独立项代数；实际编码满足同态义务；攻击者推导 `iff`。 |
| `formal/SylphTRFormal/CanonicalTraceV4.lean` | 一步和有限运行对应；任意目标运行反射；空初态可达迹集合对应；完整规则检查器健全性；事件批次长度保留。 |
| `formal/SylphTRFormal/RuleSchedulingV4.lean` | 完整原子规则清单的排列保持运行；不证明原始 DSL 列表顺序、块内操作换序或拆分。 |
| `formal/SylphTRFormal/PropertySemanticsV4.lean` | 事件出现对应、允许同批次的认证谓词对应、提交批次唯一性对应，以及满足谓词对应前提时的全称/存在性质迁移。 |

`CanonicalV4Audit.lean` 覆盖全部 56 个 V4 定理，并包含嵌套验证、错误验证密钥、
公开/新鲜名字区分、任意公开名字及不可归约投影项的实例。审计只依赖 Lean 标准的
`propext`、`Quot.sound`；不含项目公理和证明占位符。

检查器定理的核心结论是：

```text
checkB sourceRules targetRules = true
  ⇒ (存在 targetFinal，使 targetCore 从空状态运行得到 targetTrace)
    ↔ (存在 sourceTrace、sourceFinal，sourceCore 从空状态运行得到 sourceTrace，
        且 encodeTrace(sourceTrace) = targetTrace)
```

这里 `sourceRules` 的源端仍是 Python 独立求值得到的原子规则投影。
它不是原始动作计划的 Lean 解释器。性质迁移定理也不能代替具体协议安全证明。

## 运行时接入与证据

`canonical_bisimulation.py` 从独立源求值义务与源接口补全观测重建完整源事实，
另外从实际解析模型建立目标清单。每个实际事实必须有覆盖，线性事实不能共享
覆盖位置，只有相同持久密钥前提可以重用。`Eq` 保留完整等式，不再将验证仅当成
顶层特殊守卫处理。所有参数与事实签名均进入 Lean 数值项。

`canonical_kernel_bridge.py` 的实际查询增加
`CanonicalTraceV4.checkB probeV4Source probeV4Target`。每次运行都检查完整 V4
定理源码及候选清单；没有仅凭 Python 相等结果颁发 Lean 权威。检查器身份包含
新 Python 模块和全部新 Lean 模块。父报告继续绑定原始计划、冻结环境、IR、DSL、
性质、实际 UTF-8 模型、工具身份与执行回执。复核重建 witness 和摘要，协调修改
witness 后重新计算摘要不能绕过检查。

`bidirectional_refinement.layers` 的布尔值表示**对应形式证明是否闭合**：

| 层 | 当前值及含义 |
| --- | --- |
| `source_schedule_equivalence` | `false`：没有原始 DSL 解释器，也没有块内前提换序证明。 |
| `constructor_trace_equivalence` | 真实 Lean 对该候选检查成功才是 `true`；域为上表明确的签名等式 MSR 核心。 |
| `official_tamarin_trace_equivalence` | `false`：没有官方语义连接。 |
| `property_semantics_transfer` | `false`：核心谓词已有证明，实际 Property AST/公式解释仍未连接。 |
| `actual_surface_binding` | `false`：实际模型字节已由 Python 检查并绑定，但解析/序列化检查器的形式健全性未证明。 |

测试替身、工具失败、取消和未完成执行均不能使证明层变为 `true`。
HTTP 只公开摘要、证明域和未闭合义务，不公开数值 witness 与本机执行路径。
`discharged_blockers=[]`，完整编译器正确性、协议安全和自然语言忠实性标志均保留
`false`。严格验收策略不因本轮核心定理而移除任何原有阻塞。

`export_bisimulation_instance(directory, witness)` 可导出独立的
`ActualBisimulationV4.lean` 与绑定记录。其中使用 `by decide` 建立候选的闭合检查
前提，并实例化双向可达迹定理。导出拒绝覆盖已有文件，记录状态始终是
`not_compiled`；实际编译回执是另一份证据。生产 `#eval` 路径仍信任 Lean 运行时。

## 尚缺义务与后续顺序

1. **原始动作语义与纯 Lean lowering（P2/P3）**：从冻结环境和原始操作建立带上下文的
   原子块解释器；证明 fresh/receive/consume/build/sign/verify/send/create/events
   各操作及初始化的求值/编译相容。证明块内前提换序需要的独立性条件，保留原子边界。
   当前不能把 `_premise_order` 或预发送拆分的名称当作此证明。
2. **内存与进程上下文（P2/P4 的源端部分）**：参照 Tamgram 的上下文/单元生命周期
   证明，建立源角色控制位置、变量环境、线性状态、持久注册、攻击者知识及名字映射
   的关系。目前 MSR `mapState` 对应不能替代这一步。
3. **官方语义连接（P5）**：连接实际 parser AST、事实模等式匹配、签名方程商与归约、
   变量 sort、新鲜名和攻击者 builtin、Equality restriction、事件时间及辅助步骤。
   当前归约判等对独立定义的签名/投影方程理论已有健全性/完备性证明；还需将该理论及
   MSR 实例化/匹配关系与官方定义连接。
4. **具体性质（P5）**：解释实际 Property AST 与 Tamarin 公式；连接同规则认证、严格
   时间关系、提交唯一性、存在迹见证。再逐项迁移到官方迹。现在只存在核心谓词定理。
5. **实现绑定与最终组合（P6）**：逐步缩小 Python 求值器/解析器/序列化的可信边界，
   给出检查器健全性和端到端组合定理；随后才允许精确解除对应功能阻塞。

本轮没有运行付费模型实验或真实 Tamarin 安全实验。Lean 构建和正负候选测试
验证的是上述实现与证明边界。

## 复验

```powershell
Set-Location D:\sylph-tr\formal
..\tools\environment\lake-wsl.cmd build SylphTRFormal.RuleSchedulingV4 SylphTRFormal.PropertySemanticsV4
..\tools\environment\lake-wsl.cmd env lean CanonicalV4Audit.lean
Set-Location D:\sylph-tr
.\.venv\Scripts\python.exe -m pytest tests/unit/test_canonical_bisimulation.py -q
.\.venv\Scripts\python.exe tools/testing/run_test_group.py check
```

CI 也执行 V4 构建与审计。`real_lean` 测试缺少真实 Lean 时失败，不跳过。
