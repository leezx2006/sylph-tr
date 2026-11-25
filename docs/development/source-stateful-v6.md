# V6 源事务、登记来源与公式连接

2026-10-28：实际证书增加 `VerificationOriginV6` 验签来源连接、从实际网络输入
经 pair 投影重发的私钥保密不变量，以及独立证据包重建/编译入口。
详见 [本轮连接与剩余义务](semantic-proof-closure.md)。请求与清单版本为 1.1；
旧请求必须重新导出，不能仅修改版本号。完整协议 refinement 仍未闭合。

V6 是独立离线证明入口。它保留原始源操作顺序，解释签名、消息、声明状态读写、
fresh 与配对密钥登记，再与独立解析的实际候选规则逐项比较。V6 证明入口本身不授予
生产准入权限；`refinement_policy.py` 的所有 feature blocker 仍由原政策重新计算。
实际编译、失败、审计和测试结果属于各自冻结工件，不由本文赋予证明权限。

生产候选清单现在接入 `verification/v6_evidence_inventory.py` 的纯 Python 重建记录：
调用现有 `prepare`，重新绑定实际需求、计划、IR、模型字节、检查器源码，列出完整源块、
实际规则及公式的覆盖和剩余义务。它不调用导出器、Lean 或 Tamarin，不使用提供方的
`passed` 标志。源码或候选变化后，严格验收组合入口重建记录；重算外层哈希不能保留
伪造的覆盖或证明字段。范围外输入保留 `unsupported`/`coverage_incomplete`，缺少实际
模型字节保留 `not_available`，错误身份为 `invalid_candidate`。

该记录始终为 `proof_authority=none`、`discharged_blockers=[]`，非空执行标为
`not_checked_by_inventory`。`binding_checked` 仅说明本次有限绑定/覆盖重建完成，
不代表 Lean 已检查证明项，更不关闭 `refinement_policy` 的协议认证 blocker。

动作规划中的目标排序与公开输入准入见[动作规划合同](action-planning-policy.md)。
允许忠实建模违反安全目标的源行为，不会自动证明该目标，也不会改变下述 Lean 定理范围。

| 对象 | 定义与检查前提 | 结论范围 | 仍未完成 |
| --- | --- | --- | --- |
| `SourceStatefulV6.evaluate` | 原始完整块；引用、角色、精确 key_ref；声明状态的 owner/access/完整字段与持久种类；完整源顺序 | 源事务的局部解释与资源/守卫效果；`lower` 在 Lean 中符号执行 | 完整 JSON/schema/Python 到命名 AST 的健全性；加密/妥协、所有初始化模式 |
| `evaluate_lowering` | 任意替换；fresh/message 变量保留各自 sort | 实际求值与纯符号 lowering 相容 | 官方 sort/parser 实现的形式健全性 |
| `WorldEquivalenceV6` | 完整事实和有序参数；列表仅按重数排列；共享 fresh ledger | 可重排 MSR 的资源/知识序列化，重新排列 Fr 分配见证，并逐步组合执行 | 不允许事件批次换时间，不允许丢失重复资源或交换字段 |
| `finite_run_simulates` | 所有源事务都通过对实际规则的检查；源执行的 ground、持久事实、线性消费、DY 输入、守卫和 fresh 前提 | 源事务任意有限组合到实际候选核心的运行，含攻击者 fresh | 不由此证明任意协议安全；官方 MSR 实现仍为外部连接 |
| `SourceReflectionV6.target_run_reflects` | **每一条实际规则**都有原始源事务覆盖，含初始化；同一完整检查 | 实际核心运行可反射为源事务运行，世界及批次按明示排列对应 | 不能从仅覆盖一个原子块或仅有编码双射推出此结论 |
| `RegistryProvenanceV6` | 检查整个规则清单的 Ltk 与 Pk 生产者；同一登记身份、owner、fresh binder 与配对事实 | 初态可达的私钥/公钥事实都来自登记分配的 fresh 材料，配对事实保留；实际目标核心也适用 | 不证明密钥保密、诚实签名来源、外部声明的可信性或完整 typed-key feature |
| `KeySecrecyV6.target_registered_private_not_deducible` | 完整登记检查；选中 setup 输出不暴露 fresh；其他输出仅可暴露本规则新分配的 fresh；pair 递归检查；初态为空 | 对所有实际核心可达状态，已登记私钥 fresh 材料不能由原有主动 DY 攻击者推导；归纳证明 fresh ledger 与知识暴露不变量，不假设保密结论 | 输出轮廓是充分条件，非所有安全协议的完备判据；不证明认证、妥协模型或官方引擎实现 |
| 已有 `MessageTheoryV4.Equation` | 仅普通 signing 与 pairing/projection 的三个方程；已有独立同余闭包 | V4 正规化相等当且仅当该方程理论中的等价；本轮重新核验，不计新贡献 | 不包含额外用户方程、revealing-signing、AC/DH/XOR；不证明官方引擎实现 |
| `FormulaSemanticsV6` | 从实际模型字节解析的有限公式 AST；完整事件头与参数；message 量词限 ground；time 量词限实际节点 | 递归公式解释在消息编码和批次排列下对应，保留否定、量词、时间相等/严格先后 | 官方 parser 的证明、K/隐式攻击者事件及全部 Tamarin 公式语言 |
| `EqualityRestrictionV6` | 每条实际规则的每个 Eq action 都有同顺序参数的真实等式守卫；原始 Equality AST 精确匹配 | 所有该核心运行满足实际 Equality restriction 的解释 | 这不是认证、保密或全部限制的证明 |
| `ConcreteExecutionV6` / `ExistentialFormulaV6` | 独立闭合 witness 检查；输入已知是 DY 的充分条件；ground/fresh/状态守卫逐项检查；公式存在量词有真实 witness | 通过编译时，给出实际源操作运行和实际候选存在轨迹公式的证据 | 不提供普遍 `TargetSafe` 或任意协议的非空性 |

## 实际绑定与权限

`verification/source_stateful_v6.py` 直接遍历原始完整动作块。源端字段顺序、状态声明、
精确密钥配对和初始化模式来自源环境；目标规则、事实头、变量位置与公式独立取自实际
模型。Python 不计算源 lowering 期望项，符号求值由 Lean 执行。未知操作和未覆盖初始化、
携带 Verified 状态等完整登记为边界，不摘取其中少量操作冒充整块覆盖。

原始环境、原计划、IR、模型字节、全部程序、公式、映射、覆盖边界和当前源码绑定在请求中。
重新计算摘要不能改变原始输入；`verify_binding` 必须重建整份记录。每个具体文件内联当前
证明体，防止旧 `.olean` 替代已修改源码。请求永久保持 `not_compiled/none`，真实编译回执独立保存。

公开 SignedChallenge 的具体执行提议按照初始化、BobChallenge、AliceResponse、BobAccept
排列；跨步骤值从 Lean 已求值的局部环境读取，不由 Python 预先制造源表达式。每步都需
通过闭合 `executionB`。其 HostDerivedExecutability 也必须通过实际公式的存在见证检查。
只有真实编译通过才支持这些结论；渲染文件或打印布尔值本身不支持证明声明。

## 正负例和未解除义务

失败模型包括错误 creator、缺少 fresh、状态身份/owner/access/字段不匹配、错误消费种类、
登记公私引用混同、终止后继续执行、重复 fresh 分配，以及 rogue Ltk/Pk 生产者、直接或经 pair 泄漏私钥。真实候选另覆盖同 owner 两把独立密钥、共享密钥，以及同 owner 错误密钥引用的拒绝。Fr 前提的
序列化排列允许改变；消息和状态字段的有序参数不允许改变。

有限公式叶子不支持量词时返回 `none`，否定不会把“不支持”翻成真。公式存在见证检查和
泛化性质证明分别登记；错误候选的故意失败正向定理与成功的 `checkB=false` 拒绝证书分别保留。
手写规格测试、执行替身和真实候选证明不混计。

安全转移方向始终为**目标安全推出源安全**。V6 的模拟/反射和公式对应本身不产生实际候选的
通用认证或保密 `TargetSafe`。选中私钥的不可推导性质由独立的登记/输出检查与可达不变量证明，不能扩大为所有安全目标。完成一个限制或存在轨迹也不能解除这一前提。携带验证能力、相等
证据、所有初始化与其他 feature 的全部义务未完成时，保持各自精确 blocker。

普通 signing、配对和投影的数学定义参照
[官方消息理论说明](https://tamarin-prover.com/manual/master/book/004_cryptographic-messages.html)，
规则和限制的外部含义分别参照
[官方规则说明](https://tamarin-prover.com/manual/master/book/005_protocol-specification-rules.html) 与
[官方性质说明](https://tamarin-prover.com/manual/master/book/007_property-specification.html)。
在线手册不代替本地 1.12.0 工具身份；实际 parse-only 输出、工具版本和摘要在本轮工件独立登记。

## 离线导出

2026-10-28 认证增量见[实际认证证明](authentication-proof-closure.md)：完整公开
SignedChallenge 已将签名来源与 Running、Commit 严格先后、线性 challenge 唯一性
合成为实际 InjectiveAgreement 公式的自定义目标核心证明，并转移到源核心。
该结论由新增候选级充分检查和闭合 Lean 证明支持；旧的通用模拟定理本身不授予安全。
未落入新认证轮廓的候选继续保留已有局部导出，明确报告认证不支持。完整 JSON、
官方语义、真实 Tamarin 与独立保真仍未关闭，生产严格验收仍阻断。

2026-10-25 增量：`SourceComparisonV6` 对源 `compare` 操作证明原有资源不变、
追加当前左右绑定的等式守卫，并证明新增守卫成立当且仅当既有守卫成立且当前值
在 V4 方程理论下相等。具体导出在每个实际比较位置计算完整前缀，闭合证明前缀
成功及左右绑定，再实例化上述定理；不是以默认空 effect 代替失败求值。
非空执行提议从实际源块中的登记、fresh、签名和验签操作定位步骤，不再依赖
旧示例密钥或步骤名称。仍仅支持一个登记、一个状态及四个完整块的执行见证提议；
超出此提议范围不代表源协议被限制，亦不产生非空执行证明。

新增插入范围证明见 `RepairComparisonV1`。Python 字节编码、源约束选择、目标
有限解析器和运行适配器仍属于可信计算基。实际样例的闭合证明与运行回执必须独立
保存、核对；`typed_signature_key_identity.concrete_refinement_unproved` 不因这些
局部定理而解除。对照入口见 `semantic-repair-study.md`。

```powershell
.\.venv\Scripts\python.exe tools/evaluation/export_source_stateful_v6.py INPUTS.json --output artifacts/NEW-V6-PROOF
```

输入含 `environment`、`plan`、`projection`。该命令只导出请求，不自动运行 Lean、Tamarin
或模型。之后单独执行本地 `lake env lean` 并保存回执，再执行构建、公理审计和受影响回归。
