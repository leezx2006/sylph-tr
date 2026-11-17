# 签名认证片段：类型、密钥、证据来源与编译结果检查

本次工作接续 `semantic-action-construction-semantics-20260913.md`。研究对象仍是当前 `semantic_action` 主链，实际结果适配器要求输入显式声明 `signed-authentication-v1`，并保留现有 Python 的全部验证要求。没有修改生产准入、冻结实验、安全目标或模型调用流程。

## 1. 实际达到的范围

| 层次 | 本次可检查的结论 | 尚不包含 |
|---|---|---|
| 签名、验签静态检查 | 递归消息类型一致、精确私钥身份、角色权限、公钥信任、认证声明对应、输出绑定 | 所有 13 个动作的完整类型健全性；Python 对 Lean 的普遍实现精化 |
| 验证证据来源 | 固定环境、空历史开始，受保护观察必有实际通过符号验签的历史记录 | 网络消息的真实性、密钥不泄漏、任意外部状态中的验证标志可信 |
| 状态与编译 | 已检查的规范化程序对，对任意对应输入、编码初态、访问策略、密钥上下文及状态选择，执行结果保持对应 | Tamarin 原子规则、攻击者闭包、新鲜名分配、全部协议运行 |
| 步骤排序 | 规范化后步骤全记录排列、步骤体保持、声明依赖边有序 | 依赖提取完备性、状态输入前移、发送/接收拆分的运行语义保持 |
| 结果检查 | 真实编译结果绑定、独立抽取目标项、Lean 检查每个块及规范化片段 | 全编译器或自然语言到安全协议的端到端正确性 |

这里的“任意”量化于明确的形式化定义，不限于开发样例。例如编译检查器的执行定理量化所有外部输入族和编码初态；但源、目标输入族必须由既有编码对应，不能各自任取不相关输入。

`checked_fragment` 仅表示上述检查成功。结果始终包含 `full_refinement_proved=false`、`certification_unlocked=false`。它不是安全判定，也不替代生产链上的验证。

## 2. 类型与密钥的实际对象

`TypedSignatureConstruction.Env` 中：

- `types : Nat → Option Ty` 对应需求环境的值编号与类型声明；值编号来自实际环境的稳定枚举。
- `keys : Nat → Option KeySpec` 对应密钥声明。公钥显式记录其配对私钥编号；同一 owner 不等于同一密钥。
- `authentications` 对应认证关系中的 producer、verifier、message、evidence、output。
- `scope : List Nat` 是检查该动作之前角色可使用的值编号。本次适配器从真实展开观察取得它；这个抽取本身不是已经证明的普遍精化。

`Ty` 包含原子类型、递归 `signature signer body keyRef`、`verified body`、`verificationKey owner keyRef` 和 `pair`。核心定义能表达部分一般展开器的类型；实际 v1 入口仍限制签名消息为 Transcript，以及初始/注册公钥信任等既有范围。

静态检查的两项关键结论可写作：

\[
\operatorname{checkSign}(E,r,S,q)=\operatorname{ok}(k)
\Longrightarrow
\exists\tau,\kappa.\ E(q.message)=\tau\ \land\
E(q.output)=\operatorname{Signature}(r,\tau,\kappa).
\]

\[
\operatorname{checkVerify}(E,r,S,q)=\operatorname{ok}(k)
\Longrightarrow
\exists\tau,\kappa.\ E(q.signature)=\operatorname{Signature}(k.owner,\tau,\kappa)
\land E(q.output)=\operatorname{Verified}(\tau).
\]

结论还包含可选 keyRef 与精确私钥编号兼容。`verificationKey_sound` 进一步给出公钥声明、非网络信任和同 owner 的指定私钥声明。`checkSign_spec`、`checkVerify_spec` 是把可执行分支展开成明确前提的简单规格引理；`sign_output_declared`、`verify_output_declared` 从嵌套类型检查中提取具体关系。

`ScopeTyped` 的准确含义是“范围中的值都有类型声明”。因此 `checked_sign_scope_typed`、`checked_verify_scope_typed` 证明的是新增签名/验证输出后仍有声明，不能改写成完整运行时类型安全或所有动作的进展定理。

静态检查成功只表示可以生成验签指令。Python 构造期间并未对任意未来网络签名执行密码验证。

## 3. 从静态验签到真实符号证据

`EvidenceRecord` 保存 actor、scope、VerifyRequest、精确 Key 和本地消息解释。`recordOK` 必须同时满足静态验签检查与既有 `SignatureCryptoTerms.verifyTarget` 的成功等式；消息和签名均从记录指定的本地槽取得。

历史状态复用 `VerifiedStateFlow.State`，另保存检查通过的 EvidenceRecord。只有通过该门的 `verify` 才能调用既有验证能力更新。`receive` 不产生验证记录，`enterRule` 清空当前局部能力，`emit` 仍需要当前能力。

目标历史性质是：从空能力、空记录开始，若执行成功且观察了受保护编号 n，则存在同一固定环境下被接纳的历史记录，其输出编号是 n，且其消息、签名、配对密钥确实满足符号验签等式。证明对具体历史更新逐分支建立不变量，再对操作序列归纳；没有把“所有更新保持不变量”当作外部假设。

桥接直接复用既有 `SignatureBlock.verifyBind` 和 `step_compilation`：良好记录在显式包含对应可信公钥的上下文中能产生验证标记，并在目标块执行中得到对应结果。密钥上下文前提仍显式保留。

v1 已禁止在初始、网络、状态字段中携带 Verified，因而本阶段不会把外部恢复能力当作无条件可信来源。跨 Verified 状态的完整来源连接属于后续扩大语言范围时的额外义务。

## 4. 状态与程序对的检查

`SignatureCompilationCertificate` 复用已有的块、类型区分的状态单元、状态匹配与机器执行。新增的可序列化程序操作只有：

`block / enterRule actor inputId / fresh slot value / save header layout / load selectionId header layout`。

inputId 与 selectionId 指向显式外部参数，不是自动生成的可信网络事实。解释后回到原来的 `SignatureStateMachine.SourceOp/TargetOp`，没有另建操作语义。

检查器比较整个目标程序列表与源程序的规范编译结构：

\[
\operatorname{checkProgram}(P,Q)=\mathrm{true}
\Longrightarrow
\forall A,K,U,J,s.\
\operatorname{runTarget}(Q,A,K,\operatorname{encode}(U),J,\operatorname{encode}(s))
=\operatorname{map}(\operatorname{encode},\operatorname{runSource}(P,A,K,U,J,s)).
\]

其中 A 为状态访问策略，K 为角色密钥上下文，U 为输入族，J 为状态实例选择，s 为初态。这是成功与失败结果的对应。还提供目标成功反射、源成功保持及失败等价定理。

`checkProgram_iff` 本身是结构等式检查的展开；实质执行内容来自已经逐操作证明的 `run_machine_compilation`。允许拒绝非规范但可能语义等价的目标结果，不宣称检查器对所有等价程序完备。

固定公开值在状态保存前必须被物化为对应原子，在状态读取后必须进行等式匹配。否则，把固定常量视为任意槽值会改变语义。每一侧均使用独立抽取的 references、header 和 layout。线性读取只移除选中的一个状态实例；这不自动推出协议抗重放。

## 5. 调度检查的边界

`SemanticScheduleCertificate.Step` 保存原始编号和整个规范步骤 JSON 的 UTF-8 字节。检查器对完整记录执行删除式排列核对，并检查 ID 唯一性和给定边的严格先后关系，不依靠哈希碰撞假设证明步骤体保持。

\[
\operatorname{checkSchedule}(S,T,D,c)=\mathrm{true}
\Longrightarrow S\sim_{perm}T
\land\forall(u,v)\in D.\ u<_{T}v.
\]

适配器检查的是**状态输入规范化之后、拓扑排序之前**的步骤与排序结果；原始计划的前两种变换独立记录，不能混入该定理。证书结构有 `stateInputsMoved` 和 `leadingSendsSplit` 两个标志，任一为 true 就拒绝这两种变换的认证。

还未证明 `_schedule_semantic_steps` 提取的全部边恰好对应源语义，也不能把图有环解释成协议本身无法实现。当前状态依赖提取与持久读取的覆盖需要另行审查。

发送前缀拆成两条规则会引入中间状态。后续应定义源步骤的原子性/顺序语义，检查延续状态和会话绑定，再证明模拟关系。列表顺序与 Tamarin 规则触发顺序不是同一概念。

## 6. 实现、证书与信任边界

| 数学内容 | Lean | 实际 Python 连接 | 检验 |
|---|---|---|---|
| 签名/验签前提及输出类型 | `TypedSignatureConstruction` | `semantic_action_elaboration` 的 sign/verify 分支；新适配器导出精确请求、类型、密钥和 scope | 类型、信任、密钥篡改；静态边界见证 |
| 历史证据与块执行连接 | 同模块、既有 `VerifiedStateFlow/SignatureBlock` | 目前为具体形式化语义；不把 Python 构造观察当实际验签记录 | 错消息、错密钥、无来源 emit、跨局部重置的见证 |
| 参数化程序编译对应 | `SignatureCompilationCertificate` | `lean_block_export` 抽取 source/target instructions 与状态声明；新适配器检查所有块及机器片段 | 删除守卫、改目标密钥、改状态持久性、遗漏尾指令 |
| 规范化后排序 | `SemanticScheduleCertificate` | 真实预处理和展开 IR 的步骤体/排序记录 | 重复、缺失、步骤体篡改、反向边、未证重写 |
| 实际结果绑定与执行 | 生成的 `ResultCertificate.lean` | `signature_result_certificate`、`signature_certificate_runner` | 旧模型/伪造编译记录拒绝，实际 Lean 编译及公理审计 |

Python 先进行真实重编译并比较完整 compiled 数据，再从实际目标语法与编译记录独立抽取目标项。源、目标局部块和状态字段不能由同一“期望生成器”复制两份充数。现有机器片段的段界和顺序属于源顺序规范化；即使内部目标项独立抽取，也不能据此声称原始 MSR 执行顺序已被证明。

结果运行器使用全新输出目录，复制 Lean 源码及工具链声明到隔离构建目录，保存每条命令、输出、输入文件和源码哈希。任何构建错误、超时、sorry 或不允许的公理都会拒绝。哈希在这里用于身份与完整性记录，不是实现精化证明。

严格区分：

1. Lean 定义内部对任意输入的定理；
2. 当前 Python 输出的有限抽取和实例核验；
3. Python 抽取器、解析器与编译器对形式化语义的普遍符合性。

本次增加了第 1 层的具体检查器与执行/来源连接，并以第 2 层接入真实项目。第 3 层仍未完成。

## 7. 复现与后续义务

命令入口为 `tools/evaluation/verify_signature_result_certificate.py`，必填 `--requirement`、`--plan`、`--compiled`、`--output`；compiled 文件必须是当前 `compile_semantic_action_plan` 结果中的 `compiled_protocol` 对象。输出目录必须不存在。可用 `--lean` 指定 Lean 可执行文件。

本次最终运行记录见 [验证摘要](../../artifacts/signature-layered-certification-20260913/SUMMARY.md) 和 [机器可读记录](../../artifacts/signature-layered-certification-20260913/final-verification.json)。117 项 Python 测试全部通过，0 跳过；隔离构建及结果见证的 20 条 Lean 命令全部成功，主库 `lake build` 成功。三个新增模块有 36 项定理声明、43 条见证；数量包含简单规格引理，不能当作独立安全性质数量。

七类持久保存的篡改反例均被 Lean 拒绝；公理审计仅有标准 `propext`、`Quot.sound`，没有证明占位。本次未调用模型或 Tamarin。此前的 red、调试和中间构建记录不充当最终通过证据。

审查中还用真实可编译的扩展例子修复了固定状态常量未物化、纯计算块漏检两处覆盖问题。源/目标共用数值密钥列表导致的内存别名也已消除：证书被规范为独立 JSON 值树，修改目标证据不会连带修改源端。认证关系的原有迭代顺序显式记录并保留，避免序列化排序改变 last-wins 检查语义。

下一步必须补齐的义务包括：

- 全部 v1 动作共同的类型/来源不变量，以及这些检查与已有构造配置的统一精化关系；
- 类型声明和 ground 运行值之间的完整关系，而不是仅证明 scope 中存在类型声明；
- 真实输入抽取、目标项解析与已证明程序语义的连接；
- 状态输入前移、发送阶段拆分和依赖提取的语义证明；
- 源协议与 Tamarin 在攻击者、并发、新鲜名、守卫、事件和目标翻译上的对应；
- 在上述关系成立后，再考虑将局部结果检查器接入生产认证门。

目前可以准确表述为：已为签名/验签检查、可信符号证据历史、规范化状态程序编译与步骤排列建立可运行的局部证明和检查工具；还没有完成整条签名协议生成链或整个 Python 编译器的普遍正确性证明。
