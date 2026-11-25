# SylphTR 技术总览

## 阅读定位与结论

**SylphTR 是一个面向密码协议建模的研究原型：将自然语言要求整理成可审核的统一计划，再对实际生成的 Tamarin 候选进行要求核对、受限形式检查和版本化验收。** 其核心问题是：自动生成的形式化模型，怎样核对它仍然表达原来的协议要求？

项目的工作重心可以概括为三个相互依赖的动作：**明确要求 → 核对候选 → 限定修复并重新检查**。大模型负责提出结构化解释或候选，主机程序负责校验、编译、约束和记录，形式工具负责回答限定对象上的查询。RAG 和 LoRA 是候选生成的辅助技术；它们都不拥有改变要求或宣布验收通过的权力。[S01][S02]

当前最有证据支撑的特点，是把“生成了什么”与“检查了哪个实际版本、检查了哪些义务、还有哪些条件未满足”关联起来。已有代码、受控故障实验、修复记录、局部 Lean 证明和 Tamarin 查询可以支持这一点。现有证据尚不支持自然语言到完整 Tamarin 的全链条保真保证，也不支持相对 AutoSM 或 TamarinAgent 的总体准确率、泛化能力、人工成本或 Token 成本优势。

文档基准为 **2026-11-13 的本地工作区**。Git 基线为 `311a60cabcee12de9cde1d55c8c3cdd07d4550f5`，工作区存在未提交修改，因此不能单靠该提交号复现本文。配套证据索引记录实际文件 SHA-256、出处、主张、观察、限制和复验身份。历史实验不自动继承为当前代码的结果。

**阅读方式。** 初次理解项目，先读第 1—4 节和第 15—17 节；实现或审阅系统，接着读第 5—14 节；让大模型接手维护，先使用第 20 节的读取约定，再沿引用进入代码。文中的算法为忠于实现的说明性伪代码，不是可以直接调用的 API。

### 证据状态约定

| 标记 | 含义 | 不能据此推出 |
| --- | --- | --- |
| 已实现 | 当前源码存在相应路径或约束 | 当前环境一定可用、默认已启用、效果已提升 |
| 归档观察 | 可读取并核查某次实验的对象与结果 | 当前代码已重验、独立任务泛化 |
| 受限证明 | 明确语义、假设和对象上的定理或实例 | 自然语言解释正确、完整工具语义已连接 |
| 本次复验 | 本轮实际执行并保存日志的检查 | 未运行的其他阶段也通过 |
| 待验证 | 有实现入口、研究设计或合理假设 | 已经获得收益或比较优势 |

## 1. 研究对象：验证结论首先取决于模型

密码协议规定参与者如何使用密钥、随机数、签名、加密等机制交换消息，并在某种攻击环境下实现功能或安全目标。协议建模需要明确参与者是谁、最初知道什么、发送和接收什么、如何检查消息、保存和消耗什么状态，以及攻击者可以做什么。形式化验证工具分析的是这些内容构成的模型，而不是原始自然语言本身。

例如，原要求规定签名覆盖“方向标签、发送方随机数、接收方挑战、接收方身份”。若候选只签名前两项，代码可能仍然满足语法，也可能对某个被简化的性质给出肯定结果，但它已没有表达原来的消息绑定要求。另一类偏差是把一次性状态改成可重复使用的持久事实：文本看起来仅多了一个 `!`，模型允许的行为集合却可能改变。

因此，需要分别回答四个问题：模型是否可解析；协议预期的执行是否存在；候选是否实现所声明的要求；所查询的性质是否在该模型和攻击假设下成立。这四个问题相互关联，却不能互相替代。Tamarin 官方手册专门说明了“接收规则不可达，安全性质仍然因前件永不发生而成立”的空真问题，并建议检查执行存在性。[L01]

SylphTR 研究的是其中跨越“要求—候选—修复”的核对问题。它以符号模型为主要对象，不是实际密码库实现、计算安全归约、网络部署安全或侧信道分析的替代方案。攻击者能力和密码等式必须进入模型；不能因为采用强密码算法就省略它们。

## 2. 任务边界：复现协议与设计协议必须分开

当前任务模式区分 `model_existing` 与 `synthesize_new`。前者的目标是表达既有协议，包括原协议已经明确的弱点。把“不检查某个字段”擅自改成“检查该字段”，会改变待分析对象。后者可以在已声明目标和允许选择的范围内构造协议动作，但仍需要记录选择、澄清未知并经过检查。[S03]

这一区分决定修复的含义。若原要求本来包含挑战值，候选漏掉它，补回挑战值属于纠正建模偏差；若原协议没有防重放要求，却添加状态、字段或接收条件使攻击消失，那是协议重新设计。重新设计需要新的要求版本，不能包装成固定要求下的成功修复。

当前前端默认选择 `semantic_action` 生成路线、`signature_goal` 需求入口和 `compiler` 候选提供器。不过，完成六类视图确认后，前端会提交完整 `requirement_environment`，并关闭该次请求中的 `signature_goal_mode`；不能将初始控件默认值当成所有实际运行的路径。旧 API 省略 `workflow_kind` 时仍有兼容行为，新前端则显式发送路线。`semantic_v3` 已退役，只保留历史读取身份。[S03][S04]

## 3. 总体架构：统一要求贯穿生成与检查

![图 1：要求、实际候选与证据的依赖关系](../../artifacts/technical-overview-20261113/figures/01-architecture.png)

图 1 是依据当前调用关系重新绘制的概念图。箭头表示数据或控制依赖，不表示每项检查在每种任务上都适用，也不表示一次演示已完成所有节点。[S03—S09]

一次典型工作由以下对象连接起来：用户原文进入联合抽取；模型提出需求语义计划和出处；程序返回结构及语义诊断；用户修订并确认后生成可执行需求环境；动作计划描述参与者的局部动作；默认确定性编译器生成 `.spthy` 候选；检查器重新读取实际候选；适用的形式证明与 Tamarin 查询形成分立证据；主机依据当前合同、候选身份和审阅状态决定最终结果。

| 对象 | 内容与职责 | 关键边界 |
| --- | --- | --- |
| 原始协议描述 | 参与方、交互、密码操作、假设和目标的输入资料 | 自然语言仍可能不完整或含糊 |
| RequirementSemanticPlan | 可供人审阅的对象、关系、字段和出处 | 是模型解释草案，不能自证忠实 |
| RequirementEnvironment | 经展开和类型检查的执行及检查环境 | 旧版本环境不自动获得当前确认资格 |
| SemanticActionPlan | 角色动作、输入输出、检查和状态操作 | 必须由需求环境约束 |
| 实际候选 C | 真正写入、解析并送检的 Tamarin 文本 | 不能用预期模板或自报元数据替代 |
| 诊断与证明记录 E | 具体义务、对象、版本、状态和工具结果 | 局部通过不等于完整验收 |
| 主机合同与最终裁决 | 将要求、候选及检查身份绑定后聚合结果 | 用户确认与严格验收合同是不同对象 |

当前源语义合同使用 `sylph-tr.source-semantics/3.0`。计划、环境、源码义务、形式实例和运行报告的版本不是同一条编号序列；数据集 V8、推理入口 V7、形式模块 V4—V13 也不能混称一个“系统版本”。[S01][S04]

## 4. 六类审核视图：由建模信息需要决定

![图 2：同一计划连接协议描述与 Tamarin 建模](../../artifacts/technical-overview-20261113/figures/02-six-views.png)

六类视图是同一份结构化计划的六个观察入口，而不是六个互不相干的模型。对象之间通过稳定标识符引用。例如，签名关联其生产者、密钥、覆盖字段和验证者，消息引用该签名结果，状态保存跨步骤需要使用的值，安全目标再引用相关身份和会话数据。[S05]

**参与方**界定角色及其责任，映射到规则中的主体和知识范围。**密码操作与绑定**说明签名、MAC、DH、哈希、加密等操作作用于哪些值，映射到项构造、密钥使用和检查。**初始信任**说明基础值、共享密钥和关联关系从哪里来，映射到初始化规则及持久知识。

**消息交互**规定发送者、接收者、顺序和消息字段，映射到 `Out`、`In` 及行动约束。**状态与威胁**说明跨步骤保存、消耗、重复使用、秘密泄露和攻击能力，映射到线性/持久事实与攻击规则。**功能与安全目标**说明希望存在什么执行、对哪些事件或秘密声明什么性质，映射到事件和引理。

这六类划分由项目预先定义，具有建模和审核上的理由。它本身不是对任意协议描述的完备性定理。能把字段放进六个栏目，也不等于字段内容正确。代码中的具体归类应以 `GROUPS` 和当前 Schema 为准；图中使用面向读者的概念名称。[S05]

## 5. 联合抽取：原文、Schema、规则各司其职

联合抽取不是先把原文机械切成六段再分别生成答案。系统将完整原文、任务模式、结构约束和抽取要求共同送入一次结构化解释过程，使角色、值、密码操作和消息之间的关系可以一起建立。Schema 通过模型调用的结构化响应参数提供；原文和上下文通过消息提供。是否采用某种供应商的原生结构化输出协议，还取决于适配器能力；程序会对返回值重新校验。[S05][S06]

抽取规则要求：保留原文明确的参与者和顺序；区分签名载荷与被验证载荷；显式记录所有权和获得方式；缺失信息保持未知；对不确定处提出可定位的问题；为对象关联原文摘录；在既有协议模式下保留原协议缺陷，不自动补安全机制。规则位于运行时构造的提示词和需求计划合同中，随后由校验逻辑补充可执行约束。[S06]

草案中的未知不是无条件接受。部分 Schema 允许 `null` 和不完整集合，以便显示真实缺口；进入生成前仍要消除相关阻断项。稳定标识符用于引用，重复标识、无效对象地址、悬空引用、类型冲突及依赖问题会进入诊断。不能通过丢掉错误对象来制造一份表面合法的环境。[S05][S07]

```text
算法 1：原文到待确认计划（说明性伪代码）
输入：原文 S、任务模式 M、当前结构合同 J
P ← 模型联合抽取(S, M, J, 抽取规则)
保留 P 的未知、原文摘录和问题，不补默认安全事实
D ← 结构校验(P) ∪ 标识/引用/类型检查(P)
D ← D ∪ 需求语义及出处检查(S, P)
向用户显示六类视图(P)、出处和 D
若用户修订：生成新版本，并重新计算相关检查
若阻断项未解决：返回待澄清
否则：允许明确确认，输出可继续审核和生成的输入
注意：确认不返回“协议安全”或“严格验收通过”
```

原文摘录只能证明“这段字符串出现在哪里”。字段引用关系检查只能证明被引用对象存在且符合某些规则。即使两者都通过，也不能逻辑上推出原文蕴含抽取结果。当前确认状态明确保留进一步保真审阅的要求；用户确认授权后续生成，并不自动授予严格验收。[S05—S07]

## 6. 计划展开与确定性编译：把选择变成可检查对象

需求语义计划便于阅读，执行环境便于计算。展开过程将较高层的关系转成明确角色、类型化值、状态、步骤、目标和源语义信息。动作计划再表达生成新鲜值、构造密码项、发送、接收、验证、读写状态和记录事件等操作。确定性编译把这些动作转成 Tamarin 规则，降低语言模型直接操纵长源码的自由度。[S08][S09]

确定性只意味着同样的合法输入遵循确定的翻译规则，并不自动证明编译器正确。若编译器系统性漏了某个约束，同一模板既生成又自检就可能重复同一错误。因此项目另设读取实际源码的义务检查，必要时再绑定到受限形式核心。编译检查、独立源码检查与形式实例是互补关系。[S09][S10]

动作计划也并非始终由模型自由生成。新协议的规范路径优先组合主机定义的可执行算子；已确认关系需要保持，局部候选扩展不能污染下一轮冻结要求。不支持的组合会明确拒绝。已有可复核 checkpoint 可重新校验后使用；需要模型生成动作时，模型只能输出由当前环境枚举的角色、值、消息、状态、事件及操作分支，提示中不把安全目标答案当作可随意改写的源码交给模型。既有协议模式关闭算子重设计/CEGIS 路径。[S38]

这里的 CEGIS 指候选提出与反馈纠正的循环结构。项目中部分前缀检查仍在完整候选形成后发生；不能据此宣称已经获得提前剪枝加速或一般 CEGIS 完备性。候选重复、预算耗尽、取消和不支持会停止相应尝试。[S02][S38]

当前可选 `v7_lora` 路径也会返回完整候选代码，但其输出仍需经过共同检查。默认编译器的成功不能归功于 LoRA；修复失败后编译回退的结果，应单列提供器和归因。模型提供的是候选，不是验证裁决。[S23]

## 7. 核心算法一：实际源码义务检查

“源码义务”是从已声明要求推导出的、实际候选应满足的可核对条件。例如：签名载荷必须包含指定字段；验证密钥必须对应声明的主体；消费态不能变成持久态；执行接受事件之前必须实施声明的检查。义务不是从候选自己声称“我已实现”的元数据中生成。[S10]

检查器读取实际 `.spthy`，识别规则、项、事实、动作和条件，再与需求环境中的义务比较。实现刻意限制对编译器、计划器及渲染器期望输出的依赖。这里的“独立”是指检查职责和期望来源的分离，不是两个完全独立团队、无共享解析器或无共同错误假设的认证。[S10]

| 检查对象 | 需要核对的内容 | 典型偏差 |
| --- | --- | --- |
| 消息与密码绑定 | 实际载荷、字段顺序、密钥及验证对象 | 漏挑战、错身份、签名与接收载荷脱节 |
| 值的获得和使用 | 新鲜产生、收到、解构、派生、状态取回 | 角色未获得值却直接使用 |
| 状态生命周期 | 所有者、字段、线性或持久、消耗和产生 | 一次性态改成可重复使用 |
| 接受条件及事件 | 声明检查是否约束接受、事件参数和位置 | 计算 verify 却未要求结果为 true |
| 威胁与目标 | 已声明攻击能力及目标是否被保留 | 删除泄露能力、削弱查询目标 |

```text
算法 2：候选义务核对（说明性伪代码）
输入：冻结需求环境 R、已校验动作计划 P、实际候选字节 C
O ← 从 R 推导声明义务，并用 P 定位对应动作与实例
A ← 解析 C；若失败则返回语法失败
F ← 提取实际规则、项、事实、检查和事件
对每个 o ∈ O：在 F 中寻找相符实现并记录位置或偏差
检查未授权语义对象、能力和约束的增删
返回：通过/失败/不支持、诊断、检查器版本、H(C)、H(R)
不以候选自报结论替代 F；不支持不计为通过
```

这是一种面向已声明义务的核对机制，不是任意 Tamarin 程序等价判定器。其适用语法、规范化规则、对象映射和边界会影响覆盖；通过结果必须与具体义务集合一起解释。

当前独立检查 profile 为 `signature-mac-state-reveal/4.1`，包括列明的签名、MAC、状态和泄露相关构造；静态准入限制包括至多 64 个步骤、每步至多 128 个操作、至多 128 条目标规则。扩展关系、部分初始化和事件对应方式等可能被标为 `unsupported`。这些是该检查器的结构边界，不能误解为所有形式定理都只分析固定数量会话。[S10][S31]

## 8. 核心算法二：值的获得与状态消耗

一个值出现在原文中，并不表示每个参与者在任意步骤都能使用它。系统按角色和动作跟踪值的可获得性：初始知识、接收字段、局部新鲜值、允许的构造或解构结果，以及从已有状态中取出的值。密码封装尤其需要谨慎：收到密文不代表获得明文，收到签名也不必然获得任意内部字段。[S08][S11]

可用集合的概念递推为：本步可用值来自前态和合法输入；每个操作只能使用其允许来源中的输入，输出加入后续可用集合。实际实现还要处理类型、角色、来源和特定操作约束，不能将简单集合包含关系当成完整知识演算。

```text
算法 3：角色局部可获得性检查（说明性伪代码）
K ← 角色初始知识 ∪ 本步合法接收值 ∪ 被读取状态中的值
按动作依赖处理每个操作 a：
    检查 a 的输入属于 K，且满足所有权、类型及来源限制
    检查 a 的验证/解构前提，不从封装外观推断内部知识
    若前提成立，将 a 的合法输出加入 K
若依赖无法满足或出现不支持关系：返回诊断
记录每个值在哪里获得、在哪里使用、带入哪个后继状态
```

对状态而言，Tamarin 多重集重写中的普通事实在匹配后会被消耗；带 `!` 的事实可持续使用。项目要求将这种差异与原计划一致地表达。一次性等待态被改为持久态，可能让同一会话状态反复参与接受；相反，无意消耗应长期存在的知识可能阻断正常执行。两种错误都需要核对。[S10][S11]

这些检查解释了为什么要同时关注消息字段和局部状态：绑定控制“同意了什么”，状态控制“在哪个会话、按什么次序、能够发生几次”。仅检查最终引理文字无法发现所有此类问题。

## 9. 三类检查的权力范围

![图 3：源码核对、受限形式核心与 Tamarin 查询](../../artifacts/technical-overview-20261113/figures/03-evidence-layers.png)

| 检查层 | 对象与问题 | 肯定结果的含义 | 仍需承担的条件 |
| --- | --- | --- | --- |
| 源码义务检查 | 实际候选是否实现声明的字段、状态和检查义务 | 当前支持范围内未发现该组偏差 | 需求解释正确、解析与映射可靠、覆盖充分 |
| 自定义受限形式核心 | 定义好的源/目标系统是否具有指定对应关系 | 指定假设下定理或实例成立 | Python 到 Lean 编码绑定、范围覆盖、工具语义连接 |
| Tamarin 查询 | 该候选中执行是否存在、性质是否成立 | 对该模型和该查询的工具结果 | 原模型忠实、攻击假设合理、查询不空真 |

三个结果不能压缩成一个不带范围的“语义保真率”。源码检查不是安全证明；受限核心证明不是完整 Tamarin 官方语义的精化证明；Tamarin 的安全查询也不会自动验证自然语言抽取正确。[S10][S12—S15]

形式系统中的轨迹可以理解为一段状态变化和可观察事件序列。对应定理关注源系统一次执行怎样映射到目标系统，以及在额外覆盖条件下，目标行为怎样反映回源系统。对应关系必须先定义观察哪些事件、隐藏哪些内部步骤，以及状态之间的关系。

## 10. 形式化层：已证明对象与未完成连接

本项目形式目录包含多个相互依赖的受限模块，不能只用“有 Lean”概括。V4 提供受限核心轨迹对应；V6 进一步组织候选认证、非空执行和性质联系；后续模块扩展命名合同、受限输入语法、局部解释、完整受限表面、参考语法及等式、参考攻击者覆盖，以及 transcript 的局部构造。具体定理名、输入对象和假设以审计附件及源码为准。[S12—S15]

可将前向模拟的解释写为：如果源状态与目标状态相关，且源能走一步，那么目标应能走相应的若干步，并恢复状态关系。反向反映还需要实际规则覆盖等前提。这里“若干步”是否允许内部步骤、事件是否投影，均由具体模块定义；本文表达的是证明结构，不以概括式替换正式定理。

对 V4 可以更精确地说明：源项与目标项具有互逆编码/解码；核心状态包含线性事实 L、持久事实 P、攻击者知识 K 和已使用新鲜名 U。规则检查同一实例化下的前提、等式、新鲜性和网络输入可推导性。`checkB(S,T)=true` 的条件是 T 恰为 S 的结构编码，因而两端任意有限运行双向对应。这里的“任意有限”没有预设会话数上限，但也不是无限轨迹或活性定理。[S12]

![V4：通过结构编码检查后的核心运行对应；e 同时提升到状态和事件批](../../artifacts/technical-overview-20261113/figures/eq-trace.png)

式中 S、T 是两份受限核心规则表，σ、σ′ 是执行前后状态，τ 是有限事件批序列，e 是结构编码。这个结论的两端都不是未经解释的自然语言或任意 `.spthy` 字符串。

| 形式层 | 主要对象和作用 | 关键限制 |
| --- | --- | --- |
| V4 | 受限项代数、多重集重写、双向有限轨迹 | 无任意函数及完整 DH 代数；非官方全语义 |
| V6 | 有状态动作解释、前向模拟、覆盖条件下反射；候选认证与执行见证 | 一般保持多重集及批内事件排列等价 |
| V7 | 命名合同与 V6 的连接 | 同状态同轨迹结论需其特定连接条件 |
| V8 / V9 | 受限语法与局部解释 | 不能据此覆盖全部原始输入语言 |
| V10 / V11 | 完整受限文本、投影运行、参考 grammar 与 signing 等式 | 需要显式表面和等式假设 |
| V12 | 参考攻击者及运行到更强核心的覆盖 | 单向覆盖，不能表述为双向等价 |
| V13 | transcript 局部构造和相邻比较 | 不等于认证；不是错误父模型与修复模型等价 |

上述层次来自当前形式源码与归档实例的审计，本轮没有重新调用 Lean。完整定理名、行号及实例绑定保存在 `formal-evidence-audit.json`。[S12—S15][S31]

**安全性转移还需要独立前提。** 若希望从目标安全得到源安全，不仅需要所有相关源行为被目标覆盖，还需要目标安全本身已经成立、性质解释保持一致。编码相等、某个局部对应证明和存在一条正常轨迹，单独都不能提供这个安全性前提。反过来，性质蕴含方向也不能随意颠倒。[S02][S13]

2026-11-05 的实际候选归档记录了 `kernel_checked=true`、自定义核心认证及 transcript 局部语义肯定结果，同时明确 `official_tamarin_refinement_proved=false`、`protocol_security_proved=false`、`accepted=false`。这说明该次运行建立了特定局部证据，也说明它没有完成严格验收。[S15]

本轮核查发现：该归档绑定的四个 bundle 文件仍与记录哈希一致，但所列 168 个检查器文件中有五个与当前工作区不同，涉及进程限制、环境和 Lean 传输适配。因此历史结果可以作为归档依据，不能作为当前工作区已重新证明的回执。哈希确保对象身份，不确保对象正确；检查器身份改变后应重新运行所需检查。[S31]

**可信计算基包括**：需求解释与人工审核、Python 解析和规范化、对象及符号编码、义务推导、实际候选到形式实例的绑定、Lean 内核及运行环境、进程监督、Tamarin/后端语义，以及结果聚合逻辑。局部机械证明减少了其中某些推理的不确定性，没有消除其余信任边界。

## 11. 核心算法三：固定要求下限定修复

![图 4：修复权限、实际差异和新版本证据](../../artifacts/technical-overview-20261113/figures/04-repair.png)

修复首先需要诊断定位。系统把偏差关联到对象、字段或语义路径，形成允许修改的范围。修复器提出补丁后，程序重新读取实际修改，而不是只相信修复器提交的“我只改了某字段”说明。涉及要求、攻击能力、目标或新安全机制的变化必须被识别为越界或要求变更。[S16][S17]

概念上，令实际修改涉及的语义位置集合为 Δ，允许修复位置集合为 A，则局部权限要求 Δ ⊆ A；同时固定要求的摘要应保持一致。当前注册模板采取更具体的条件：对实际父子动作计划核对精确模板增量，例如还原被替换的组件后应恢复原父计划，新增比较之外的内容应一致。这比泛泛“只改这个区域”更严格，但仍不能独自证明修复正确。[S17]

```text
算法 4：限定修复与重新建立证据（说明性伪代码）
输入：要求 R、父动作计划 P、诊断 D、授权模板及参数 A
P′ ← 修复器根据 R、P、D、A 提议的新动作计划
Δ ← 从 P 与 P′ 的实际内容计算差异
若 R 改变，或 Δ 不等于授权模板增量：拒绝本轮修复
重新展开 P′；使旧候选的相关通过记录失效
C′ ← 编译或生成新的实际候选
E′ ← 对 H(C′)、H(R)、H(P′) 和当前检查器身份重新检查
若仍有偏差、不支持或未决：保留诊断与失败类别
否则：仅向后续验收提供本轮证据，不自行宣布最终成功
```

一组可回查记录展示了挑战字段遗漏的诊断与恢复：恢复声明的有序字段后，候选回到正例代码；试图加入 `prevent_replay` 被识别为不允许的新机制；状态漂移也被检测。另有 16 组受控修复记录，结果为 4 组保持、8 组恢复、4 组未恢复；未恢复类包含缺失验证的情形。该实验检验固定要求下的修复和复核机制，没有测量 LLM 自动修复能力，也不能写成 16 次全部成功。[S16][S17]

当前注册模板分别恢复声明的 continuation 流、指定 transcript 组件及声明的接受比较。父候选必须确实出现相应诊断，模板位置也必须匹配。修复记录显式保留 `proof_reuse_authorized=false`、`requires_complete_reverification=true`、`semantic_preservation_proved=false`；这防止把“补丁范围合规”当成“全部语义与安全已经证明”。[S17]

## 12. 证据身份与严格验收

证据应回答“关于哪个版本、哪个问题、由哪个检查器，在什么条件下得到什么结果”。至少需要关联原文、需求环境、动作计划、候选字节、检查策略、检查器与工具身份。保存记录只证明某次结果存在；恢复历史工作流时必须检查记录是否仍与现有对象匹配。[S04][S15][S23]

用户在六视图中确认需求，与严格验收使用的主机冻结合同不是同一个对象。当前裁决逻辑缺少可信主机合同注册信息时保留 `unverified`；不能因为用户确认或义务图闭合就跳过严格条件。`accepted` 也不同于“流程结束”“检查进程退出码为零”“文件已保存”。[S04]

可把严格验收理解为若干适用前提的合取：合同当前有效、输入与候选绑定、所需义务满足、适用形式证据成立、所需工具查询获得明确结果、保真审阅完成。实际谓词集合及适用范围由主机策略决定，本文不另造一个简化公式代替实现。

失败、未知、超时、取消、不支持、工具错误和未配置是不同状态。将这些状态留在记录里，能够区分“协议反例”“建模偏差”和“尚未获得结论”，也能阻止通过删除困难样本来提高成功率。

对既有协议，正确建模后发现攻击可以是有价值的分析结果。代码区分 `modeling_accepted` 与通常要求安全目标全部成立的严格 `accepted`，并有 `accepted_with_attack` 等建模裁决。忠实暴露原协议攻击不应触发擅自重设计；反例也不能被写成“模型安全通过”。工作流完成状态、建模接受和安全接受要同时看。[S04]

## 13. RAG：提供参考，同时隔离验收权力

RAG 回答“生成时参考什么”。检索到的密码操作、代码片段和相关机制可以补充模型上下文，但仍是带来源的建议，不能覆盖任务、允许修改范围或验收规则。原始 RAG 研究说明了参数记忆与外部检索结合的思路；项目中的具体检索器与该论文的训练设置不同。[L06][S18—S20]

当前仓库需要区分两条实现。**新版 Semantic Action 默认使用公共子集检索**，实际调用链为 `_build_workflow_retrieval → prepare_retrieval_search_context → build_ranked_semantic_action_retrieval`，先按主机策略筛选来源、目标家族排除和机制前提，再在明确给定的候选集合中排序。支持历史 overlap 和当前 BM25/RRF 方式；后者包含词项重合、BM25、中文双字片段与标识符匹配。统计仅针对给定子集，不会悄悄扩展到完整知识库。[S18][S19][S38]

RRF 的含义是将各通道中的排名转换成贡献，再求和；实现采用 `weight / (60 + rank)`。公共子集当前权重为 overlap 1.0、BM25 2.0、中文双字 0.25、标识符 0.1，稳定标识符用于并列时排序。相关分数没有证明权力。非原子知识检索需要主机策略和审阅过的公共目录；条件缺失时不能静默装载含隐藏参考的旧目录。[S18][S19]

调度层在缺少有效公共目录或主机策略时，显式记录不可用原因并退到 `atomic_only`。普通任务还可以经受限论文桥补充召回，再进入同一公共排序；仓库的论文运行配置标记 `explanation_only`，未配置检索模式时使用 `bm25_only`，不能表述为论文神经检索已经全面启用。[S38]

**全库混合检索组件**另有 model-first、性质模板 BM25、语义向量、神经向量、结构代码块、模型目录和义务 BM25 七个通道，并结合知识治理、图关系及上下文选择。该组件的存在，不等于所有生成任务都已连接全部索引、神经模型或图重排；实际运行应读取配置、检索包和投递记录。[S20]

```text
算法 5：带来源约束的检索（说明性伪代码）
D ← 主机授权的公共参考集合
D ← 来源及家族隔离(D)；剔除不满足机制前提的建议
Q ← 由允许公开的需求信息构造查询
对每个检索通道生成排序；融合正相关候选
选取预算内参考，保留实际投递顺序、内容哈希与排除记录
将上下文标记为 advisory_only / proof_authority=none
候选仍进入相同检查流程
```

工程上可辩护的特点是检索结果可追踪、来源和权限可约束。当前未给出独立任务上的共同条件 A/B 结果，因此不能宣称 RAG 已提高端到端正确率。训练数据中的有参考、冗余参考、空参考条件，也不能替代实际推理消融实验。

## 14. 数据与 LoRA：学习的是候选输出方式

### 14.1 数据从哪里来

![图 5：开发数据的来源身份与 V8 划分](../../artifacts/technical-overview-20261113/figures/05-dataset.png)

对 `v30/source_manifest.jsonl` 本轮重新计数得到 9,035 条记录，其中 8,091 条标为 `authored_scoped_requirement`，944 条标为 `authored_auxiliary_component_control`。这些是以明确范围编写、派生和组合的建模要求及辅助控制记录，不是 9,035 份独立协议标准；`authored` 也不表示逐条人工审核通过。归档有 20 个来源组标签、13 个注册家族标签和 1,996 个粗粒度结构组。[S21][S30]

归档流程保留需求计划、动作计划、RAG 内容、目标代码、来源身份、父记录和哈希，供格式检查和探索性训练。`full_standard_translation=false` 或 `upstream_equivalence=false` 的记录不能因家族名包含 TLS、5G 或 ISO 就被描述为完整标准翻译。原 v30 的 `strict_qualified`、`formal_train`、`validation`、`test` 均为 0，表示该归档没有授予正式独立评测资格。[S21]

V8 后续按开发结构组安排 8,583 条训练记录和 452 条监控记录，清单明确 `independent_test=false`，训练与监控共享来源祖先。64 条 loss probe、6 条 generation probe 是另外的监控取样身份，不能再加到 9,035 上作为新数据，也不能当成独立协议测试集。[S22][S30]

### 14.2 一条实际记录怎样连接输入与目标

实际记录 `architecture-iso9798-3-4-signature-challenge-000` 位于原始 JSONL 第 1 行、零基索引 0，在 V8 中属于 **monitor**。记录表达 MutualSignatureChallenge 的开发模型。下面是从同条记录中抽取的关联，不是另造的完整训练样本。[S24]

| 层次 | 同一记录中的内容 | 为什么需要它 |
| --- | --- | --- |
| 需求语义计划 | Bob 创建 `nonce_b`，后续消息和状态引用它 | 明确生成者和跨步骤关联 |
| RAG 参考 | fresh 操作及产生新鲜值的角色约束 | 提供可使用的构造方式 |
| 动作计划 | `fresh_value` 及相关输出值 | 将要求落实为局部动作 |
| 目标代码 | `Fr(~nonce_b)`、`Out(~nonce_b)`、等待状态 | 展示动作怎样落到实际规则 |

```tamarin
rule Step_BobChallenge:
  [ Fr(~nonce_b) ]
  --[ Event_HostStepReached_BobChallenge(~nonce_b) ]->
  [ Out(~nonce_b), State_AwaitAlice('Bob', ~nonce_b) ]
```

该片段是导出目标的逐字摘录。完整目标还含签名、验证、状态消费、事件和引理。原始 JSONL 行及导出哈希仍可核对，但其更早的 `parent_case` 目录当前缺失；因此本文没有声称恢复了完整上游构建过程，也没有把该记录称为已证明安全的完整标准模型。[S24]

训练记录采用 `system / user / assistant` 消息结构。`user` 内含 `requirement_semantic_plan`、`semantic_action_plan` 和 `rag_context`，`assistant` 是目标 Tamarin 代码。V8 又做内容投影：保留两份计划及答案不变，将参考中的审核状态、来源 ID 和哈希等留在旁路，模型主要读取机制内容、代码和前提。原始记录展示不等于 V8 实际输入的逐字复现。[S25]

### 14.3 Token 化、监督与权重更新

Tokenizer 把序列化后的消息转换为词表索引序列；Token 不天然对应一个字段、一条协议动作或一个语义义务。上下文经过注意力影响后续代码预测，训练目标只对目标答案中的预测错误计入损失。仅把计划转换为 Token 并没有额外的语义保真定理。[S26]

对一个矩阵，LoRA 保持预训练权重 W₀ 冻结，学习低秩增量 B·A，并以 α/r 缩放后参与前向计算。项目 V8 配置采用 r=16、α=32、NF4 四位基座及双重量化；归档记录可训练参数为 40,370,176。代码断言可训练参数均属于 LoRA，说明更新目标是适配矩阵，而不是对基座进行全量更新。[L07][L08][S26][S27]

![LoRA：冻结基座矩阵与可训练低秩增量](../../artifacts/technical-overview-20261113/figures/eq-lora.png)

式中 W₀ 的形状为 d×k，B 为 d×r，A 为 r×k，r 是低秩维度，α 是缩放参数。训练同时改变许多指定层的 A、B；不能解释成只改变某几个 Token 的权重。

训练的概念损失是答案 Token 条件负对数概率的平均。所有提示 Token 仍进入注意力，首个答案 Token 由它之前的位置预测；提示位置不直接计入答案损失。V8 的 `assistant_loss` 分块计算输出投影以控制内存，并包含小型 Qwen2 的损失及梯度等价检查。分块监督不等于把上下文切断，也不等于将计划字段变成专用神经模块。[S26]

![答案监督损失：只对答案位置求和，条件包含完整提示](../../artifacts/technical-overview-20261113/figures/eq-loss.png)

式中 x 是计划与参考上下文，y 是目标代码 Token 序列，T 是答案长度，θ 为冻结基座与适配参数共同定义的模型；优化器仅更新其中允许训练的低秩参数。

### 14.4 V7、V8 和当前运行应分别陈述

| 对象 | 可核查事实 | 正确解释 |
| --- | --- | --- |
| V7 训练与六例归档 | base 解析 0/6；微调候选解析 3/6、全部预期查询肯定 1/6 | 同源开发小样本观察；不是独立泛化结论 |
| V7 学习式修复 | 解析及全部查询结果仍为 3/6、1/6 | 这组记录未观察到新增通过 |
| 编译器回退 | 6/6 解析且满足归档预期查询 | 成功归因于回退链路，不能归为原始 LoRA 输出 |
| V8 训练遥测 | 监控损失到 300；训练损失与进度到 457；保存记录 450；计划 537 | 多种进度对象不同，不能直接称完整训练完成 |
| 当前 V7 推理入口 | 可选 provider，加载、包版本和候选身份另行核对 | 入口存在、可尝试、权重已加载、推理成功彼此不同 |

V7 的历史 1/6 还存在执行存在性目标未覆盖最后一步的问题；后续补齐查询的开发探针单列记录，不能回填修改原始成绩。历史基座 revision 也有未固定的归档限制。V8 本地 step-450 备份没有适配器权重本体，保存回执不是当前可加载权重的证据。本轮重新计数了 V7 结果和 V8 划分，没有进行训练或模型推理。[S23][S27][S28][S30]

因此，LoRA 的合理定位是“学习从计划和参考到候选代码的输出方式”。希望它降低格式错误、减少修复或改善生成稳定性，属于需要独立对照的研究假设；训练损失下降本身不证明协议建模质量提升。

## 15. 当前实验能支持什么

| 证据单元 | 实验对象与观察 | 支持的结论 | 适用范围与缺口 |
| --- | --- | --- | --- |
| 受控变体 | SignedChallenge 同族 72 个：16 合法、52 语义故障、4 语法故障 | 在该故障设计下区分合法表现与注入偏差 | 不是 72 种协议；核内层未增加新的检出 |
| 受控修复 | 16 组：4 保持、8 恢复、4 未恢复 | 可记录固定要求下的恢复与失败类别 | 没有 LLM/Tamarin 调用；非自动修复成功率 |
| 跨机制工件 | MAC 有源码检查和同候选核内记录；签名 DH 有编译/回放 | 实现不局限于一个讲解案例 | 各机制覆盖不同，扩展语义并非全部受支持 |
| 冻结模型查询 | 18 个模型；执行查询 11 肯定、18 未决；安全查询 1 肯定、2 反例、4 未决 | 对这些冻结对象保留真实工具状态 | 查询不是模型数；预算不同；非公平新生成对比 |
| 工作台试运行 | 真实抽取后人工改引用并保存，直接错误 5→4 | 编辑、诊断和版本留痕可见 | 草案未确认；未跑完整生成与安全证明 |
| 本次离线检查 | 正反例准备与实际源码检查符合预期 | 当前该离线路径可复现 | 总 smoke 被测试清单问题阻断；未调用模型或证明器 |

72 个变体的合法保持与故障检出，是当前方法最直接的受控支持，但它们共享 SignedChallenge 祖先和检查设计。不能把 52/52 转化为真实未知协议上的百分之百召回。该实验中核内层没有新增检出，应如实报告；它的职责可能是提供另一种局部论证，而不是在这个集合上提高检出率。[S16][S31]

18 模型的 Tamarin 统计按查询逐项重计：29 个 `exists-trace` 查询中 11 个 verified、18 个 unresolved；7 个安全查询中 1 个 verified、2 个 falsified、4 个 unresolved。不同阶段预算与模型修订身份需要一起读取。不能拿这些数除以 18 得到端到端成功率，更不能直接与 AutoSM 论文的 10/18 相减比较。[S29][S31]

## 16. 与现有研究比较：优势必须落到可核对机制

### 16.1 相关工作已经解决了哪些问题

**AutoSM。** ICSE 2025 论文将自然语言协议建模分成多个中间阶段，结合语义解析、人工消歧和形式模型变换；作者摘要明确声称所用模型变换的健全性，并报告 18 个对象中 10 个中等规模模型正确生成。官方仓库的输入描述经过对照协议文档和参考模型的提炼与重排。本文核查的是作者机构摘要及官方工件，对未取得全文的定理细节不作扩展解释。不能把 AutoSM 描述为“只有一次提示、直接生成代码、完全没有语义机制”。[L02][L03]

**TamarinAgent。** 2026 年预印本采用带出处及置信提示的协议 IR、人工审核、SAPIC+ 生成和保持含义的修复流程，并明确承认其翻译正确性尚未证明。其相关设计与本项目的结构化审核存在重叠。因此，六类视图、引用出处或“修复应保留原意”本身不能作为独占创新点。置信分数引导审核注意力，不等于形式保证。[L04]

**SAPIC / SAPIC+。** 这类研究在形式化过程语言与验证工具之间建立语义连接或多工具翻译，具有明确的形式语言对象和理论贡献。它们解决的是形式输入到后端的关系；项目不能凭一个自定义受限核心声称比成熟翻译理论更强。SylphTR 的要求审核和实际候选核对更适合被理解为上游及逐候选补充。[L05][L10]

**逐次翻译验证。** Alive2 等工作强调检查某一次实际变换结果，说明“翻译器存在”与“本次结果已验证”可以分开。它面向 LLVM，不能当成本项目密码协议能力基线；可借鉴的是逐候选验证思想。本文将该联系标为研究解释，不声称已经实现 Alive2 式通用等价判定。[L09]

### 16.2 当前可以主张的相对特点

| 比较维度 | SylphTR 当前机制及依据 | 合理优势解释 | 仍需验证 |
| --- | --- | --- | --- |
| 实际候选核对 | 源义务从要求出发，重新解析候选；72 变体与修复记录 | 有助于定位模板、代码或修复产物中的具体偏差 | 相对现有系统增量检出、误报与成本 |
| 修改范围控制 | 实际差异、固定要求、版本失效和重新检查 | 有助于区分建模纠正与偷偷改变协议 | 更广任务上的有效恢复率与人工负担 |
| 证据绑定 | 候选/要求/检查器身份，分立结果，未决不通过 | 便于审计结果究竟对应什么 | 全链条可移植复现与可用性成本 |
| 局部形式联系 | 受限核心及实际实例，有明确未证明项 | 能给部分转换或执行关系机械依据 | 官方 Tamarin 语义连接及范围扩展 |
| 生成器可替换 | 编译器和可选 LoRA 候选经过共同检查 | 便于区分生成技术收益与验收标准 | 同预算、同任务、同检查条件的 A/B |

上述是机制层的可辩护特点与潜在研究优势。比较中没有进行统一复现实验，不能把它们写成“比 AutoSM 更准确”“比 TamarinAgent 更保真”“已经解决语义鸿沟”。也不能从对方论文未强调某机制，推断其工具绝对没有该能力。

项目最有价值的论文主张应聚焦：**在固定要求下，独立检查实际候选并限制纠正，是否能保留合法改写、发现会改变协议含义的偏差，并在可审计的成本下恢复候选？** 该主张同时包含可以验证的正向效果和可以推翻它的失败条件。[S02]

## 17. Token 研究：同一验收条件下减少无效工作

历史调用审计包含 135 次模型调用、2,052,981 个供应商报告 Token。其中 27 次需求纠正调用使用 1,065,478 Token，输入为 1,046,694，占该类约 98.24%。这些来自多批次和可能不同实验分支，不能当成一条标准流水线的平均耗时或单协议成本。[S32]

离线重建 27 个纠正请求时，19 个可形成配对，准备消息及 Schema 的 UTF-8 字节从 1,882,971 降到 1,285,111，缩减 31.75%；另 8 个仍被预算阻断。19 个配对都回退到完整可用计划，不能把结果说成依赖切片成功。字节不是 Token，准备负载也不是供应商实际线路负载；报告中的 Token 节省和生成质量变化为 `null`。[S32]

“先骨架、后细化”已经有可选入口：第一步生成六类简要骨架和原文引用，第二步将其作为未确认阅读辅助加入原有详细抽取。骨架不替换原文、不改变最终结构检查，两个模型调用共享账本和预算，均应计费。代码限制第一步输出并检查完整结束、结构和出处，但尚无证据证明额外一次调用能够降低总成本或提高质量。[S33]

```text
算法 6：骨架后细化（已实现入口，效果待评估）
K ← 模型(完整原文、六类骨架结构、不得补事实的规则)
若输出不完整、结构不合法或无源事实：停止并澄清
将 K 标记为未确认建议，连同完整原文送入详细抽取
按原有要求审核及验收流程继续
成本 = 骨架调用 + 细化调用 + 所有纠正 + 工具与人工成本
比较时保持数据划分、预算、停止条件与验收谓词一致
```

更准确的优化目标是“在相同可接受质量条件下的总成本”。仅减少输入长度可能损失必要依赖；仅降低单次成本可能增加重试。当前文档没有把任何路径称作“最优 Token 路径”。

## 18. 工程入口、运行状态与复现

主要代码分布包括 `requirements/` 的结构计划、审核和澄清，`compiler/` 的动作展开与编译，`verification/` 的源码义务与形式连接，`formal/` 的 Lean 对象，`runtime/` 的 API、工作流和存储，`rag/` 与 `training/` 的候选辅助，以及 `apps/benchmark-web/` 的工作台。旧 `benchmark/` 中的兼容入口不能作为唯一实现位置。[S01]

工作台中的字段、诊断、候选和历史记录应看成同一任务的多个版本视图。真实演示可以展示一次原文解释、一个字段诊断、保存后的新版本和相应归档；如果播放的是历史记录，要明确说明。2026-11-06 的试运行记录只能支持人工审核及保存链路，不能包装成现场自动生成并证明安全。[S34]

### 主要接口与状态流

前端通过同源代理访问本机后端，默认后端地址为 `http://127.0.0.1:8788`；代理读取服务端令牌并注入后端请求。实际 API 是项目自建 HTTP 路由，不能按 FastAPI 的自动接口约定理解。回环本地模式和可信网关模式有不同身份要求；该设计不是现成的通用公网多租户认证方案。[S39]

| 接口 | 关键输入与返回 | 用途及边界 |
| --- | --- | --- |
| `GET /api/health` | 能力与依赖报告，可返回 503 | 就绪检查，不是协议验收 |
| `POST /api/requirement-clarifications` | 原文、任务模式、模型配置、意图；200 或 202 | 提取/更正；异步返回 Location |
| `GET /api/requirement-clarifications/{id}` | 当前草案或后台状态 | 恢复审核与轮询 |
| `POST .../{id}/resolve` | 草案哈希、明确确认、patches | 服务端重验；可能仍需澄清 |
| `POST /api/generation-workflows` | 显式 `semantic_action`、确认记录/环境与配置 | 创建任务，返回 202 |
| `GET /api/generation-workflows/{id}` | 当前工作流和裁决 | 不直接信任浏览器缓存 |
| `POST .../{id}/pause·resume·retry·cancel` | 对应控制请求；resume 要求空体 | 生命周期控制不重置冻结要求 |
| `POST .../{id}/semantic-fidelity` | 绑定实际候选和报告的审核信封 | 独立保真审核及严格重算 |
| `GET .../{id}/model` | 当前严格接受的任务身份 | 返回核验后的字节及摘要 |

表中的 `...` 表示上一行所对应的完整资源前缀；pause、resume、retry、cancel 是四个分别的路径。详细字段、11 个端点及逐行来源已保存于机器可读架构审计。[S39]

专用 model 下载端点要求 `unified_verdict.accepted=true`，普通开发候选即使可以在工作台查看，也不保证可由该端点下载。状态可能为 `awaiting_fidelity`、`paused`、`cancelled`、`timeout` 或 `rejected`；流程的 `succeeded` 仍应配合最终裁决读取。存储层会拒绝取消后晚到的更新及未经显式恢复的回到运行状态。[S04][S39]

后台保存工作流快照 `generation-workflows/<workflow_id>/workflow.json` 和逐候选 `semantic-action-workflows/<run_id>/result.json`，以及相应摘要和主机回执。浏览器历史主要提供索引，恢复时以后端当前投影为准。不要复制一个旧 `passed` 字段来充当新候选证据。[S39]

### 本轮实际执行记录

| 检查 | 观察结果 | 保存位置 |
| --- | --- | --- |
| bundled Python 的 smoke | CLI 导入因缺少 PyYAML 失败 | `reproduction/smoke-01/` |
| 项目 `.venv` 的 smoke | CLI 通过；测试清单因 `tests.unit.test_wsl_distribution` 未分组失败 | `reproduction/smoke-02/` |
| 单独公共正反例离线准备 | `all_offline_expectations_met=true`，外部调用 0 | `reproduction/public-pilot-direct/` |

离线正反例输出同时明确 `ready=false`、`accepted=false`、`user_confirmed=false`。这是期望边界：它运行可离线完成的准备和检查，不代替真实模型、Lean、Tamarin 或人工确认。本轮没有更改生产实现来让复验通过，也没有重新训练、调用收费模型或重跑远程证明器。[S35—S37]

下面是复现入口示例，应使用已有依赖环境，并为每次运行选择新的输出目录。文档提供命令不意味着这些较重检查都在本轮执行过。

```powershell
# 本轮已执行的两类入口
.venv/Scripts/python.exe tools/reproducibility/reproduce.py smoke --output <新的报告目录>
.venv/Scripts/python.exe tools/evaluation/prepare_public_trace_pilot.py --output <新的正反例目录>

# 后续按环境配置选择；本轮未执行
.venv/Scripts/python.exe tools/reproducibility/reproduce.py core --output <新的核心测试目录>
.venv/Scripts/python.exe tools/reproducibility/reproduce.py formal --lake <已有Lake入口> --output <新的形式检查目录>
```

源码分发、索引构建、模型与证明器配置分别有复现文档。必须固定依赖及工具身份，记录环境失败，并保留每项查询状态。完整生成需要当前有效的需求确认、允许的提供器和预算配置；存在按钮或环境变量只是配置证据，不是当前就绪证明。[S01][S35]

## 19. 局限与下一轮可证伪评估

第一类局限是**语义入口**：抽取、原文出处和人工确认仍可能共同遗漏信息。第二类是**覆盖范围**：义务检查和形式核心覆盖的是已支持的语法及机制，不能外推到任意协议。第三类是**证据独立性**：受控变体、训练记录和监控集共享祖先，独立泛化尚未建立。第四类是**工具连接与复现**：受限语义与官方 Tamarin 仍有边界，环境及检查器变动会使历史证据失去当前效力。

第五类是**使用成本**：更严格的检查可能增加拒绝、澄清和人工审核；没有测量前不能只谈收益。第六类是**维护漂移**：部分说明文档仍包含旧合同或诊断版本，运行路径应以当前源码和实际日志为准。第七类是**学习归因**：训练发生、回执存在、接口连通和编译器回退成功不能混为学习提升。[S02][S23][S31]

建议下一轮评估先冻结任务和验收合同，再设置共同条件下的实验臂：生成基线；基线加源码义务；再加范围约束修复；分别比较有无 RAG、LoRA，以及骨架细化。每个实验臂读取相同初始描述、攻击假设和目标；使用同样的候选预算、工具时间、人工审核规则及最大重试次数。

至少记录六类结果：合法候选保持、语义故障检出及误报、固定要求恢复率、越界修改拒绝、完整功能/安全查询状态、总 Token/工具时间/人工时间。共享家族和祖先应按组隔离；让独立审阅者标记要求及偏差；预先定义不支持、无效、超时和取消如何进入分母。未完成任务不能从分母中消失。[S02]

若增量检查没有发现更多真实偏差、严重误拒合法表示，或修复只是依靠修改要求获得通过，则应收缩相应贡献。若骨架增加的开销大于减少的纠正成本，则不应启用为默认路径。这些结果都能推动项目从“机制很多”走向可评价的研究问题。

## 20. 面向大模型的读取约定与防误读摘要

以下内容可作为后续研究助手的项目入口说明。它描述读取事实的方式，不授予修改配置、启动训练、外发数据或调用收费服务的权限。

```text
项目：SylphTR / Python package sylph_tr / CLI sylph-tr
研究问题：怎样核对自动候选仍然表达已经声明的协议要求？
主线：可审核计划 → 实际候选义务核对 → 固定要求修复及重新检查
默认新前端路线：semantic_action；默认候选提供器：compiler
当前源语义合同：sylph-tr.source-semantics/3.0
资料优先级：当前代码和可复核工件 > 当前研究文档 > PPT/讲稿
每个结论必读：status、对象身份、检查器身份、观察、scope、limitations
每个修改必问：是否改变要求/威胁/目标？新候选的证据是否重建？
禁止外推：72变体不是72协议；9035记录不是9035标准
禁止外推：V8 monitor不是独立测试；局部Lean不是完整Tamarin精化
禁止外推：RAG分数/出处/模型置信不提供证明权力
禁止外推：保存回执/入口存在/编译回退不等于LoRA质量提升
未知处理：保留unknown/unverified/unsupported/timeout等状态
比较规则：没有共同条件实验，不写总体性能优于相关工作
先读本文，再按配套 evidence-index.json 的文件与哈希定位实现
```

为防止“同名不同义”，还应区分：需求计划是声明对象关系的结构；动作计划是实现行为的序列或依赖结构；候选是实际代码；轨迹是执行中的状态与事件序列；义务是待满足的要求；证据是特定对象上的检查结果；合同是主机验收的约束与身份集合；严格验收是相关前提均满足后的裁决。

## 21. 可以直接用于对外介绍的技术定位

SylphTR 将密码协议自动建模组织为一个围绕固定要求的核对过程。系统先把原文转换为具有对象引用、出处和澄清记录的统一需求计划，再检查实际候选中的消息绑定、数据获得、状态消耗和接受条件；发生偏差时限制修改范围，并为新候选重新建立证据。当前实现具有受控故障与修复记录、部分跨机制工件和受限形式证明支持，其研究价值在于让候选的依据、偏差和验收边界可审阅、可定位、可回查。下一步需要用独立任务和固定预算验证增量收益及成本。

## 22. 证据与参考文献导航

以下索引由本轮读取对象生成，包含全文路径和定位。完整 SHA-256、审计补充、复验记录及主张边界见配套 `evidence-index.json`。行号用于定位，文件内容变化后应以哈希及符号名重新核对。

### S01 项目定位、版本与工程入口

[README.md，第 1 行](D:/sylph-tr/README.md:1)；[pyproject.toml，第 1 行](D:/sylph-tr/pyproject.toml:1)。


### S02 可证伪研究问题与评估边界

[requirement-preserving-model-checking.md，第 1 行](D:/sylph-tr/docs/research/requirement-preserving-model-checking.md:1)。


### S03 任务模式与前端实际默认

[page.tsx，第 1 行](D:/sylph-tr/apps/benchmark-web/app/page.tsx:1)；[BenchmarkConsole.tsx，第 247 行](D:/sylph-tr/apps/benchmark-web/app/BenchmarkConsole.tsx:247)；[ProtocolRequirementReview.tsx，第 670 行](D:/sylph-tr/apps/benchmark-web/app/components/ProtocolRequirementReview.tsx:670)；[server.py，第 3654 行](D:/sylph-tr/src/sylph_tr/runtime/api/server.py:3654)；[structured_requirement_review.py，第 1212 行](D:/sylph-tr/src/sylph_tr/requirements/structured_requirement_review.py:1212)。


### S04 确认、严格裁决与历史路线

[runtime_workflow_lifecycle.py，第 45 行](D:/sylph-tr/src/sylph_tr/runtime/workflow/runtime_workflow_lifecycle.py:45)；[structured_requirement_review.py，第 1280 行](D:/sylph-tr/src/sylph_tr/requirements/structured_requirement_review.py:1280)；[runtime_clarification.py，第 721 行](D:/sylph-tr/src/sylph_tr/runtime/api/runtime_clarification.py:721)；[runtime_proof_control.py，第 130 行](D:/sylph-tr/src/sylph_tr/runtime/workflow/runtime_proof_control.py:130)；[strict_verdict.py，第 264 行](D:/sylph-tr/src/sylph_tr/acceptance/strict_verdict.py:264)。


### S05 六类视图、Schema与出处映射

[structured_requirement_review.py，第 1 行](D:/sylph-tr/src/sylph_tr/requirements/structured_requirement_review.py:1)；[requirementClarification.ts，第 460 行](D:/sylph-tr/apps/benchmark-web/app/lib/requirementClarification.ts:460)。


### S06 联合抽取提示与模型调用

[runtime_clarification.py，第 475 行](D:/sylph-tr/src/sylph_tr/runtime/api/runtime_clarification.py:475)。


### S07 结构/关系审阅与确认

[structured_requirement_review.py，第 884 行](D:/sylph-tr/src/sylph_tr/requirements/structured_requirement_review.py:884)；[runtime_clarification.py，第 721 行](D:/sylph-tr/src/sylph_tr/runtime/api/runtime_clarification.py:721)。


### S08 需求展开、当前环境与局部证据

[requirement_semantic_plan.py，第 1091 行](D:/sylph-tr/src/sylph_tr/requirements/requirement_semantic_plan.py:1091)；[semantic_action_environment.py，第 56 行](D:/sylph-tr/src/sylph_tr/requirements/semantic_action_environment.py:56)；[semantic_evidence.py，第 1 行](D:/sylph-tr/src/sylph_tr/compiler/semantic_evidence.py:1)；[canonical_source_obligations.py，第 416 行](D:/sylph-tr/src/sylph_tr/verification/canonical_source_obligations.py:416)。


### S09 动作合同与确定性编译

[semantic_action_schema.py，第 109 行](D:/sylph-tr/src/sylph_tr/generation/planning/semantic_action_schema.py:109)；[semantic_action_compilation.py，第 531 行](D:/sylph-tr/src/sylph_tr/compiler/semantic_action_compilation.py:531)；[semantic_action_pipeline.py，第 476 行](D:/sylph-tr/src/sylph_tr/runtime/workflow/semantic_action_pipeline.py:476)。


### S10 实际源码义务与支持范围

[canonical_source_obligations.py，第 1 行](D:/sylph-tr/src/sylph_tr/verification/canonical_source_obligations.py:1)；[event_compilation.py，第 79 行](D:/sylph-tr/src/sylph_tr/verification/event_compilation.py:79)。


### S11 局部知识、状态与事件

[semantic_evidence.py，第 1 行](D:/sylph-tr/src/sylph_tr/compiler/semantic_evidence.py:1)；[canonical_source_obligations.py，第 416 行](D:/sylph-tr/src/sylph_tr/verification/canonical_source_obligations.py:416)；[event_compilation.py，第 196 行](D:/sylph-tr/src/sylph_tr/verification/event_compilation.py:196)。


### S12 V4数学对象与双向有限轨迹

[MessageTheoryV4.lean，第 9 行](D:/sylph-tr/formal/SylphTRFormal/MessageTheoryV4.lean:9)；[AdversaryV4.lean，第 9 行](D:/sylph-tr/formal/SylphTRFormal/AdversaryV4.lean:9)；[CanonicalTraceV4.lean，第 3 行](D:/sylph-tr/formal/SylphTRFormal/CanonicalTraceV4.lean:3)。


### S13 V6及命名合同连接

[SourceStatefulV6.lean，第 196 行](D:/sylph-tr/formal/SylphTRFormal/SourceStatefulV6.lean:196)；[SourceReflectionV6.lean，第 76 行](D:/sylph-tr/formal/SylphTRFormal/SourceReflectionV6.lean:76)；[AuthenticationFormulaV6.lean，第 3 行](D:/sylph-tr/formal/SylphTRFormal/AuthenticationFormulaV6.lean:3)；[ActualSourceStatefulV6.lean，第 7998 行](D:/sylph-tr/artifacts/offline-finals-readiness-20261105-190936/actual-candidate-final/bundle/ActualSourceStatefulV6.lean:7998)；[report.json，第 2 行](D:/sylph-tr/artifacts/offline-finals-readiness-20261105-190936/actual-candidate-final/check/report.json:2)；[SourceContractV7.lean，第 118 行](D:/sylph-tr/formal/SylphTRFormal/SourceContractV7.lean:118)；[TRUST_MODEL.md，第 121 行](D:/sylph-tr/formal/TRUST_MODEL.md:121)。


### S14 受限表面、参考语法与攻击者覆盖

[TRUST_MODEL.md，第 138 行](D:/sylph-tr/formal/TRUST_MODEL.md:138)；[FullTheoryV10.lean，第 64 行](D:/sylph-tr/formal/SylphTRFormal/FullTheoryV10.lean:64)；[ActualSourceStatefulV6.lean，第 8126 行](D:/sylph-tr/artifacts/offline-finals-readiness-20261105-190936/actual-candidate-final/bundle/ActualSourceStatefulV6.lean:8126)；[ReferenceSyntaxV11.lean，第 330 行](D:/sylph-tr/formal/SylphTRFormal/ReferenceSyntaxV11.lean:330)；[ReferenceExecutionV12.lean，第 4 行](D:/sylph-tr/formal/SylphTRFormal/ReferenceExecutionV12.lean:4)；[report.json，第 28 行](D:/sylph-tr/artifacts/offline-finals-readiness-20261105-190936/actual-candidate-final/check/report.json:28)。


### S15 局部修复定理及实际证明包

[SourceRepairV13.lean，第 3 行](D:/sylph-tr/formal/SylphTRFormal/SourceRepairV13.lean:3)；[ActualSourceStatefulV6.lean，第 8033 行](D:/sylph-tr/artifacts/offline-finals-readiness-20261105-190936/actual-candidate-final/bundle/ActualSourceStatefulV6.lean:8033)；[source_proof_bundle.py，第 36 行](D:/sylph-tr/src/sylph_tr/verification/source_proof_bundle.py:36)；[report.json，第 2 行](D:/sylph-tr/artifacts/offline-finals-readiness-20261105-190936/actual-candidate-final/check/report.json:2)；[provenance.json，第 2 行](D:/sylph-tr/artifacts/offline-finals-readiness-20261105-190936/actual-candidate-final/provenance.json:2)。


### S16 受控变体与修复实验

[result.json，第 5 行](D:/sylph-tr/artifacts/report-review-closure-20261018-233638/case-03/result.json:5)；[frozen-manifest.json，第 108 行](D:/sylph-tr/artifacts/structure-utility-20261018-run01/frozen-manifest.json:108)；[summary.json，第 2 行](D:/sylph-tr/artifacts/structure-utility-20261018-run01/summary.json:2)；[results.json，第 1 行](D:/sylph-tr/artifacts/structure-utility-20261018-run01/results.json:1)。


### S17 修复权限和证据失效

[semantic_repair_contract.py，第 19 行](D:/sylph-tr/src/sylph_tr/generation/repair/semantic_repair_contract.py:19)。


### S18 公共子集检索

[semantic_action_rag.py，第 52 行](D:/sylph-tr/src/sylph_tr/rag/semantic_action_rag.py:52)。


### S19 BM25/RRF排序

[ranking.py，第 1 行](D:/sylph-tr/src/sylph_tr/rag/ranking.py:1)。


### S20 独立全库检索组件

[hybrid.py，第 29 行](D:/sylph-tr/src/sylph_tr/rag/hybrid.py:29)；[verifier_conditioned_rag.py，第 258 行](D:/sylph-tr/src/sylph_tr/rag/verifier_conditioned_rag.py:258)。


### S21 开发数据身份

[summary.json，第 1 行](D:/sylph-tr/artifacts/training-curated-merged-20261022-v30/summary.json:1)；[source_manifest.jsonl，第 1 行](D:/sylph-tr/artifacts/training-curated-merged-20261022-v30/source_manifest.jsonl:1)；[split_manifest.json，第 1 行](D:/sylph-tr/artifacts/training-curated-merged-20261022-v30/split_manifest.json:1)。


### S22 V8结构组划分

[split.json，第 1 行](D:/sylph-tr/artifacts/code-test-data-20261022/交付/2026密码竞赛复赛程序与测试材料/03测试数据/07LoRA评测/V8/split.json:1)。


### S23 V7实现及历史归因

[lora-v7-integration.md，第 1 行](D:/sylph-tr/docs/development/lora-v7-integration.md:1)；[local_lora_provider.py，第 104 行](D:/sylph-tr/src/sylph_tr/runtime/providers/local_lora_provider.py:104)；[PROVENANCE.json，第 1 行](D:/sylph-tr/benchmarks/lora-v7/PROVENANCE.json:1)。


### S24 实际监控样本

[train.jsonl，第 1 行](D:/sylph-tr/artifacts/training-curated-merged-20261022-v30/train.jsonl:1)；[provenance.json，第 1 行](D:/sylph-tr/artifacts/dataset-composition-20261110/sample-mutual-signature-challenge/provenance.json:1)；[requirement_semantic_plan.json，第 1 行](D:/sylph-tr/artifacts/dataset-composition-20261110/sample-mutual-signature-challenge/requirement_semantic_plan.json:1)；[semantic_action_plan.json，第 1 行](D:/sylph-tr/artifacts/dataset-composition-20261110/sample-mutual-signature-challenge/semantic_action_plan.json:1)；[rag_context.json，第 1 行](D:/sylph-tr/artifacts/dataset-composition-20261110/sample-mutual-signature-challenge/rag_context.json:1)；[target.spthy，第 14 行](D:/sylph-tr/artifacts/dataset-composition-20261110/sample-mutual-signature-challenge/target.spthy:14)。


### S25 V8内容投影

[sanitize_rag.py，第 1 行](D:/sylph-tr/artifacts/code-test-data-20261022/交付/2026密码竞赛复赛程序与测试材料/01程序主要代码/LoRA实验代码/V8/sanitize_rag.py:1)。


### S26 V8答案监督与低秩训练

[run_training.py，第 116 行](D:/sylph-tr/artifacts/code-test-data-20261022/交付/2026密码竞赛复赛程序与测试材料/01程序主要代码/LoRA实验代码/V8/run_training.py:116)。


### S27 V8实际训练归档

[monitor.jsonl，第 1 行](D:/sylph-tr/artifacts/training-resume-deployment-20261022/new-gpu-backup/step-00450/telemetry/monitor.jsonl:1)；[training.jsonl，第 1 行](D:/sylph-tr/artifacts/training-resume-deployment-20261022/new-gpu-backup/step-00450/telemetry/training.jsonl:1)；[latest-checkpoint.json，第 1 行](D:/sylph-tr/artifacts/training-resume-deployment-20261022/new-gpu-backup/step-00450/telemetry/latest-checkpoint.json:1)；[config.json，第 1 行](D:/sylph-tr/artifacts/training-resume-deployment-20261022/new-gpu-backup/step-00450/telemetry/config.json:1)；[model-loaded.json，第 1 行](D:/sylph-tr/artifacts/training-resume-deployment-20261022/new-gpu-backup/step-00450/telemetry/model-loaded.json:1)；[progress.json，第 1 行](D:/sylph-tr/artifacts/training-resume-deployment-20261022/new-gpu-backup/step-00450/telemetry/progress.json:1)。


### S28 V7实际六例结果

[evidence-summary.json，第 1 行](D:/sylph-tr/benchmarks/lora-v7/evidence/evidence-summary.json:1)；[complete-execution-probe-summary.json，第 1 行](D:/sylph-tr/benchmarks/lora-v7/evidence/complete-execution-probe-summary.json:1)。


### S29 跨机制与Tamarin查询

[checks.json，第 2 行](D:/sylph-tr/artifacts/rag-codegen-primitive-completion-20261021-154017/pilot-30/cases/primitive-mac-f61f41f17bcfb0/checks.json:2)；[binding.json，第 2 行](D:/sylph-tr/artifacts/rag-codegen-primitive-completion-20261021-154017/recorded-lean-pilot30/primitive-mac-f61f41f17bcfb0/binding.json:2)；[checks.json，第 2 行](D:/sylph-tr/artifacts/training-dataset-completion-20261021-134709/signed-dh-candidates-v3/cases/signed-dh-baseline/checks.json:2)；[compile-replay.json，第 2 行](D:/sylph-tr/artifacts/training-dataset-completion-20261021-134709/signed-dh-candidates-v3/cases/signed-dh-baseline/compile-replay.json:2)；[verification-results.json，第 2 行](D:/sylph-tr/artifacts/autosm18-remote-tamarin-20261022-132051/verification-results.json:2)；[验证方法与边界.txt，第 3 行](D:/sylph-tr/artifacts/autosm18-remote-tamarin-20261022-132051/验证方法与边界.txt:3)。


### S30 本轮数据与训练重计

[data-rag-training-audit.json，第 1 行](D:/sylph-tr/artifacts/technical-overview-20261113/research/data-rag-training-audit.json:1)。


### S31 本轮形式工件与日志完整性审计

[formal-evidence-audit.json，第 1 行](D:/sylph-tr/artifacts/technical-overview-20261113/research/formal-evidence-audit.json:1)；[TRUST_MODEL.md，第 5 行](D:/sylph-tr/formal/TRUST_MODEL.md:5)；[PROOF_COMPENDIUM.md，第 68 行](D:/sylph-tr/formal/PROOF_COMPENDIUM.md:68)。


### S32 历史Token账本与离线字节计量

[report.json，第 835 行](D:/sylph-tr/artifacts/token-path-study-20261105/report.json:835)。


### S33 骨架后细化入口

[hierarchical_generation.py，第 1 行](D:/sylph-tr/src/sylph_tr/requirements/hierarchical_generation.py:1)。


### S34 真实工作台审核记录

[试运行记录.txt，第 1 行](D:/sylph-tr/artifacts/workbench-live-trial-20261106/试运行记录.txt:1)。


### S35 离线复现入口与首次环境失败

[reproduce.py，第 1 行](D:/sylph-tr/tools/reproducibility/reproduce.py:1)；[report.json，第 1 行](D:/sylph-tr/artifacts/technical-overview-20261113/reproduction/smoke-01/report.json:1)；[cli.log，第 1 行](D:/sylph-tr/artifacts/technical-overview-20261113/reproduction/smoke-01/cli.log:1)。


### S36 本轮完整smoke阻断

[report.json，第 1 行](D:/sylph-tr/artifacts/technical-overview-20261113/reproduction/smoke-02/report.json:1)；[test-manifest.log，第 1 行](D:/sylph-tr/artifacts/technical-overview-20261113/reproduction/smoke-02/test-manifest.log:1)。


### S37 本轮独立正反例复验

[preparation.json，第 1 行](D:/sylph-tr/artifacts/technical-overview-20261113/reproduction/public-pilot-direct/preparation.json:1)；[artifact-sha256.json，第 1 行](D:/sylph-tr/artifacts/technical-overview-20261113/reproduction/public-pilot-direct/artifact-sha256.json:1)。


### S38 真实动作路径及默认检索

[semantic_execution_actions.py，第 54 行](D:/sylph-tr/src/sylph_tr/runtime/workflow/stages/semantic_execution_actions.py:54)；[runtime_semantic_execution.py，第 199 行](D:/sylph-tr/src/sylph_tr/runtime/workflow/runtime_semantic_execution.py:199)；[semantic_execution_local_repair.py，第 94 行](D:/sylph-tr/src/sylph_tr/runtime/workflow/stages/semantic_execution_local_repair.py:94)；[runtime_retrieval.py，第 490 行](D:/sylph-tr/src/sylph_tr/runtime/workflow/runtime_retrieval.py:490)；[retrieval_search.py，第 1 行](D:/sylph-tr/src/sylph_tr/generation/search/retrieval_search.py:1)；[semantic_action_rag.py，第 52 行](D:/sylph-tr/src/sylph_tr/rag/semantic_action_rag.py:52)；[ranking.py，第 1 行](D:/sylph-tr/src/sylph_tr/rag/ranking.py:1)；[paper_reference_runtime.py，第 31 行](D:/sylph-tr/src/sylph_tr/rag/paper_reference_runtime.py:31)；[runtime.json，第 1 行](D:/sylph-tr/knowledge_base/paper_artifacts/runtime.json:1)；[server.py，第 1470 行](D:/sylph-tr/src/sylph_tr/runtime/api/server.py:1470)。


### S39 API、代理、存储与状态

[route.ts，第 1 行](D:/sylph-tr/apps/benchmark-web/app/api/sylph/[...path]/route.ts:1)；[server.py，第 3654 行](D:/sylph-tr/src/sylph_tr/runtime/api/server.py:3654)；[semantic_execution_completion.py，第 79 行](D:/sylph-tr/src/sylph_tr/runtime/workflow/stages/semantic_execution_completion.py:79)；[runtime_workflow_store.py，第 63 行](D:/sylph-tr/src/sylph_tr/runtime/storage/runtime_workflow_store.py:63)；[semantic_action_pipeline.py，第 434 行](D:/sylph-tr/src/sylph_tr/runtime/workflow/semantic_action_pipeline.py:434)；[BenchmarkConsole.tsx，第 337 行](D:/sylph-tr/apps/benchmark-web/app/BenchmarkConsole.tsx:337)；[workflowWorkspace.ts，第 8 行](D:/sylph-tr/apps/benchmark-web/app/lib/workflowWorkspace.ts:8)；[runtime_proof_control.py，第 287 行](D:/sylph-tr/src/sylph_tr/runtime/workflow/runtime_proof_control.py:287)。


## 原始研究与官方资料

**L01** [Tamarin Prover Manual, Modeling Issues](https://tamarin-prover.com/manual/master/book/010_modeling-issues.html)。官方手册；执行存在性与空真。

**L02** [Mao et al. LLM-Aided Automatic Modeling for Security Protocol Verification. ICSE 2025. DOI:10.1109/ICSE55347.2025.00197](https://ink.library.smu.edu.sg/sis_research/10297/)。作者机构摘要；本轮未取得主论文全文，不扩展定理细节。

**L03** [AutoSM 官方研究工件](https://github.com/zerrymore/AutoSM)。输入与多阶段建模说明；版本未作为本项目对照运行。

**L04** [Li et al. Confidence-Guided Protocol IR for LLM-Aided Security Protocol Modeling. arXiv:2609.37396v1, 2026](https://arxiv.org/html/2609.37396v1)。TamarinAgent 原始预印本，主要依据§2及§5.2；未称已在会议发表。

**L05** [Cheval et al. SAPIC+: protocol verifiers of the world, unite! USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/cheval)。官方论文入口；形式输入翻译与多工具联系。

**L06** [Lewis et al. Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks, 2020](https://arxiv.org/abs/2005.11401)。原始RAG研究；不将论文收益转移为本项目收益。

**L07** [Hu et al. LoRA: Low-Rank Adaptation of Large Language Models, 2021](https://arxiv.org/abs/2106.09685)。冻结基座与低秩适配原理。

**L08** [Dettmers et al. QLoRA: Efficient Finetuning of Quantized LLMs, 2023](https://arxiv.org/abs/2305.14314)。冻结量化基座与低秩训练原理。

**L09** [Lopes et al. Alive2: Bounded Translation Validation for LLVM. PLDI 2021](https://web.ist.utl.pt/nuno.lopes/pubs/alive2-pldi21.pdf)。逐次翻译验证的概念参照；非密码协议对照系统。

**L10** [Kremer and Künnemann. Automated analysis of security protocols with global state, 2014](https://arxiv.org/abs/1403.1142)。SAPIC原始过程语言到多重集重写研究。
