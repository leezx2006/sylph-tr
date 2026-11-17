# Sylph-TR 方法论、研究价值与正确性证据报告

> 版本：2026-08-22  
> 性质：面向论文选题、系统设计和后续证明工作的证据审计  
> 检索范围：安全协议形式化、自动形式化、受约束代码生成、规格测试、程序综合、验证器引导搜索、编译正确性、检索增强和风险控制等一手论文与官方技术资料

## 摘要

本报告的结论不是“整个 Sylph-TR 已被证明完全正确”，而是以下更精确的判断：

1. **方法论是成立的。** 将自然语言需求、强类型 Protocol DSL、确定性编译、Tamarin 证明、独立充分性契约和哈希绑定证据分层，是符合形式化方法基本信任边界的设计。
2. **项目价值是真实的。** 文献已经反复证明：可编译、可证明和忠实于原始需求是三个不同问题；协议模型还特别容易出现不可执行模型、空洞性质和错误的事件绑定。
3. **若只做 DSL、RAG、beam 或 verifier feedback，创新不足。** PICARD、SynCode、Type-Constrained Code Generation、AutoSM、Tamgram、IronSpec、AlphaVerus 等已经覆盖这些单点思想。
4. **最有潜力的核心贡献是一个窄组合：** 对 LLM 联合生成的协议模型与安全性质，刻画能够保持内部接口和验证结果、但破坏外部需求的相关漂移；再用候选独立的协议契约、联合变异族和可观察轨迹义务进行有界认证。
5. **当前已有实现证据，但核心元理论尚未闭合。** 2026-08-22 的定向 88 项测试全部通过；全量 482 项测试中，479 项通过、1 项跳过、1 项因新测试未加入分组清单而报错、1 项因未配置外部向量模型缓存而失败。Protocol DSL 与 adequacy 核心没有回归失败，但 DSL 操作语义和 DSL→Tamarin 双向轨迹保持仍需机械化或至少纸面严格证明。
6. **效果提升仍是经验命题。** 历史实验表明 RAG 能提高进入 parser/verifier 的比例，却没有提高严格成功率；五案例真实实验中各条件 strict success 都是 0/5。因此不能以现有证据声称系统已经显著提升端到端代码生成正确率。

综合判断：Sylph-TR 已经具备一篇强实证/系统论文的工程骨架，也具备发展成形式化论文的理论入口；能否达到顶会强度，取决于是否完成“非自证性—在线静态语义—编译轨迹保持—契约相对接受健全性”这一条真正非平凡的证明链，并用自然生成样本验证相关漂移并非人工玩具现象。

---

## 1. “证明正确”到底意味着什么

对生成式形式化系统，至少要区分五种正确性：

| 层 | 判断 | 能排除什么 | 不能推出什么 |
|---|---|---|---|
| 结构正确 | JSON/AST 满足 schema | 缺字段、非法枚举、错误外形 | 类型、作用域和协议语义 |
| 静态语义正确 | `WF(P)` | 未声明变量、类型错误、非法构造、状态接口错误 | 模型可执行、性质成立 |
| 编译正确 | `M = κ(P)` 且保持规定观察 | 后端随意改写 DSL 意义 | DSL 忠实于自然语言需求 |
| 模型内验证正确 | `M ⊨ Φ` | 给定模型中的攻击或性质违反 | `M` 和 `Φ` 是否写对 |
| 需求充分性正确 | `Adeq_CR(P,M,Φ)` | 有界契约覆盖的遗漏、弱化和绑定漂移 | 任意自然语言含义的完全等价 |

因此，合理的严格接受式不是“Tamarin 返回 verified”，而是：

\[
Accept(R,P) \triangleq
WF(P) \land M=\kappa(P)
\land M\models\Phi(P)
\land Adeq_{C_R}(P,M,\Phi(P))
\land Bound(P,M,\Phi,C_R).
\]

其中 `Bound` 表示源码、性质、证明结果、契约和证书都绑定到同一个候选哈希。这个分层与 Tamarin 官方语义一致：Tamarin 检查的是给定多重集重写系统轨迹上的公式，而不是自然语言需求本身。[Tamarin foundations](https://tamarin-prover.com/manual/master/book/001_introduction.html)

### 1.1 三种“证明”证据

本报告使用三个不同标签：

- **数学证明：** 从明示前提演绎得到，结论只在这些前提下成立。
- **实现证据：** 代码、回归测试、反事实测试、真实 Tamarin 工件或哈希重放支持某个有限断言。
- **经验价值证据：** 对冻结数据和对照实验的统计结果；它不能由类型系统或定理推出。

论文中必须保留这三个标签。把测试通过写成“形式证明”，或把条件定理写成“系统已满足”，都会削弱可信度。

---

## 2. 系统方法论总图

建议把 Sylph-TR 的研究对象统一为：

\[
R \rightarrow C_R
\quad\text{和}\quad
R \rightarrow p_0 \xrightarrow{a_1} p_1 \cdots \xrightarrow{a_n} P
\xrightarrow{\kappa} (M,\Phi)
\xrightarrow{Tamarin} V.
\]

- `R`：自然语言需求与威胁模型；
- `C_R`：在不查看候选的条件下建立的有限协议契约；
- `p_i`：部分 Protocol DSL 状态；
- `a_i`：有限、强类型、经义务授权的生成动作；
- `P`：完整 Protocol DSL；
- `κ`：确定性编译器；
- `M`：Tamarin 模型；
- `Φ`：从 DSL 生成的性质；
- `V`：Tamarin 的 verified/falsified/unknown 结果。

严格接受由多层 gate 合取，而不是由生成模型评分决定：

\[
Gate_{strict}=Gate_{schema}\land Gate_{static}\land
Gate_{compile}\land Gate_{trace}\land Gate_{property}\land
Gate_{adequacy}\land Gate_{binding}.
\]

这里的 LLM、RAG、beam 和训练只负责提出或排序候选；它们不拥有关闭证明义务的权限。

---

## 3. 为什么这个问题有研究价值

### 3.1 “通过编译”与“语义忠实”之间存在真实鸿沟

自动形式化研究已经观察到形式产物可以通过 proof assistant 的编译，却遗漏假设、改变定义域或形成空洞命题。2026 年的 Beyond Compilation 在 400 个研究生数学命题上报告 89.5% 编译率，但共识忠实率只有 60.5%，出现 29 个百分点的 compile-pass/semantic-failure 缺口。[Beyond Compilation](https://arxiv.org/abs/2606.31002)

该结果不是协议领域的直接证明，但支持一个一般事实：

\[
Compile(F)=pass \centernot\Rightarrow Faithful_R(F).
\]

在协议领域，这个风险更严重，因为模型和性质经常由同一生成过程同时产生，双方可能一起删除 payload、交换角色位置、降低认证强度或改变 compromise exception。

### 3.2 “证明通过”也可能隐藏规格 bug

IronSpec 的出发点正是“保证只和规格本身一样可靠”，并用 sanity checking、Specification-Testing Proofs 和 specification mutation 测试规格；其评估在六个真实已验证系统中发现了十个规格 bug。[IronSpec, OSDI 2024](https://www.usenix.org/conference/osdi24/presentation/goldweber)

这直接支持 Sylph-TR 不应把 `M ⊨ Φ` 当成最终真值。但 IronSpec 也构成重要的创新边界：仅仅说“规格也可能错”或“做 mutation testing”不是新贡献。

### 3.3 协议性质存在空洞成立的经典风险

Tamarin 官方文档明确展示：如果触发 `Secret(m)` 的规则不可达，保密性蕴含式会空洞为真；官方建议先证明 exists-trace executability lemma。[Tamarin modeling issues](https://tamarin-prover.com/manual/master/book/010_modeling-issues.html)

经典 model checking 文献也把 antecedent 永不发生导致的平凡有效性定义为 vacuity，并研究 interesting witness 的生成。[Kupferman and Vardi, Vacuity Detection](https://doi.org/10.1007/s100090100062)

因此 Sylph-TR 的 canonical honest witness、action producer coverage 和 actionless transition 投影不是任意风格偏好，而是针对真实语义风险的措施。

### 3.4 手写协议模型困难，自动化需求已经被独立验证

AutoSM 将自然语言协议描述分阶段转为符号模型，使用形式执行模型与 sound transformations，并在 18 个真实协议中成功生成 10 个中等规模正确模型。[AutoSM, ICSE 2025](https://conf.researchr.org/details/icse-2025/icse-2025-research-track/230/LLM-aided-Automatic-Modeling-for-Security-Protocol-Verification)

ModelForge 自动生成 CPSA 定义，报告语法质量较好但协议细节仍需改进。[ModelForge](https://arxiv.org/abs/2506.07010) CryptoFormalEval 则让 LLM 与 Tamarin 交互发现新协议中的漏洞，显示了神经生成与符号验证结合的可行性，也暴露了模型实现 Tamarin 推理的困难。[CryptoFormalEval](https://arxiv.org/abs/2411.13627)

这些工作共同证明问题重要，但也说明“自然语言到协议模型”本身已不是空白。

---

## 4. 各方法的理论依据、项目作用与创新边界

## 4.1 强类型 Protocol DSL

### 方法依据

经典类型健全性用 preservation 与 progress 说明：良类型程序的求值不会破坏类型，且不会因已排除的类型错误卡住。Wright 与 Felleisen 给出了广泛采用的 syntactic type soundness 方法。[A Syntactic Approach to Type Soundness](https://doi.org/10.1006/inco.1994.1093)

Protocol DSL 的对应物不是通用程序值，而是协议项、角色知识和线性状态。其静态环境可以写成：

\[
\Sigma=(\Gamma,K,\Delta,\rho,\mathcal A,\mathcal O),
\]

其中 `Γ` 管变量和类型，`K` 管角色知识，`Δ` 管状态资源，`ρ` 管状态访问权，`A` 管 action signature，`O` 管开放义务。

基本判断为：

\[
\Gamma;K;\Delta;\rho\vdash_r e:\tau.
\]

### 仓库实现证据

- Schema 与 validator：[protocol_dsl.py](../../src/sylph_tr/generation/protocol_dsl.py)
- `access_roles`、`terminal`、actionless transition、honest witness 子序列、变量作用域、密码学 operand、receive destructor 和状态生命周期均有回归测试：[test_protocol_dsl.py](../../tests/test_protocol_dsl.py)
- 2026-08-22 定向测试中 `test_protocol_dsl.py` 全部通过。

### 可以宣称

- 在当前 validator 声明的有限语义范围内，系统能机器检查变量、类型、知识可构造性、状态接口、访问权限、action/property 绑定等错误。
- 生命周期比较按 state ID、arity、位置和字段类型进行，不依赖不同规则中的局部变量名称，符合 α-renaming 不应改变语义的原则。

### 不能宣称

- 现有 Python validator 通过不等于已经完成机械化 type soundness。
- `terminal=true` 的图结构合法性不等于所有执行都会终止。
- 角色“知道”一个符号项不等于计算密码学模型中的知识安全。

### 创新边界

高层协议语言与类型检查本身已有 Tamgram、SAPIC+ 等先例。Tamgram 甚至已经证明对 Tamarin trace semantics 的 soundness 与 completeness。[Tamgram](https://arxiv.org/abs/2408.13138) 因此 DSL 的创新必须来自针对 LLM partial generation 的静态语义、显式语义动作和需求充分性闭环，而不是“我们也有一个前端”。

## 4.2 增量语义约束生成

### 文献依据

PICARD 在每一步通过增量解析拒绝不可接受 token，并显著改善 text-to-SQL；它证明语法约束可以在解码时执行，而不必等完整输出后过滤。[PICARD](https://aclanthology.org/2021.emnlp-main.779/)

SynCode 对 CFG 提供 sound and complete 的 token filtering，并显著降低 JSON、Python 和 Go 的语法错误。[SynCode](https://arxiv.org/abs/2403.01632)

PLDI 2025 的 Type-Constrained Code Generation 更进一步，构造 prefix automata 与 inhabitable-type search，声称对良类型完成保持 sound prefix property，并在 TypeScript 任务中将 compilation errors 降低一半以上。[Type-Constrained Code Generation](https://doi.org/10.1145/3729274)

Hazelnut 则为含 typed holes 的“始终有静态意义的不完整程序”建立了机械化元理论，支持 typed sketch/hole filling 的理论合理性。[Hazelnut, POPL 2017](https://www.cs.cmu.edu/~comar/hazelnut-popl17/)

### Sylph-TR 的方法

不是仅做 JSON grammar mask，而是让下一动作取决于完整语义状态：

\[
Next(p,\Sigma)=\{a\mid Pre(a,p,\Sigma)\land
Inv(Apply(a,p,\Sigma))\land Feasible(a,p,\Sigma)\}.
\]

若：

1. 初态满足不变量；
2. 每个允许动作保持不变量；
3. 完成态的局部不变量合取蕴含 `WF(P)`；

则归纳得到：

\[
Complete(p_n)\Rightarrow WF(p_n).
\]

这是真正值得证明的“约束生成安全性”，而不是“模型更少犯错”的经验陈述。

### 当前实现状态

仓库已有有限并签名的在线动作注册表、开放义务到合法动作的映射、stale authorization 拒绝、状态哈希与可重放 ledger：

- [online_actions.py](../../src/sylph_tr/generation/online_actions.py)
- [online_state.py](../../src/sylph_tr/generation/online_state.py)
- [test_online_generation.py](../../tests/test_online_generation.py)

但代码搜索显示，该子系统当前由 phase-two artifact builder 和测试调用，尚未成为生产 LLM token-by-token decoding 的唯一入口。因此准确表述是：

> 已实现受义务授权的结构化在线动作原型；尚未证明它已替代生产自由生成，也尚未完成 token mask 层集成。

### 关键风险

CRANE 指出过度狭窄的 grammar 可能损害模型推理，并给出通过扩展 grammar 保留推理能力的理论分析。[CRANE, ICML 2025](https://proceedings.mlr.press/v267/banerjee25a.html) 这支持 Sylph-TR 采用“typed holes + backtrack + 显式歧义分支”，而不是把任何暂时不完整的前缀直接判死。

## 4.3 Beam、AND-OR DAG 与 test-time search

有限 beam 是启发式剪枝，不具备完备性。即使存在合法路径，只要它在某层排名落到前 `b` 之外，就会永久丢失。形式上，对任意有限 `b` 都能构造深度两层的反例。

实验文献也表明更大的 beam 可能找到模型概率更高、任务质量反而更差的输出，即所谓 beam search curse。[Yang et al., EMNLP 2018](https://aclanthology.org/D18-1342/) 完整 anytime beam search 文献直接把普通 beam 描述为不保证找到已有解的不完备算法。[Complete Anytime Beam Search](https://cdn.aaai.org/AAAI/1998/AAAI98-060.pdf)

因此：

- beam 只能提高有限预算中的覆盖机会；
- semantic gate 可以保证“返回者合法”，但不能保证“找到合法者”；
- DAG 合并与 cache 改善效率，不改变证明真值；
- 若排名器只看模型概率，增加 beam 不保证 strict success 单调提高。

S* 的代码生成结果支持混合并行/顺序 test-time scaling 和 execution-grounded selection 能提高经验性能，但论文同样没有把采样本身当成正确性证明。[S*: Test Time Scaling for Code Generation](https://arxiv.org/abs/2502.14382)

仓库的受约束搜索实现对 budget、timeout、重复状态、regression、frozen lemma、缓存与终止原因有机器测试：[test_time_search.py](../../src/sylph_tr/generation/test_time_search.py)。定向 21 项搜索测试全部通过。

## 4.4 CEGIS 与有限修复

SyGuS 将逻辑规格与候选语法分开，以 grammar 限制综合空间，并给出 CEGIS 实例化。[Syntax-Guided Synthesis](https://doi.org/10.1109/FMCAD.2013.6679385) 经典 CEGIS 的核心是候选—验证—反例—收缩循环，而不是让模型自由改写整个程序。

Sylph-TR 对应地只注册有限 typed repair，并要求 patch：

- 绑定父候选哈希；
- 不修改冻结性质；
- 不引入新的硬错误；
- 使良基错误度量严格下降；
- 重新运行受影响 gate。

若修复度量

\[
\mu(s)=(e_1(s),\ldots,e_k(s))\in\mathbb N^k
\]

按字典序严格下降，则不存在无限修复序列。这个终止证明成立，但它只证明“不会无限循环”，不证明“能修好所有合法可修实例”。

仓库实现位于 [dsl_repair.py](../../src/sylph_tr/generation/dsl_repair.py)。其价值在于 fail-closed 和限定修改足迹；创新不应表述为“首次使用 CEGIS”。

## 4.5 确定性编译与轨迹保持

确定性只说明同一规范输入产生同一字节输出：

\[
P_1=P_2\Rightarrow bytes(\kappa(P_1))=bytes(\kappa(P_2)).
\]

它不能推出编译语义正确。CompCert 把正确编译器的高层规格定义为 observable behavior preservation，并用 simulation 证明。[CompCert semantic preservation](https://compcert.org/man/manual001.html)

对于 Sylph-TR，目标应是带内部动作投影的弱轨迹保持：

\[
\pi_{obs}(Tr(P))=\pi_{obs}(Tr(\kappa(P))).
\]

可拆成：

1. **前向模拟：** 每个 DSL transition 对应一段 Tamarin rewrite steps，产生相同可观察 action；
2. **反向来源：** 每个编译产物中的协议 transition 都能追溯到唯一 DSL transition；
3. **内部动作处理：** actionless transition 对应 `τ`，在 `π_obs` 下不可见；
4. **项保持：** constructor/destructor、fresh origin、state payload 和 role binding 在关系 `≈` 下保持；
5. **性质编译保持：** DSL property 的事件位置与 Tamarin action-timepoint 解释一致。

Tamgram 已经证明类似前端到 Tamarin 的 trace soundness/completeness，说明该证明既可行又是审稿人会期待的标准。[Tamgram](https://arxiv.org/abs/2408.13138) SAPIC+ 也依赖经过证明的 translations 才允许跨验证器复用结论。[SAPIC+, USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/cheval)

当前 [compile_protocol_dsl](../../src/sylph_tr/generation/protocol_dsl.py) 具有字节确定性、源码重编译比较和哈希绑定测试，但**尚没有源 DSL 操作语义和完整 simulation proof**。所以“compiler deterministic”是已实现属性，“compiler trace-preserving”仍是待证明核心定理。

## 4.6 相关模型—性质漂移与候选独立契约

### 形式定义

生成工件为：

\[
A=(M,\Phi).
\]

令纯内生观察为：

\[
E(A)=(Schema(A),Types(A),Interface(A),Verify(A)).
\]

任何只依赖 `E(A)` 的 gate 都可以写成 `G=g∘E`。定义内生等价：

\[
A_1\equiv_E A_2 \iff E(A_1)=E(A_2).
\]

如果存在 `A_1 ≡E A_2`，但相对同一需求 `R` 有：

\[
Adeq_R(A_1)\neq Adeq_R(A_2),
\]

则任何在该等价类内不变的 `G` 都不可能同时正确区分二者。这是“纯内生 gate 信息不充分”的精确版本。

注意：不能声称“相关漂移能绕过所有内部 gate”。若 gate 已读取一个完整、可信且独立的需求形式化，它就不再是这里定义的纯内生 gate。

### 联合变异

将变异定义为类型化偏函数：

\[
\mu=(\mu_M,\mu_\Phi):\mathcal A\rightharpoonup\mathcal A.
\]

协议专用类别包括：

- model-only mutation；
- property-only mutation；
- joint mutation；
- well-formedness preserving；
- interface preserving；
- verifier preserving；
- requirement breaking。

相关漂移族定义为：

\[
Drift_R=\{\mu\mid WF(\mu(A))\land
E(\mu(A))=E(A)\land
\neg Adeq_R(\mu(A))\}.
\]

例如同时从 action producer 和认证性质中删除 payload `d`，可恢复 action name/arity 的内部匹配，却破坏“双方对同一个 `d` 达成一致”的需求。

### 独立契约

契约应至少包含：

\[
C_R=(T^+,T^-,B,X),
\]

- `T+`：必须存在的可观察轨迹或子序列；
- `T-`：禁止出现的轨迹模式；
- `B`：角色、会话、消息和 payload 的绑定约束；
- `X`：允许 compromise 后例外的边界。

充分性必须双向约束：

\[
Tr_{obs}(M)\subseteq Allowed(C_R)
\]

和

\[
Required(C_R)\subseteq Down(Tr_{obs}(M)).
\]

第一式防止额外危险行为，第二式防止模型通过删除行为来“安全”。这比单纯字段匹配更接近协议 refinement。

### 与已有工作的边界

- IronSpec：人工程序规格的 sanity/STP/mutation；
- Beyond Compilation：自然语言数学陈述到 Lean 的忠实度；
- AutoSM：自然语言协议到符号模型的分阶段 sound transformation；
- HLPSL/security mutation：从协议模型产生安全测试或变异；
- Sylph-TR 的窄目标：**模型与性质共同生成、共同漂移、内部仍自洽时，使用候选独立协议契约进行有界认证。**

规格 mutation 早已有系统研究，包括 ASE 2000 的 specification mutation operators。[Black, Okun, Yesha](https://www.nist.gov/publications/mutation-operators-specifications) 所以贡献必须是协议专用的联合变异语义、不可区分性边界、独立 oracle 流程和自然生成漂移证据，不能只是新增若干 mutation operator。

### 当前实现证据

- 变异代数：[mutations.py](../../src/sylph_tr/adequacy/mutations.py)
- 有界 obligation evaluator 与证书：[certificate.py](../../src/sylph_tr/adequacy/certificate.py)
- 严格合取 gate：[gate.py](../../src/sylph_tr/adequacy/gate.py)
- pilot/extended cases、双盲 annotation、oracle partition 与 paired experiment 均有回归测试：[test_semantic_adequacy.py](../../tests/test_semantic_adequacy.py)
- 测试已验证一个 joint payload drift 能通过当前 DSL，但被独立证书拒绝；2×2 ablation 中只在模型和性质两侧一起改变时恢复内部一致性。

这支持“现象存在”和“当前有限 evaluator 能杀死声明的 mutants”，但不支持“覆盖所有自然语言语义错误”。

## 4.7 Verifier-supervised training 与 reward hacking

AlphaVerus 使用 verifier feedback、tree search 和自改进数据生成，并专门过滤 misaligned specification/program 以防 reward hacking。[AlphaVerus, ICLR 2025](https://iclr.cc/virtual/2025/36232)

这与 Sylph-TR 的核心警告一致：仅使用 proof reward，优化目标是：

\[
\max_\theta \Pr[M_\theta\models\Phi_\theta],
\]

模型可能通过同时弱化 `M` 和 `Φ` 获得奖励，而不是提高需求正确性。合理的分层 reward 至少应包含：

\[
r=w_1r_{schema}+w_2r_{static}+w_3r_{exec}+
w_4r_{proof}+w_5r_{adequacy}-w_6r_{drift},
\]

且最终接受必须由外部 gate 决定，不能由 learned reward 单独决定。

因此 RLVR、DPO 或 self-training 的价值是提高合格候选分布，不是改变接受健全性。生产 adapter 效果尚未在冻结 test/OOD 上建立，现阶段不能作为主要贡献结论。

## 4.8 RAG 与 GraphRAG

RepoCoder 的迭代 retrieval-generation 在仓库级代码补全中相对 in-file baseline 提高超过 10%，说明相关上下文能改善代码生成。[RepoCoder, EMNLP 2023](https://aclanthology.org/2023.emnlp-main.151/) 但这不意味着任何检索都有效，也不意味着检索结果能作为证明证据。

Sylph-TR 的正确定位应是：

- 可信、许可和 split 治理后的模型片段作为**设计上下文**；
- obligation-specific retrieval 缩小修复搜索；
- graph path 改善结构相关性；
- verifier outcome 训练 retriever/reranker；
- 检索内容永远没有关闭形式义务的权限。

项目历史 51 对实验中，附加检索让 parser accepted-or-timeout 从 7/51 提升到 25/51，但 strict analyzed 与 verified exists-trace 均没有提升。这说明 RAG 可能改善“进入验证器”，却不是当前端到端瓶颈的充分解法。[项目基线报告](../reproducible-baseline-results-2026-08-13.md)

## 4.9 不确定性与拒绝

Conformal Risk Control 可以在交换性等前提下控制单调损失的期望风险。[Conformal Risk Control, ICLR 2024](https://proceedings.iclr.cc/paper_files/paper/2024/hash/f3549ef9b5ff520a7e41ff3cc306ab2b-Abstract-Conference.html) SAFER 进一步把采样失败与过滤错误分成两个风险阶段，并在预算内无法达到目标时 abstain。[SAFER, ICLR 2026](https://proceedings.iclr.cc/paper_files/paper/2026/hash/582e9771ac8527cb6390e5e9444a0fee-Abstract-Conference.html)

对 Sylph-TR，这类方法只能校准经验拒绝策略，例如“是否继续采样、请求澄清或拒绝自动接受”。它不能校准出逻辑真值，也不能在协议家族 OOD、强相关样本或校准分布漂移时无条件保留保证。

---

## 5. 可成立的核心定理链

## 5.1 定理 A：需求无关系统不能自证需求充分性

设 `G(A)` 不读取需求 `R`。若同一工件 `A` 对两个需求分别有：

\[
Adeq_{R_1}(A)=true,\qquad Adeq_{R_2}(A)=false,
\]

则 `G(A)` 对两者输出相同，因而不能同时作为两个需求的正确充分性判定器。

**证明。** `G` 的输入相同，因此输出相同；但正确标签不同，至少一方分类错误。证毕。

价值：证明独立需求锚点不是“额外 checker 偏好”，而是信息论上必需。

## 5.2 定理 B：内生等价类内的不可区分性

若 `G=g∘E`，且 `A1 ≡E A2`，则 `G(A1)=G(A2)`。若二者充分性标签不同，`G` 至少错一个。

**证明。** 由等价定义 `E(A1)=E(A2)`，代入 `g` 即得。证毕。

价值：把“joint drift 可能逃逸”从案例提升为对一类 gate 的结构性限制。

## 5.3 定理 C：有限证书相对健全性

设契约义务集合 `B_R={o1,…,on}`，每个 evaluator `e_i` 满足：

\[
e_i(A)=pass\Rightarrow o_i(A).
\]

若证书仅在所有 evaluator 通过且工件哈希一致时接受，则：

\[
Cert_{B_R}(A)=accept\Rightarrow\bigwedge_i o_i(A).
\]

**证明。** 对每个通过的 `e_i` 使用 evaluator soundness，再作合取引入；哈希绑定排除证明对象与被认证对象不一致。证毕。

局限：真正困难的部分不是合取，而是逐个证明重要 evaluator 对轨迹谓词 sound，并证明 `B_R` 的设计过程独立且覆盖研究声明的 fault family。

## 5.4 定理 D：在线动作不变量保持

若初态满足 `Inv`，每个被授权动作都满足：

\[
Inv(s)\land Authorized(a,s)\Rightarrow Inv(step(s,a)),
\]

则任何有限合法动作序列的所有中间状态都满足 `Inv`。

**证明。** 对动作序列长度归纳。证毕。

价值：将“validator 最后拦截”提升为“生成过程不进入已知非法状态”。非平凡工作在于定义允许暂时不完整但仍可完成的 `Inv`，并证明动作实现满足前提。

## 5.5 定理 E：前缀宽容的相对完备性

设存在合法完成 `P*`，从前缀 `p` 到 `P*` 的每一步动作都被 `Next` 保留，且搜索公平探索所有保留动作，则搜索不会因为约束器错误剪枝而排除所有到 `P*` 的路径。

这是相对完备性，不是无限空间上的绝对完备性。需要明示 grammar、深度、primitive 和 repair library 的边界。

## 5.6 定理 F：DSL→Tamarin 可观察轨迹保持

目标定理：

\[
WF(P)\Rightarrow
\pi_{obs}(Tr(P))=\pi_{obs}(Tr(\kappa(P))).
\]

这是当前最重要、也最缺失的编译正确性定理。没有 DSL 小步/大步语义，就不能严谨陈述和证明它。

## 5.7 定理 G：端到端条件接受健全性

在以下前提下：

1. Protocol DSL 静态语义健全；
2. 在线操作保持声明不变量；
3. 编译器保持可观察轨迹；
4. property compiler 保持事件与绑定解释；
5. Tamarin 结果在声明 symbolic model 和完成状态下可信；
6. adequacy evaluator 对各自有限义务 sound；
7. 独立契约、源码、性质和证明结果都绑定到同一工件；

可得：

\[
Accept(R,P)\Rightarrow
WF(P)\land
\kappa(P)\models\Phi(P)\land
Adeq_{C_R}(P,\kappa(P),\Phi(P)).
\]

这仍是**契约相对、symbolic-model 相对、编译器前提相对**的保证，不是现实实现的计算安全证明。

---

## 6. 当前正确性证据审计

### 6.1 2026-08-22 实际测试

定向命令：

```powershell
$env:PYTHONPATH='src'
python -m unittest -v `
  tests.test_protocol_dsl `
  tests.test_semantic_adequacy `
  tests.test_test_time_search `
  tests.test_refinement_artifact
```

结果：`Ran 88 tests in 0.726s — OK`。

全量命令：

```powershell
$env:PYTHONPATH='src'
python -m unittest discover -s tests -v
```

结果：`Ran 482 tests in 219.334s`，其中：

- 479 passed；
- 1 skipped；
- 1 error：`tests.test_refinement_artifact` 尚未加入 `tools/testing/run_test_group.py` 的分组清单；
- 1 failure：向量 probe test 要求显式外部模型缓存，本机未配置该缓存。

分组命令 `python tools/testing/run_test_group.py core` 也因同一未分组模块而 fail-fast。前者是测试清单维护问题，后者是环境前置条件；二者都不构成 Protocol DSL 或 adequacy 语义回归，但必须在发布前修复或提供合规环境重跑。

### 6.2 证据强度矩阵

| 子系统 | 当前证据 | 可信结论 | 尚缺 |
|---|---|---|---|
| Protocol DSL schema | 代码 + 正反单测 | 外形约束按实现工作 | schema 与语义规则的一致性证明 |
| 类型/作用域/知识 | validator + counterfactual tests | 声明错误类可被拒绝 | 形式化 typing rules 与 preservation |
| 生命周期/access/terminal | 回归与反事实测试 | 新语义不会依变量名误判，授权/terminal 按规则执行 | 资源语义与执行语义连接 |
| honest witness | 完整 witness + focused subsequence 测试 | 能防典型空洞且允许局部 reachability | witness evaluator 对轨迹覆盖的证明 |
| 在线动作 | 有限 registry、签名、授权、ledger 测试 | 原型能拒绝逃生操作与 stale action | 生产集成、前缀可完成性、动作保持证明 |
| 确定性编译 | 字节重放、hash、source recompile tests | 同输入同输出且篡改可检出 | 双向 trace simulation |
| Tamarin gate | fake/真实历史工件、状态分类 | 不把 timeout/falsified 当 success | 当前机器的完整 real-Tamarin rerun |
| adequacy certificate | mutant、2×2、blind annotation、hash tests | 声明 mutation family 被有限契约区分 | evaluator soundness 与外部效度 |
| CEGIS/search | 预算、去重、regression、模板测试 | 有限 fail-closed 搜索按代码工作 | repair family 相对完备性和真实效果 |
| RAG/GraphRAG | 排名反事实与历史 paired evidence | 能改变上下文和中间进入率 | strict success 改善 |
| QLoRA/RLVR | pipeline smoke | 训练管线可运行 | 生产 adapter、OOD 增益、reward hacking 审计 |
| refinement artifact | 下载/哈希/profile/bridge tests | 外部 refinement 工件绑定按实现工作 | 从 Tamarin 到实际实现的端到端证明 |

### 6.3 既有真实效果证据

项目冻结报告中的五案例真实 DeepSeek + Tamarin 实验：

| 条件 | strict success |
|---|---:|
| closed-book two-stage | 0/5 |
| Hybrid RAG two-stage | 0/5 |
| Hybrid RAG verifier-guided | 0/5 |

这不能证明方法无效，因为样本极小且置信区间很宽；但同样绝不能被描述为有效提升。当前瓶颈主要发生在 DSL、变量绑定、状态生命周期和 patch contract 适配层，而不是 Tamarin 深层 proof search。[项目基线报告](../reproducible-baseline-results-2026-08-13.md)

---

## 7. 研究价值的可检验论证

价值不能靠引用论文“证明”，必须提出可证伪假设。

### H1：在线语义约束提高严格合法率

\[
H_1: \Pr[WF(P)\mid OnlineSemantic]
>
\Pr[WF(P)\mid PostHocValidation].
\]

对照：相同模型、温度、调用预算和 prompt 信息；只改变约束执行时机。主要指标：strict DSL pass，不只统计 JSON parse。

### H2：前缀宽容不会显著误删合法协议

测量 gold/专家合法 DSL 的随机前缀，检查至少一条 gold completion action 是否始终在 `Next` 中。主要指标：false-rejection rate 与 completion survival。

### H3：相关漂移是真实生成错误，而非人工 mutation 玩具

对自然生成但失败的候选做候选盲人工标注，识别 model/property 是否出现共同 omission、binding swap、strength weakening 或 exception drift。报告 prevalence、类别分布和 annotator agreement。

### H4：独立契约比内生 gate 更能发现联合漂移

做 2×2：无 adequacy、detect-only、feedback；比较 prover-pass-but-inadequate rate 和 strict success。契约必须在候选生成前冻结，禁止把候选错误泄漏给 oracle。

### H5：obligation-guided search 优于扩大 beam

固定总模型 tokens 和 Tamarin calls，对比：beam-only、failure-guided repair、obligation-guided semantic actions。指标包括 strict success、time-to-first-valid、Tamarin calls、unique failure coverage。

### H6：outcome-supervised retrieval 只在正确监督下提高最终结果

对比 BM25/vector/graph/outcome reranker，并同时报告 retrieval recall、DSL pass、strict success。若只改善检索相似度或 parser entry，不能算端到端贡献。

### H7：分层 reward 降低 specification hacking

对比 proof-only reward 与 adequacy-aware reward；在隐藏 mutation 和 OOD 协议上统计 verifier-pass/inadequate 比率。

---

## 8. 与邻近工作的精确差异

| 工作 | 已覆盖贡献 | Sylph-TR 不能重复声称 | 可形成的差异 |
|---|---|---|---|
| PICARD / SynCode | 增量语法约束 | 首次 constrained decoding | 协议作用域、知识、线性状态和安全性质义务进入在线动作 |
| Type-Constrained Code Generation | 类型感知 prefix automata | 首次类型约束生成 | 协议专用知识/状态/密码学/性质联合约束 |
| Hazelnut | typed holes 与有意义的不完整程序 | 首次 typed-hole editing | 需求义务驱动的协议 hole domain 与 verifier repair |
| AutoSM | NL→协议模型、分阶段、sound transformation | 首次自动协议建模 | model-property correlated drift 与独立 adequacy contract |
| ModelForge | LLM→CPSA | 首次协议 formal code generation | Tamarin 轨迹、联合性质、候选独立认证 |
| CryptoFormalEval | LLM+Tamarin 漏洞发现 | 首次把 LLM 接 Tamarin | 生成模型自身的充分性和联合漂移检测 |
| Tamgram | 高层语言→Tamarin，trace sound/complete | 首次 Tamarin DSL/编译器 | LLM partial generation、在线语义动作、独立需求契约 |
| SAPIC+ | 多验证器 sound translation | 首次协议前端翻译 | 生成过程与充分性证书，而非验证器互操作 |
| IronSpec | spec sanity/STP/mutation | 首次检查错误规格 | 联合生成的模型—性质相关漂移及协议轨迹契约 |
| AlphaVerus | verifier feedback、tree search、自提升 | 首次 verifier-guided generation | 防性质共同弱化的独立 reward/gate 边界 |
| S* | code test-time scaling | 首次 test-time search | 形式义务、受限 patch 和 adequacy-aware selection |

---

## 9. 最可能支撑顶会的核心贡献组合

### 核心贡献 1：相关漂移的形式 fault model

定义 typed partial joint mutation、endogenous equivalence 和 requirement-breaking verifier-preserving family；证明纯内生 gate 在指定观察抽象下的不完全可区分性。

最低要求：不是只列案例，而是给出 mutation composition、precondition、preserved observations 和 requirement violation 的形式定义。

### 核心贡献 2：候选独立的双向协议轨迹契约

契约同时规定 required traces、forbidden traces、bindings 和 compromise exceptions；建立 evaluator 对这些轨迹谓词的 soundness，并公开覆盖边界。

最低要求：双盲/候选盲 annotation、锁定 hash、adjudication 和 held-out mutant family。

### 核心贡献 3：义务驱动的在线协议语义动作

LLM 只能选择有限 typed operations；后端维护 `Γ/K/Δ/ρ/O` 并授权下一动作。证明 invariant preservation 与边界内 prefix tolerance。

最低要求：真正接入生产生成路径，而不只是 artifact builder；与 post-hoc validator 做等预算对照。

### 核心贡献 4：DSL→Tamarin 可观察轨迹保持

定义 DSL 操作语义、编译关系与 weak trace equivalence，证明 constructor、state、action、freshness 和 property event mapping。

最低要求：至少对一个明确 fragment 给出机械化证明或可审计的 proof artifact。Tamgram 已提高了该方向的审稿标准。

### 核心贡献 5：自然生成数据上的因果证据

展示相关漂移在真实 LLM 联合生成中出现；通过 paired、frozen、candidate-blind 设计证明 adequacy feedback 降低 prover-pass/inadequate，而不是只“杀死自己设计的 mutants”。

### 推荐论文主张

> We characterize correlated model–property drift in generated security-protocol specifications, prove the limits of requirement-blind endogenous validation, and introduce a candidate-independent trace-contract certificate integrated with obligation-guided semantic generation.

中文：

> 本文刻画生成式安全协议规格中的模型—性质相关漂移，证明需求无关的内生验证在指定观察抽象下存在不可区分边界，并提出与义务驱动语义生成集成的候选独立轨迹契约证书。

这个主张比“我们使用 RAG/beam/Tamarin 提高代码生成”更窄，也更难被 AutoSM、IronSpec 或 Tamgram 单独覆盖。

---

## 10. 必须避免的过度声明

以下说法当前不成立：

- “Sylph-TR 证明生成模型忠实于任意自然语言需求。”
- “Tamarin verified 证明协议现实实现安全。”
- “mutation 全杀说明契约完备。”
- “确定性编译器就是正确编译器。”
- “增加 beam 必然提高正确率。”
- “RAG 检索到正确论文就提供了验证证据。”
- “所有 joint drift 都能绕过所有 internal gates。”
- “在线动作原型已是生产 token-level constrained decoder。”
- “当前 adapter 或 verifier-guided search 已显著提升 strict success。”

可替代的严谨表述：

- “在声明的有限契约义务和 mutation family 上相对健全/相对充分。”
- “在 symbolic Dolev–Yao/Tamarin 模型及明示威胁假设下成立。”
- “实现通过了对应回归与反事实测试；元理论仍在建立。”
- “该模块改善候选发现概率或中间成功率，不改变 gate 的逻辑保证。”

---

## 11. 下一阶段工作排序

### 第一优先级：闭合理论定义

1. 为 Protocol DSL 定义配置、transition、trace、action projection 与 stuck state。
2. 把现有 validator 规则重写为推导规则，证明 α-invariance、substitution/renaming 和关键静态安全引理。
3. 为 compiler 建立 forward simulation 与 reverse provenance。
4. 为核心 adequacy evaluator 给出 trace-predicate soundness。

### 第二优先级：把在线动作接入真实生成

1. 让模型输出 operation kind + typed parameters，而不是完整 DSL。
2. 每步从开放 obligation 计算授权动作集。
3. 对 token/JSON schema 层做有效 mask，并保留 hole/backtrack。
4. 以 post-hoc DSL generation 为基线做等调用预算实验。

### 第三优先级：自然漂移数据与独立契约实验

1. 冻结协议族、需求和生成模型版本。
2. 候选盲双人标注 `C_R`，记录 disagreement 和 adjudication。
3. 运行 model-only/property-only/joint 2×2 与自然候选 retrospective audit。
4. 报告 prover-pass/inadequate、mutation score、strict success 和 false rejection。

### 第四优先级：工程修复

1. 将 `tests.test_refinement_artifact` 加入唯一测试分组。
2. 在显式向量缓存环境重跑 vector probe，并保存环境与模型 hash。
3. 重新运行全量测试和真实 Tamarin fragment regression。
4. 为当前 dirty worktree 生成可复现 commit/artifact manifest 后再宣称 release 结果。

---

## 12. 最终判断

### 方法论价值

高。项目抓住了一个真实且经文献支持的问题：形式系统只能证明被表达出来的模型和性质，而 LLM 还负责表达本身。把生成、静态语义、编译、模型验证、需求充分性和证据绑定分层，是正确的研究方向。

### 当前正确性

中等偏强的工程证据，有限的形式证明。核心 DSL/adequacy/search/refinement 定向测试 88/88 通过，全量核心功能没有出现语义回归；但全量测试环境仍有两个未闭合项，且 DSL→Tamarin 轨迹保持尚未证明。

### 当前创新性

单个组件创新性有限，组合创新性中等。若停留在“Typed DSL + RAG + Tamarin + mutation”，很容易被评价为现有技术拼接。

### 顶会潜力

取决于以下三个结果是否同时完成：

1. 对 requirement-blind endogenous validation 的不可区分边界给出严谨定理；
2. 对在线协议静态语义与 DSL→Tamarin trace preservation 给出可检查证明；
3. 在候选盲、冻结、自然生成数据上证明 correlated drift 真实存在，且 independent contract feedback 提高 strict adequacy。

三者齐备时，项目可形成“理论 + 系统 + 安全协议实证”的强贡献。缺少第 2 项时更接近 ICSE/ASE 的系统实证工作；缺少第 3 项时容易被质疑为人工 mutation benchmark；只有工程模块而没有二者时，不足以支撑“完全创新”或“证明正确”的顶会主张。

---

## 参考文献与证据索引

### 安全协议与自动建模

1. Mao et al. **LLM-aided Automatic Modeling for Security Protocol Verification.** ICSE 2025. [Conference page](https://conf.researchr.org/details/icse-2025/icse-2025-research-track/230/LLM-aided-Automatic-Modeling-for-Security-Protocol-Verification)
2. Duclos et al. **ModelForge: Using GenAI to Improve the Development of Security Protocols.** 2025 preprint. [arXiv](https://arxiv.org/abs/2506.07010)
3. Curaba et al. **CryptoFormalEval.** NeurIPS 2024 workshop/benchmark paper. [arXiv](https://arxiv.org/abs/2411.13627)
4. Li, de Groot, Tiu. **Tamgram: A Frontend for Large-scale Protocol Modeling in Tamarin.** [arXiv](https://arxiv.org/abs/2408.13138)
5. Cheval et al. **SAPIC+: Protocol Verifiers of the World, Unite!** USENIX Security 2022. [USENIX](https://www.usenix.org/conference/usenixsecurity22/presentation/cheval)
6. Arquint et al. **Sound Verification of Security Protocols: From Design to Interoperable Implementations.** [arXiv](https://arxiv.org/abs/2212.04171)
7. Tamarin team. **Tamarin Prover Manual.** [Foundations](https://tamarin-prover.com/manual/master/book/001_introduction.html), [Vacuity and exists-trace](https://tamarin-prover.com/manual/master/book/010_modeling-issues.html)

### 受约束生成、类型与综合

8. Scholak et al. **PICARD.** EMNLP 2021. [ACL Anthology](https://aclanthology.org/2021.emnlp-main.779/)
9. Ugare et al. **SynCode.** 2024. [arXiv](https://arxiv.org/abs/2403.01632)
10. Mündler et al. **Type-Constrained Code Generation with Language Models.** PLDI 2025. [DOI](https://doi.org/10.1145/3729274)
11. Omar et al. **Hazelnut.** POPL 2017. [Project/paper](https://www.cs.cmu.edu/~comar/hazelnut-popl17/)
12. Banerjee et al. **CRANE.** ICML 2025. [PMLR](https://proceedings.mlr.press/v267/banerjee25a.html)
13. Alur et al. **Syntax-Guided Synthesis.** FMCAD 2013. [DOI](https://doi.org/10.1109/FMCAD.2013.6679385)
14. Wright and Felleisen. **A Syntactic Approach to Type Soundness.** 1994. [DOI](https://doi.org/10.1006/inco.1994.1093)

### 规格可靠性、漂移与编译

15. Goldweber et al. **IronSpec.** OSDI 2024. [USENIX](https://www.usenix.org/conference/osdi24/presentation/goldweber)
16. Zhang et al. **Beyond Compilation.** 2026 preprint. [arXiv](https://arxiv.org/abs/2606.31002)
17. Kupferman and Vardi. **Vacuity Detection in Temporal Model Checking.** 2003. [DOI](https://doi.org/10.1007/s100090100062)
18. Black, Okun, Yesha. **Mutation Operators for Specifications.** ASE 2000. [NIST](https://www.nist.gov/publications/mutation-operators-specifications)
19. Leroy. **CompCert C: A Trustworthy Compiler.** [CompCert](https://compcert.org/man/manual001.html)

### 搜索、训练、检索与校准

20. Aggarwal, Parno, Welleck. **AlphaVerus.** ICLR 2025. [ICLR](https://iclr.cc/virtual/2025/36232)
21. Li et al. **S*: Test Time Scaling for Code Generation.** 2025. [arXiv](https://arxiv.org/abs/2502.14382)
22. Yang, Huang, Ma. **Breaking the Beam Search Curse.** EMNLP 2018. [ACL Anthology](https://aclanthology.org/D18-1342/)
23. Zhang et al. **RepoCoder.** EMNLP 2023. [ACL Anthology](https://aclanthology.org/2023.emnlp-main.151/)
24. Angelopoulos et al. **Conformal Risk Control.** ICLR 2024. [ICLR](https://proceedings.iclr.cc/paper_files/paper/2024/hash/f3549ef9b5ff520a7e41ff3cc306ab2b-Abstract-Conference.html)
25. Wang, Fan, Wang. **SAFER.** ICLR 2026. [ICLR](https://proceedings.iclr.cc/paper_files/paper/2026/hash/582e9771ac8527cb6390e5e9444a0fee-Abstract-Conference.html)

### 项目内部证据

26. [语义约束生成的数学基础与证明报告](semantic-constrained-generation-proof-report.md)
27. [Semantic adequacy formal core](formal-results.md)
28. [Typed DSL acceptance report](../typed-dsl-acceptance-20260815.md)
29. [Reproducible baseline results](../reproducible-baseline-results-2026-08-13.md)
30. [Protocol DSL implementation](../../src/sylph_tr/generation/protocol_dsl.py)
31. [Semantic adequacy implementation](../../src/sylph_tr/adequacy/certificate.py)
32. [Online semantic actions](../../src/sylph_tr/generation/online_actions.py)

