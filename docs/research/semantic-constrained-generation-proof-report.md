# Sylph-TR 语义约束生成的数学基础与证明报告

## 摘要

本文把 Sylph-TR 当前实现及后续建议中的数学对象统一到同一个框架中，覆盖：

- Protocol DSL 的类型、作用域、角色知识和状态生命周期；
- 增量语义约束解码与 typed-hole completion；
- Beam Search、AND-OR DAG 和 verifier-guided CEGIS；
- 确定性编译、Tamarin 证明与需求充分性的分层关系；
- model/property 相关语义漂移与联合变异；
- verifier-supervised training、检索、test-time scaling 和校准拒答。

本文严格区分四种结论：

| 标记 | 含义 |
|---|---|
| **已实现命题** | 当前代码和既有测试直接实现其前提；数学证明不依赖模型效果 |
| **条件定理** | 定理本身成立，但某些前提仍需单独证明或由可信检查器提供 |
| **待建立定理** | 是建议中的形式化目标，当前仓库尚不满足完整证明前提 |
| **经验假设** | 只能通过冻结数据上的实验检验，不能由形式系统推出 |

最重要的结论是：

1. Tamarin 证明只能推出“给定模型满足给定性质”，不能单独推出模型忠实于自然语言需求；
2. 在有限、声明清楚的语义动作空间内，可以构造具有安全性、相对完备性和有限终止保证的增量约束解码器；
3. Beam、RAG、微调和 test-time scaling 都不能提供正确性证明，它们只能提高在预算内找到合法候选的概率；
4. 模型与性质联合生成时存在相关漂移：单边错误会被接口检查发现，配对错误可能恢复内部一致性并继续通过证明；
5. 最有价值的理论目标是“部分 Protocol DSL 的增量静态语义 + 语义约束解码 + DSL 到 Tamarin 的可观察轨迹保持”。

### Lean 4 机械化状态（2026-08-23）

`formal/` 已使用 Lean 4.33.0 机械化核心定理模式。干净构建中 5 个模块、30 个定理声明全部通过，无 `sorry`、`admit` 或项目自定义公理。已验证的结果包括：

- 有限 term calculus 的 α-renaming typing invariance；
- state interface 对 binder 改名不变；
- access capability 和 focused witness 子序列传递；
- action/repair invariant preservation 和 batch-gated `Finish` soundness；
- 增加严格下降 rank 后的 bounded prefix tolerance；
- 显式可判定有限域上的 typed-hole safe pruning；
- 证书相对健全性、需求盲 gate 不可区分性和未产生 action 空洞性；
- 四维字典序 repair measure 良基性；
- 双向 observable simulation 推出 trace equivalence 的条件定理；
- 端到端条件安全链。

真实 Python implementation refinement 与 DSL→Tamarin forward/reverse simulation 仍未证明，不应由上述抽象定理外推。逐项映射、Lean 触发的公式修正和公理审计见 [Lean 4 机械化验证报告](lean4-formal-verification-report.md)。

---

## 1. 对象、记号与信任边界

### 1.1 基本对象

令：

- \(R\)：自然语言需求、威胁模型和安全目标；
- \(C_R\)：相对于 \(R\) 独立建立的有限需求契约；
- \(P\)：完整 Protocol DSL；
- \(p\)：部分 Protocol DSL 或 AST 前缀；
- \(M=\kappa(P)\)：确定性编译器 \(\kappa\) 生成的 Tamarin 模型；
- \(\Phi(P)\)：由后端从 DSL 确定性生成的性质集合；
- \(Tr(X)\)：对象 \(X\) 的轨迹集合；
- \(\pi_{obs}\)：从轨迹中投影可观察 action 的函数；
- \(WF(P)\)：DSL 通过全部硬静态语义检查；
- \(M\models\Phi\)：Tamarin 证明模型满足性质；
- \(B_R=\{o_1,\ldots,o_n\}\)：契约中的有限、可判定观察义务。

定义契约相对充分性：

\[
\operatorname{Adeq}_{B_R}(P,M,\Phi)
\triangleq
\bigwedge_{o\in B_R}o(P,M,\Phi).
\]

系统的严格接受目标是：

\[
\operatorname{Accept}(R,P)
\triangleq
WF(P)
\land M=\kappa(P)
\land M\models\Phi(P)
\land \operatorname{Adeq}_{B_R}(P,M,\Phi(P)).
\]

这里的充分性是**契约相对**的，不是任意自然语言与 Tamarin 语义之间的完全等价。

### 1.2 信任边界

以下对象不能互相替代：

| 对象 | 能证明什么 | 不能证明什么 |
|---|---|---|
| JSON Schema | 外层结构合法 | 变量、知识流和协议语义正确 |
| Protocol DSL validator | 声明范围内的类型和语义边界成立 | 自然语言解释唯一且完整 |
| 确定性编译器 | 同一规范输入产生同一产物 | 自动推出轨迹语义保持 |
| Tamarin | \(M\models\Phi\) | \(M,\Phi\) 忠实于 \(R\) |
| 需求契约 | 声明的有限观察成立 | 覆盖所有可能需求含义 |
| LLM / RAG | 提出和排序候选 | 关闭证明义务 |

---

## 2. Protocol DSL 的静态语义框架

### 2.1 静态环境

建议将 validator 的运行状态抽象为：

\[
\Sigma=(\Gamma,K,\Delta,\rho,\mathcal A,\mathcal O),
\]

其中：

- \(\Gamma\)：变量、常量和 term 的类型与 binder；
- \(K(r)\)：角色 \(r\) 在当前位置可构造或已知的项；
- \(\Delta\)：线性、persistent、initial、terminal state 的资源环境；
- \(\rho(S)\)：状态 \(S\) 的访问角色集合；
- \(\mathcal A\)：action 名称、arity 和参数类型；
- \(\mathcal O\)：尚未满足的 witness、性质和生命周期义务。

核心判断写成：

\[
\Gamma;K;\Delta;\rho\vdash_r e:\tau,
\]

表示角色 \(r\) 在当前作用域、知识和资源环境下可以合法构造类型为 \(\tau\) 的项 \(e\)。

### 2.2 变量与密码学项

变量规则：

\[
\frac{x:\tau\in\Gamma}{\Gamma;K;\Delta;\rho\vdash_r x:\tau}.
\]

对一个密码学 constructor \(f:\tau_1\times\cdots\times\tau_n\to\tau\)：

\[
\frac{
  \Gamma;K;\Delta;\rho\vdash_r e_i:\tau_i\quad(1\le i\le n)
  \qquad e_i\in\operatorname{Constructible}(K(r))
}{
  \Gamma;K;\Delta;\rho\vdash_r f(e_1,\ldots,e_n):\tau
}.
\]

这一区分了“类型正确”和“角色实际知道/能构造”两个条件。

### 2.3 状态接口与 α-等价

状态接口定义为：

\[
\operatorname{Sig}(S)=
(id(S),\langle\tau_1,\ldots,\tau_n\rangle).
\]

生产者写 \(St(N_a)\)，消费者读取 \(St(N_b)\) 时，只要局部 binder 对应位置类型一致，就有：

\[
St(N_a)\equiv_\alpha St(N_b).
\]

状态衔接比较的是 fact ID、arity、位置、字段类型和显式字段映射，而不是变量拼写。

### 定理 2.1：α-不变性（待建立定理）

若 \(P\equiv_\alpha P'\)，即 \(P'\) 仅对规则局部 binder 做捕获规避的一致重命名，则期望证明：

\[
WF(P)\iff WF(P')
\]

以及：

\[
\pi_{obs}(Tr(\kappa(P)))
=
\pi_{obs}(Tr(\kappa(P')))
\quad\text{（模同一重命名）}.
\]

**证明思路。** 对 DSL AST 结构归纳。变量叶只通过 binder 身份解析；constructor、state 和 action 节点只组合子项判断；捕获规避双射保持自由/绑定关系、类型和字段位置。编译器若只使用该结构关系，则生成规则在变量一致改名下等价。需要额外审计所有基于原始字符串名称的诊断和 source adapter；诊断文本可以不同，但 hard verdict 不得不同。

### 2.4 状态访问能力

定义：

\[
\rho(S)=\{owner(S)\}\cup access\_roles(S).
\]

访问规则：

\[
\frac{role(t)\in\rho(S)}{t\ \operatorname{mayAccess}\ S}.
\]

### 定理 2.2：显式状态访问安全（条件定理）

若：

1. 每个 state consume/produce 都经过上述规则；
2. 编译器不额外生成未在 DSL 中出现的 state 访问；
3. 生成的 Tamarin rule 保持 transition role 与 state fact 的对应关系；

则任何编译规则中的 state 访问都来自 DSL 明确授权的角色。

**证明。** 任取编译结果中的 state 访问。由前提 2，它对应某个 DSL transition；由前提 3，编译 rule 的角色与 transition role 相同；由前提 1，该 transition role 属于 \(\rho(S)\)。证毕。

当前 validator 已实现访问检查，但前提 2–3 尚需在编译正确性证明中逐构造确认。

### 2.5 线性、persistent 和 terminal state

将非 persistent state 视为线性资源：

- produce：向 \(\Delta\) 加入一次资源；
- consume：从 \(\Delta\) 消耗一次资源；
- persistent：读取不删除；
- terminal：允许资源在协议路径末端不再被消费。

对 terminal state 再出现 consumer 是声明矛盾，因为“允许在此终止”和“要求后续消费”描述了不同生命周期。

### 定理 2.3：有限生命周期无悬空保证（条件定理）

在有限 transition graph 中，若每个 reachable 非 persistent、非 terminal state 都有类型兼容且授权的 reachable consumer，并且不存在重复线性消费，则声明的线性状态不会因缺少 consumer 而结构性悬空。

该结论只关于 DSL 图结构，不保证相应 consumer 在所有 Tamarin 执行中必然发生；后者是活性问题，需要轨迹语义或 fairness 假设。

### 2.6 内部 transition 与可观察投影

没有 emitted action 的内部 transition 标记为 \(\tau\)：

\[
P\xrightarrow{\tau}P'.
\]

可观察投影删除所有 \(\tau\) 标签：

\[
\pi_{obs}(\tau_1a_1\tau_2a_2\cdots)=a_1a_2\cdots.
\]

因此 actionless transition 不需要在 honest witness 中虚构 action。

### 2.7 Witness 的语言语义

设 canonical honest trace 为：

\[
H=\langle a_1,\ldots,a_n\rangle.
\]

至少一个 canonical exists-trace witness 应完整覆盖 \(H\)。其他 focused witness \(w\) 只需满足有序子序列关系：

\[
w\preceq H.
\]

### 引理 2.4：子序列传递性（已实现规则的数学基础）

若 \(u\preceq v\) 且 \(v\preceq H\)，则 \(u\preceq H\)。

**证明。** 两个严格递增位置嵌入的复合仍是严格递增位置嵌入。证毕。

这允许局部 witness 再聚焦，但不会产生 honest trace 之外或逆序的事件。

---

## 3. Prover 成功、充分性与空洞证明

### 命题 3.1：证明成功不推出契约充分性（已实现命题）

存在 \(R,M,\Phi,B_R\)，使：

\[
M\models\Phi
\quad\land\quad
\neg\operatorname{Adeq}_{B_R}(M,\Phi).
\]

仓库已有自然生成案例：模型不产生性质所引用的 action，而 all-traces implication 因触发事件不可达而被证明。

### 引理 3.2：未生产 action 的空洞性（已实现命题）

若没有任何 rule 发出 \(E(\bar x)\)，则所有轨迹和时间点都不满足 \(E(\bar v)@i\)。因此：

\[
\forall\bar x,i.\ E(\bar x)@i\Rightarrow\psi
\]

恒真，与 \(\psi\) 内容无关。

**证明。** 对 rule application 序列归纳。初始轨迹无 action；每次 rule application 只增加该 rule action list 中的事件。因为不存在 \(E\) producer，任何有限前缀均无 \(E\)。于是蕴含前件恒假。证毕。

### 定理 3.3：有界证书相对健全性（条件定理）

假设：

1. 每个 evaluator \(e_o\) 对其声明谓词 \(o\) 健全；
2. evaluator、DSL、编译模型和证明记录绑定同一候选；
3. 证书仅在全部 evaluator 通过时接受；

则：

\[
Cert_{B_R}(A)=accept
\Rightarrow
\operatorname{Adeq}_{B_R}(A).
\]

**证明。** 接受推出每个 \(e_o(A)=pass\)；由 evaluator 健全性得到每个 \(o(A)\)；合取消去/引入得到结论。哈希绑定排除各 evaluator 实际判断不同候选。证毕。

该定理不证明 \(B_R\) 对自然语言需求完备。真正困难的后续工作是逐个证明关键 evaluator 对轨迹谓词的健全性。

### 命题 3.4：纯内生 gate 的信息不充分性（新条件命题）

令 gate \(G\) 只能观察 \((M,\Phi,Verify(M,\Phi))\)，不能观察需求 \(R\)。若存在两个需求 \(R_1,R_2\) 和同一产物 \(A=(M,\Phi)\)，满足：

\[
Adeq_{R_1}(A)\ne Adeq_{R_2}(A),
\]

则不存在一个这样的 \(G\) 同时对 \(R_1,R_2\) 做出正确充分性判断。

**证明。** 对两个需求，\(G\) 的输入完全相同，因此输出相同；但正确标签不同，所以至少对其中一个需求错误。证毕。

这不是说任何外部契约都正确，而是说明需求充分性无法只从候选和证明结果内部恢复。

---

## 4. 增量语义约束解码

### 4.1 部分 AST 与动作

不直接在 JSON 字符上定义语义，而在 DSL AST 动作上定义：

\[
a\in\mathcal U={
DeclareRole,
DeclareTerm,
OpenTransition,
BindFresh,
ConsumeState,
ConstructTerm,
EmitAction,
CloseTransition,\ldots
\}.
\]

状态转移：

\[
\Sigma_{i+1}=\delta(\Sigma_i,a_i).
\]

定义前缀可补全：

\[
Viable(p)
\triangleq
\exists q.\ WF(pq).
\]

精确允许集合为：

\[
Next^*(p)=\{a\mid Viable(pa)\}.
\]

在有限 schema、有限 identifier/term 候选和显式深度界下，\(Next^*\) 可以通过有限搜索决定；在不设界的递归 term 语言中，精确可补全判断可能不可行，因此工程实现通常使用健全的近似约束。

### 4.2 局部安全不变量

令 \(I(p)\) 表示部分 AST 满足：

- 已关闭节点结构合法；
- 所有已引用变量在当前 binder 中；
- 所有已完整 constructor operand 类型正确且可构造；
- 已提交的 state 访问被授权；
- 已消费的线性资源没有重复消费；
- 已声明 action signature 不冲突；
- 尚未完成的义务仍保存在 \(\mathcal O\)。

定义保守允许集合：

\[
Next_I(p)=\{a\mid I(p)\land I(pa)\}.
\]

终止动作 \(Finish\) 只有在 \(\mathcal O=\varnothing\) 且完整 validator 通过时允许。

### 定理 4.1：约束解码安全性（待建立定理）

假设：

1. \(I(\epsilon)\)；
2. 对任意允许动作，\(a\in Next_I(p)\Rightarrow I(pa)\)；
3. \(Finish\in Next_I(p)\Rightarrow WF(p)\)；

则所有由该解码器完成的 \(P\) 满足 \(WF(P)\)。

**证明。** 对生成步数归纳。空前缀满足 \(I\)。每个允许动作保持 \(I\)，故所有有限前缀满足 \(I\)。完整输出只能经 \(Finish\) 结束，由前提 3 得 \(WF(P)\)。证毕。

### 定理 4.2：相对完备性/前缀宽容性（待建立定理）

若允许集合满足：

\[
Viable(p)\Rightarrow
\exists a\in Next(p).\ Viable(pa),
\]

且搜索公平地探索每个允许动作，则任何在边界内存在的合法完成都不会因约束器错误剪枝而全部消失。

**证明。** 从合法完成 \(P=a_1\cdots a_n\) 出发，对前缀长度归纳。空前缀可补全；由条件至少保留一个仍可补全的下一动作。重复至有限长度得到完整合法路径。公平搜索保证该路径最终被探索。证毕。

注意：安全性只要求“不允许坏完成”；相对完备性还要求“不错误删除所有好完成”，后者更难。

### 4.3 AST 动作到 token mask

本地开放权重模型可通过 tokenizer 映射把允许 AST production 转为 token 前缀自动机：

\[
Mask(v\mid p)=
\begin{cases}
0,&v\text{ 可延伸某个允许 production};\\
-\infty,&\text{否则}.
\end{cases}
\]

新的 logits 为：

\[
z'_v=z_v+Mask(v\mid p).
\]

然后：

\[
P'(v\mid p)=\operatorname{softmax}(z')_v.
\]

闭源 API 若不提供 logits，只能用分阶段 enum/schema 调用近似 typed-hole 选择，不能声称实现了真正 token-level constrained decoding。

---

## 5. Typed Sketch 与 Hole Filling

### 5.1 定义

令 sketch：

\[
S=P[\square_1,\ldots,\square_m],
\]

每个 hole 有有限候选域 \(D_i\)。全局约束为：

\[
\mathcal C(S[d_1,\ldots,d_m]).
\]

合法完成集合：

\[
Sol(S)=
\{(d_1,\ldots,d_m)\in D_1\times\cdots\times D_m
\mid \mathcal C(S[d_1,\ldots,d_m])\}.
\]

LLM 的角色是给合法候选排序，而不是发明域外 term：

\[
d_i^*=\arg\max_{d\in D_i^{legal}}P_\theta(d\mid R,S,\Sigma).
\]

### 定理 5.1：Hole completion 健全性（条件定理）

若每个 hole 值来自机器生成域，且最终完成通过全局约束 \(\mathcal C\)，则返回结果属于 \(Sol(S)\)。

该结论直接来自 \(Sol\) 定义；研究价值不在这个定理本身，而在如何构造既安全又不过度保守的域与剪枝算法。

### 定理 5.2：安全前向剪枝不丢解（条件定理）

若剪枝器只删除满足下式的值：

\[
d\in D_i\quad\land\quad
\nexists\mathbf d_{-i}.\ \mathcal C(S[d,\mathbf d_{-i}]),
\]

则剪枝前后 \(Sol(S)\) 不变。

**证明。** 被删除值不属于任何全局解，所以删除不移除 \(Sol(S)\) 中元素；未删除值集合是原域子集，不会增加新解。证毕。

---

## 6. Beam Search 的数学边界

### 6.1 定义

令 \(B_t\) 为深度 \(t\) 的 beam，宽度为 \(k\)。对每个前缀生成候选动作并排序：

\[
B_{t+1}=Top_k\{pa\mid p\in B_t,a\in Next(p)\}.
\]

普通语言模型分数通常是：

\[
s_{LM}(x_{1:n})=\sum_{i=1}^{n}\log P(x_i\mid x_{<i}).
\]

Sylph-TR 更适合使用字典序证据分数：

\[
s(P)=
(-v_{hard}, progress_{verifier}, closed_{obligations},
-mutation\_size,-cost).
\]

### 命题 6.1：有限 beam 不完备

对任意固定 \(k\)，存在一棵搜索树，使唯一成功路径在某层排名为 \(k+1\)，因而被永久剪掉。

**证明。** 构造根节点的 \(k+1\) 个子节点，使成功子节点局部分数最低但后续唯一到达成功；其余 \(k\) 个子节点局部分数更高但最终失败。Top-\(k\) 删除成功分支。证毕。

### 命题 6.2：增大 beam 不等于正确率必然提高

在有限全局预算、非完美评分、长度归一化、动态早停或候选相关采样下，增大 \(k\) 可能把预算消耗在更多高分错误分支上，无法推出最终成功率单调增加。

**反例。** 设总预算只允许两次节点扩展。根有两个子分支 \(A,B\)，且 \(score(A)>score(B)\)；\(A\) 再扩展一步即可到达成功，\(B\) 最终失败。宽度 1 的深度优先调度先扩展 \(A\)，第二次扩展到成功。宽度 2 的逐层调度第一次产生 \(A,B\)，第二次预算用于登记/扩展 \(B\) 后即耗尽，尚未扩展 \(A\) 的成功后继。故在“beam 宽度同时改变预算调度”时，更宽 beam 可以失败而较窄 beam 成功。若要比较宽度本身，必须固定展开节点集合、调度和总验证成本。

即使没有预算限制，Beam Search 保证的也只是相对于评分函数的搜索覆盖，不是相对于协议语义真值的覆盖。

### 定理 6.3：Semantic Beam 的安全继承（条件定理）

若每个扩展动作都来自满足定理 4.1 前提的 \(Next_I\)，则无论 beam 宽度和排序函数如何，任何完成并返回的候选都满足 \(WF\)。

**证明。** Beam 只从约束器允许的边构造路径；应用定理 4.1。排序影响是否找到候选，不影响返回候选的静态安全性。证毕。

---

## 7. AND-OR DAG、闭包与证书

### 7.1 义务 AND 超图

令有限超图：

\[
H=(O,E),\qquad e=(T,h),
\]

其中超边表示 \(\bigwedge_{t\in T}t\Rightarrow h\)。反向闭包用于计算根证书所需义务，正向闭包用于从直接可信叶证据推导复合证书。

### 已实现结论

当前 `obligations/` 已实现并有独立证明文档支持：

1. 有限反向闭包终止；
2. 闭包具有扩张性、单调性和幂等性；
3. 闭包是包含种子集合的最小依赖封闭超集；
4. 正向认证在超边推理健全时保持健全；
5. 没有外部证据的纯依赖环不能自证；
6. 缺失、unknown、冲突和过期证据不能使根错误关闭。

这些结论关于**证据组合内核**，不自动证明每个叶义务的领域含义为真。

### 7.2 搜索 OR 边

搜索中的 OR 边表示备选 repair，而证书中的 AND 边表示全部必要前提。二者不能混淆：

- OR：找到一个成功子分支即可；
- AND：全部依赖都关闭才可推导父义务。

搜索状态去重键：

\[
key(P)=
(hash(IR),hash(source),sort(open\_obligations)).
\]

只要 hash 被当作身份近似而不是语义等价证明，状态合并就是安全的工程去重；若要声称语义状态最小化，需要证明同 key 状态具有相同后续语义。

---

## 8. 有限 CEGIS 与受约束修复

### 8.1 基本循环

令 \(P_i\) 为第 \(i\) 个候选，validator/verifier 返回反例或失败集合 \(V(P_i)\)。修复器从有限库 \(\mathcal R\) 选择：

\[
P_{i+1}=r_i(P_i),\qquad r_i\in\mathcal R(P_i,V(P_i)).
\]

### 8.2 良基进度度量

定义字典序度量：

\[
\mu(P)=
(v_{hard},v_{target},v_{regression},size(P))\in\mathbb N^4.
\]

要求每个接受的 repair 满足：

\[
\mu(P_{i+1})<_{lex}\mu(P_i).
\]

### 定理 8.1：严格收缩修复有限终止（条件定理）

若每次接受的 repair 都使 \(\mu\) 在 \(\mathbb N^m\) 的字典序下严格下降，则不存在无限 repair 序列。

**证明。** 对维数 \(m\) 归纳。第一坐标只能下降有限次；第一坐标固定的每个区间内，剩余 \(m-1\) 维按归纳假设只能下降有限次。证毕。

当前实现还有 max depth、调用数和重复错误签名界，因此即使不满足严格下降，运行也会预算终止；但“预算终止”不等于“收敛到正确模型”。

### 定理 8.2：Repair invariant preservation（待建立定理）

设保护不变量集合为 \(Inv\)，若每个注册 repair 都满足：

\[
Inv(P)\land Pre_r(P)
\Rightarrow
Inv(r(P)),
\]

并且运行时只在 \(Pre_r\) 成立时应用 \(r\)，则任意有限 repair 序列保持 \(Inv\)。

**证明。** 对 repair 长度归纳。零步显然；一步由单个 repair 保持性；归纳组合得到任意有限长度。证毕。

可选的 \(Inv\) 包括：冻结性质、action signature、角色集合、威胁模型、编译基哈希和未受 repair footprint 授权的 AST 子树。

### 命题 8.3：修复库相对完备性

若对声明失败类 \(F\)，每个存在合法局部修复的实例都至少有一个注册 repair 能构造该修复，则有限枚举对 \(F\) 相对完备。该命题不覆盖需要重新解释需求或改变协议设计的错误。

---

## 9. 确定性编译与轨迹保持

### 定理 9.1：规范输入的字节确定性（已实现属性）

若 canonicalization \(c\) 和 renderer \(\kappa\) 都是纯确定函数，则：

\[
c(P)=c(P')
\Rightarrow
\kappa(P)=\kappa(P').
\]

**证明。** 函数同参同值。证毕。

这支持 hash binding 和可重放，但不推出语义正确性。

### 反例 9.2：确定性不推出语义保持

一个编译器可以稳定地把每个输入都编译成空协议。它完全确定，却显然不保持原协议轨迹。因此：

\[
Deterministic(\kappa)
\not\Rightarrow
TracePreserving(\kappa).
\]

### 定理 9.3：可观察轨迹保持（待建立核心定理）

目标是证明存在模拟关系 \(\mathcal S\)，使每个 DSL 步骤：

\[
P\xrightarrow{a}P'
\]

都对应有限个 Tamarin 步骤：

\[
\kappa(P)\xRightarrow{\pi_{obs}(a)}\kappa(P'),
\]

并反向证明编译器生成的每个相关 Tamarin rule application 都来自一个 DSL transition。最终得到：

\[
\pi_{obs}(Tr(P))
=
\pi_{obs}(Tr(\kappa(P))).
\]

对 actionless transition 使用弱模拟，允许一个 DSL \(\tau\) 步对应零个或多个内部 Tamarin 步骤。

需要按 constructor、fresh、send、receive、state consume/produce、persistent fact、action 和 compromise rule 分情况证明。

---

## 10. 相关语义漂移与联合变异

### 10.1 联合变异

令产物：

\[
A=(M,\Phi).
\]

联合变异：

\[
\mu_J=(\mu_M,\mu_\Phi).
\]

定义验证保持的相关漂移：

\[
\operatorname{CorrDrift}_R(\mu_J,A)
\triangleq
Verify(A)=pass
\land Verify(\mu_J(A))=pass
\land Internal(\mu_J(A))=pass
\land\neg Adeq_R(\mu_J(A)).
\]

### 命题 10.1：配对删除可恢复接口一致性（已实现命题）

若 action 和 property 都从 \(F(r_1,r_2,d)\) 删除 \(d\)，单边删除造成 arity mismatch；双边删除恢复 name/arity 一致，但不恢复需求中的 payload agreement。

### 10.2 漂移鲁棒距离

定义：

\[
\rho_R(A)=
\min_{\mu\in\mathcal F}
\{Cost(\mu)\mid\operatorname{CorrDrift}_R(\mu,A)\}.
\]

若集合为空，令 \(\rho_R(A)=\infty\)。该指标表示在声明 mutation family 下，把候选变成“仍通过但不充分”所需的最小语义改动。

\(\rho\) 是否满足对称性和三角不等式取决于 Cost 和 mutation composition，一般不能直接称为数学度量；更准确的名称是 robustness radius 或最小攻击成本。

### 10.3 契约增强的攻防 CEGIS

给定有限变异族 \(\mathcal F\)，每轮：

1. 攻击器寻找仍被当前契约接受的 \(\mu(A_R)\)；
2. 防御器加入一个接受 gold、拒绝至少一个幸存 mutant 的 obligation；
3. 重复直到没有幸存者。

### 定理 10.2：有限联合变异族上的终止（条件定理）

若 \(\mathcal F\) 有限，且每轮新 obligation 至少排除一个此前幸存 mutant、从不重新接受已排除 mutant，则最多 \(|\mathcal F|\) 轮终止。

**证明。** 幸存 mutant 集合严格缩小，有限集合最多严格缩小 \(|\mathcal F|\) 次。证毕。

### 定理 10.3：变异族相对区分完备性（条件定理）

若算法以“无幸存 mutant”终止，则最终契约对所有 \(\mu\in\mathcal F\) 满足：

\[
\neg Adeq_R(\mu(A_R))
\Rightarrow
C_R(\mu(A_R))=reject.
\]

这是相对于 \(\mathcal F\) 的完备性，不是对所有自然语言误解的完备性。

---

## 11. Verifier-Supervised Training 的数学边界

### 11.1 分层结果向量

建议不用单一可相互抵消的标量奖励，而使用结果向量：

\[
q(P)=
(q_{schema},q_{dsl},q_{compile},q_{trace},q_{property},q_{adequacy}).
\]

使用字典序偏好：

\[
P_1\succ P_2
\iff
q(P_1)>_{lex}q(P_2).
\]

这样 adequacy 失败不能被较低成本或较高 token probability 抵消。

### 命题 11.1：仅 proof reward 存在 reward hacking

若奖励定义为：

\[
r(P)=\mathbf 1[M\models\Phi],
\]

则存在产生不可达 action trigger 的空洞模型获得最高奖励，同时不满足需求契约。

**证明。** 使用引理 3.2 的未生产 action 构造；性质被空洞证明，故奖励为 1，但正轨迹/action coverage obligation 失败。证毕。

### 定理 11.2：生成器不可信时的验收安全解耦（条件定理）

若最终接受完全由确定性 gate、可信 verifier 和证书闭包重算，模型没有写入 verdict 或关闭义务的权限，则改变训练算法、采样温度或模型权重只能改变候选分布和成本，不能直接使未满足 gate 的候选被接受。

该结论来自验收状态机权限分离，而不是训练收敛性。

### 11.3 训练不提供的保证

SFT、DPO 或 RLVR 一般不能证明：

- 训练必然收敛；
- OOD 协议正确率提高；
- reward vector 被模型按设计理解；
- pass@1 或 strict success 单调提高。

这些都是经验假设，必须在冻结 test/OOD split 上测量。

---

## 12. Outcome-Supervised Retrieval

### 12.1 对比学习目标

对查询 \(q\)、有帮助上下文 \(d^+\) 和困难负例 \(d^-\)，可训练：

\[
\mathcal L_{ret}
=
-\log
\frac{\exp(s(q,d^+)/\tau)}
{\exp(s(q,d^+)/\tau)+\sum_{d^-}\exp(s(q,d^-)/\tau)}.
\]

查询应包含需求、当前 DSL 子图、failure code、开放义务和相关角色/构造，而不仅是原始文本。

### 命题 12.1：RAG 不构成证明

即使检索结果来自已验证模型，也不能推出复制或参考该结果生成的候选正确，因为上下文、角色、威胁模型和性质映射可能不同。

因此检索证据只应影响候选分布：

\[
P_\theta(P\mid R,D),
\]

不能直接加入证明闭包。

### 经验假设 12.2

Outcome-supervised retriever 是否提高 strict success，只能通过相同模型、相同预算、随机化顺序的配对实验判断。历史 parser-entry 改善不能推出最终证明成功率改善。

---

## 13. Test-Time Scaling

### 13.1 独立采样理想模型

若每个候选独立，以概率 \(q\) 成为严格成功候选，则 \(k\) 次采样至少一次成功的概率为：

\[
Pass@k=1-(1-q)^k.
\]

**证明。** 全部失败概率为 \((1-q)^k\)，取补集。证毕。

该公式仅是理想模型。现实候选高度相关，且 verifier budget、early stopping、修复共享和动态约束会破坏独立同分布假设。

### 13.2 相关采样

若候选共享同一系统性错误，增加 \(k\) 可能几乎不增加覆盖。极端情况下所有候选完全相同：

\[
Pass@k=q.
\]

这解释了为什么在 proposer compliance 失败时扩大 beam 无效。

### 13.3 自适应预算

可定义难度信号：

\[
D(R)=
w_1\,Ambiguity(R)+
w_2\,BranchDisagreement+
w_3\,OpenObligations+
w_4\,FailureNovelty.
\]

预算策略 \(b(R)=f(D(R))\) 是否优于固定预算是经验问题；应报告 strict success、成本和 paired difference，不能只报告 pass@k。

---

## 14. 不确定性、歧义与校准拒答

### 14.1 分支分歧熵

对某个语义槽 \(z\) 的候选分布 \(p(z)\)，定义：

\[
H(z)=-\sum_v p(z=v)\log p(z=v).
\]

身份绑定、key owner、authentication strength 等关键槽的高熵表示解释分歧，不等于概率校准后的错误概率。

### 14.2 Must/May 语义

若歧义需求产生有限 concretization 集：

\[
\mathcal C(P)=\{P_1,\ldots,P_n\},
\]

则：

\[
Must(\varphi,P)
\iff
\forall P_i\in\mathcal C(P),\ P_i\models\varphi,
\]

\[
MayAttack(\varphi,P)
\iff
\exists P_i\in\mathcal C(P),\ P_i\not\models\varphi.
\]

若不同 concretization 得出不同安全结论，系统应返回 underdetermined 并生成区分问题，而不是随机选择一种解释。

### 14.3 Split conformal 的适用边界

在 calibration/test 样本可交换、nonconformity score 固定的条件下，split conformal 可选择经验分位数阈值，使定义好的 prediction set 获得至少 \(1-\alpha\) 的边际覆盖保证。

普通 split conformal 覆盖不自动等于：

\[
P(correct\mid accepted)\ge1-\alpha.
\]

若目标是控制“接受候选中的错误率”，需要 selective/risk-control 版本并明确交换性、分组依赖和分布漂移假设。协议家族 OOD 会破坏简单交换性，应单独校准或仅报告经验结果。

---

## 15. 端到端条件安全链

设：

- \(U\)：具有确认后轨迹语义的需求对象；
- \(P\)：Protocol DSL；
- \(M=\kappa(P)\)：Tamarin 模型；
- \(\beta:Tr(U)\to Tr(P)\)；
- \(\alpha:Tr(P)\to Tr(M)\)。

假设：

1. 需求行为覆盖：\(\beta(Tr(U))\subseteq Tr(P)\)；
2. 需求性质反映：\(P_g(\beta(u))\Rightarrow U_g(u)\)；
3. 编译模拟：\(\alpha(Tr(P))\subseteq Tr(M)\)；
4. 性质编译健全：\(\varphi_g(\alpha(\tau))\Rightarrow P_g(\tau)\)；
5. Tamarin proof：\(\forall\sigma\in Tr(M),\varphi_g(\sigma)\)。

### 定理 15.1：端到端条件安全

在以上前提下：

\[
\forall u\in Tr(U),\ U_g(u).
\]

**证明。** 任取 \(u\in Tr(U)\)。由 1 得 \(\beta(u)\in Tr(P)\)；由 3 得 \(\alpha(\beta(u))\in Tr(M)\)；由 5 得 \(\varphi_g(\alpha(\beta(u)))\)；由 4 得 \(P_g(\beta(u))\)；由 2 得 \(U_g(u)\)。证毕。

当前缺口主要在前提 1–4，而不是前提 5。Tamarin 已经负责前提 5；Sylph-TR 的理论工作应聚焦需求锚定、DSL 操作语义、编译模拟和性质编译。

---

## 16. 顶会级最小定理套件

若论文核心是“Semantics-Constrained Protocol Generation”，建议至少完成：

### A. DSL 形式语义

1. 作用域与类型判断定义；
2. 角色知识 constructability；
3. 线性/persistent/terminal state；
4. access capability；
5. actionless \(\tau\) 和 observable trace；
6. canonical/focused witness 语义。

### B. 静态与增量理论

1. α-不变性；
2. 完整 validator 与增量不变量的一致性；
3. 约束解码安全性；
4. 在声明边界下的前缀宽容性；
5. typed-hole 安全剪枝不丢解。

### C. 编译正确性

1. DSL transition 到 Tamarin rule 的前向模拟；
2. 相关 Tamarin rule 到 DSL transition 的反向来源；
3. 可观察 trace preservation；
4. PropertyAST 对 action semantics 的保持。

### D. Repair 与漂移

1. 注册 repair invariant preservation；
2. 严格收缩 CEGIS 终止；
3. verifier-preserving joint mutation 的形式定义；
4. 有限 mutation family 的 contract-enhancement 终止和相对完备性；
5. 内生 gate 信息不充分性。

这些定理比“增加 RAG/beam 后准确率提高”更适合作为理论贡献。后者必须留给实验部分。

---

## 17. 实验可证伪矩阵

| 命题 | 类型 | 必需实验 |
|---|---|---|
| 约束解码减少 invalid DSL | 经验 | 普通 JSON、grammar、type、full semantic 四级消融 |
| 约束解码不误删合法协议 | 理论 + 经验 | 定理证明；gold corpus false-rejection |
| typed holes 提高 strict success | 经验 | 相同模型、token/Tamarin 预算配对 |
| QLoRA 提高 family-OOD | 经验 | frozen family split；base/adapter 多 seed |
| verifier reward 不产生漂移 | 经验 + gate 安全 | proof-only 与 adequacy-aware reward 对照 |
| RAG 提高最终成功率 | 经验 | closed-book 与 outcome-supervised retrieval 配对 |
| 增大 beam 有效 | 经验 | success-cost frontier，不只 pass@k |
| 相关漂移真实存在 | 存在性 + 测量 | 自然案例；盲标注 prevalence；联合 mutation controls |
| 证书检测全部声明 mutant | 有限验证 | mutation family 完整枚举与 gold preservation |
| DSL 编译保持轨迹 | 理论 | 构造归纳/模拟证明；模型差分测试只是辅助 |

---

## 18. 当前可以支持与不能支持的结论

### 当前可以支持

- 有限义务闭包的终止、单调、幂等与最小性；
- 缺证、unknown 和冲突不能由证据运行时错误接受；
- 证明成功不推出契约充分性；
- 未生产 action 会造成一类明确的空洞证明；
- 单边语义删除可破坏接口，配对删除可恢复接口而继续违反需求；
- 有限 repair/搜索预算保证运行终止；
- 同一 canonical DSL 输入产生确定性源码和 hash 绑定产物。

### 当前不能支持

- Protocol DSL 与 Tamarin 的完整 trace equivalence；
- validator 对任意自然语言语义的完备性；
- 增大 beam、增加 RAG 或训练 adapter 必然提高 strict success；
- CPU smoke 证明生产 QLoRA 有效；
- mutation score 100% 推广到所有自然错误；
- Tamarin proof 自动传递到真实实现；
- 普通置信度或分支熵等于校准错误概率。

---

## 19. 建议实现顺序

1. 为 Protocol DSL 定义不依赖 JSON 的 AST 和小步操作语义；
2. 将完整 validator 重构为可复用的 \(\Sigma\) 状态转换与局部判断；
3. 实现 `allowed_next_actions(partial_ast, sigma)`；
4. 先实现后端 typed-hole enum 版本，验证 false-rejection；
5. 再为开放权重模型实现 token/production constrained decoding；
6. 对 compiler 按 transition constructor 建立模拟证明；
7. 用真实失败、唯一 repair 和 joint mutation 构造 SFT/DPO 数据；
8. 最后进行 randomized paired strict-success 实验。

---

## 20. 参考文献与邻近工作

1. Type-Constrained Code Generation with Language Models, PACMPL 2025: <https://doi.org/10.1145/3729274>
2. PICARD: Parsing Incrementally for Constrained Auto-Regressive Decoding from Language Models, EMNLP 2021: <https://aclanthology.org/2021.emnlp-main.779/>
3. ChopChop: A Programmable Framework for Semantically Constraining the Output of Language Models, POPL 2026: <https://doi.org/10.1145/3776708>
4. S*: Test Time Scaling for Code Generation: <https://arxiv.org/abs/2502.14382>
5. IronSpec: Increasing the Reliability of Formal Specifications, OSDI 2024: <https://www.usenix.org/conference/osdi24/presentation/goldweber>
6. AlphaVerus: Bootstrapping Formally Verified Code Generation through Self-Improving Translation and Treefinement, ICLR 2025: <https://iclr.cc/virtual/2025/36232>
7. SAPIC+: Protocol Verifiers of the World, Unite!, USENIX Security 2022: <https://www.usenix.org/conference/usenixsecurity22/presentation/cheval>
8. Tamgram: A Frontend for Large-scale Protocol Modeling in Tamarin: <https://arxiv.org/abs/2408.13138>
9. Sound Verification of Security Protocols: From Design to Interoperable Implementations: <https://arxiv.org/abs/2212.04171>
10. Sylph-TR 已有充分性形式结果：`docs/research/formal-results.md`
11. Sylph-TR 义务闭包证明：`docs/obligation-hypergraph.md`
12. Sylph-TR 变量来源与状态生命周期：`docs/variable-origin-and-state-lifecycle.md`

---

## 结论

Sylph-TR 的数学核心不应被描述为“Beam Search + RAG + Validator”。更准确的形式是：

\[
\boxed{
\text{Untrusted neural proposal}
\;\cap\;
\text{incremental protocol semantics}
\;\cap\;
\text{trace-preserving compilation}
\;\cap\;
\text{independent adequacy certification}
}
\]

Beam、检索和训练负责提高发现候选的效率；增量静态语义负责阻止已知非法生成；Tamarin 负责模型内性质；独立契约负责需求相对充分性；证据闭包负责组合和绑定这些结果。只有把这几层分开，才能同时获得可证明的安全边界和可实验检验的生成能力提升。
