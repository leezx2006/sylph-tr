# 论文 B 框架：证明支撑的在线语义约束生成

更新日期：2026-08-23

## 0. 论文定位

### 推荐标题

首选标题：

> **Proof-Backed Online Semantic Constrained Generation for Tamarin Security-Protocol Specifications**

更偏系统的备选标题：

> **Generating Tamarin Models through Proof-Checked Semantic Actions**

更偏形式化方法的备选标题：

> **A Verified Incremental Semantic Kernel for Generating Tamarin Specifications**

当前不建议使用 `Trace-Preserving` 作为标题中的既成结论。现有 Lean 工件验证了
“若存在双向 simulation，则可推出 observable trace equivalence”的条件定理，
但尚未建立实际 Python/renderer/Tamarin 路径的双向 simulation。

### 投稿定位

- **主目标：TACAS。** 当前系统同时具备形式化语义、Lean 机械化、可运行工具和
  真实 LLM 闭环，最符合工具与验证结合的论文形态。
- **增强目标：CAV。** 需要补齐实现 refinement、真实 Tamarin 适配器证据解释，
  并完成有统计力度的 held-out 对照实验。
- **工程备选：ASE。** 如果实验效果很强但 refinement/trace theorem 未补齐，可将
  重点放在在线约束、可靠生成和工程评估。

### 一句话中心论点

> 与其让 LLM 生成完整 Tamarin 文本后再拒绝错误结果，不如让模型逐步提出封闭的
> 语义动作，并由一个具有 Lean 检查边界的增量内核在生成时维护不变量、区分可修复
> 提案与不可完成分支、动态构造下一步输出空间，只允许满足静态语义和有限协议契约
> 的状态完成。

### 当前最强、可辩护的论文主张

1. 对论文声明的 direct-Tamarin fragment，模型不能绕过结构化动作面直接注入
   `.spthy` 文本。
2. `SealRule`、稳定分支拒绝和 `Finish` 由 Lean 中的可执行判定及定理支撑。
3. 九类稳定错误证书一旦成立，就能证明不存在满足声明目标的静态良构扩展；draft
   阶段仍可修复的问题不会被当作稳定错误永久剪枝。
4. 所有通过 `Finish` 的 Lean 抽象状态满足声明的 `StaticGood`，并覆盖 host-owned
   required-action contract。
5. 真实 DeepSeek 已跑通最小端到端闭环，但复杂协议的生成成功率提升仍是待完成的
   经验问题，而不是当前已证明结论。

---

## 1. 摘要结构

摘要建议严格按五段式信息组织，最终压缩为约 180--220 个英文词。

### 1.1 背景与问题

LLM 可以帮助生成安全协议规格，但 JSON Schema 只约束外层结构，完整候选上的
post-hoc validator 又只能在生成结束后发现变量来源、fact signature、线性状态和
协议契约错误。这会浪费模型调用和验证预算，并可能让错误进入后续证明流程。

### 1.2 核心方法

提出一个 direct-Tamarin 在线语义约束系统。LLM 每轮只提出一个 typed AST action；
宿主维护部分 theory、动态 closed JSON Schema、开放义务和不可变证据链，并把动作
判定为 `ACCEPT`、`PROPOSAL_REJECTED`、`BRANCH_REJECTED` 或 `FINISH_READY`。

### 1.3 形式保证

在有限 fragment 上机械化：原子提交保持不变量、稳定错误证书健全、相对于静态
可补全目标的无误剪、可执行 Finish 健全与完备、有限契约覆盖，以及任意 beam
排序对安全性的继承。应明确这些结果针对 Lean 抽象状态机，Python refinement
仍是信任边界。

### 1.4 实现与评估

实现真实 DeepSeek 逐动作循环、Python 快速检查、Lean 4 边界、canonical renderer、
异步 API、持久化和 Web UI。最终摘要应在 confirmatory benchmark 完成后填入：

- 协议任务数 `[N]`、协议族数 `[F]`、模型数 `[M]`；
- strict success 提升 `[X -> Y]`；
- 无效提案或无效完整候选减少 `[Z%]`；
- gold-prefix false rejection `[R%]`；
- Lean 边界开销 `[T]`。

现阶段只能报告开发性结果：一次最小真实 DeepSeek 任务以 5 次调用、0 次拒绝、
2 次 Lean 检查完成，不可把该单例写成总体效果结论。

### 1.5 结论

在线结构化语义动作与可执行证明边界可以把“生成后检测”前移为“生成中保持”，
同时把搜索失败与语义安全明确分离。

---

## 2. Introduction

### 2.1 动机

用一个短反例引入：模型能够输出 JSON 合法的规则，但同名 fact arity 冲突、sealed
规则包含未绑定变量，或 lemma 所需 action 根本没有 producer。完整文本生成与事后
验证会在昂贵候选完成后才发现问题。

### 2.2 现有方法的缺口

依次说明三类边界：

1. grammar/JSON Schema 解决语法形状，不解决跨字段和跨规则语义；
2. post-hoc checking 可以拒绝完整错误候选，但不能保护仍在生成的前缀；
3. verifier-guided repair 可以利用失败反馈，却不能自动证明其硬剪枝不会删除仍可
   合法完成的分支。

### 2.3 核心观察

Tamarin theory 的构造可以表示为有限、结构化动作序列。对部分 theory 而言，
“当前动作非法”“当前规则尚未完成”和“当前分支不可完成”是三个不同判断；只有
最后一种判断才应永久剪枝。

### 2.4 方法概览

给出端到端图，建议作为 Figure 1：

```text
Natural-language request + host contract
                 |
                 v
       state-dependent JSON Schema
                 |
                 v
       LLM proposes one AST action
                 |
                 v
  Python fast checks ---- proposal diagnostic ----+
                 |                                 |
                 v                                 |
  Lean boundary at Seal / Reject / Finish          |
                 |                                 |
        +--------+---------+                       |
        |                  |                       |
     accept          stable reject                 |
        |                  |                       |
        v                  v                       |
  updated state       prune branch                 |
        |                                          |
        +------------------------------------------+
                 |
                 v
      canonical .spthy + bound evidence
```

### 2.5 贡献列表

建议引言只列四项，避免把实现功能拆成过多“贡献”：

1. **增量语义模型。** 定义 direct-Tamarin 的 partial theory、typed action、动态
   下一动作约束和四值决策语义，显式区分可修复提案与稳定不可完成分支。
2. **机械化安全边界。** 在 Lean 4 中机械化提交保持、九类稳定证书、相对 prefix
   tolerance、Finish soundness/complete、协议契约覆盖和 beam safety inheritance。
3. **真实生成系统。** 实现模型不可绕过的 closed action interface，把 DeepSeek、
   Python 快速检查、Lean kernel、canonical rendering、异步 API 和 UI 连接成闭环。
4. **系统性评估。** 在等模型、等调用、等 token 和等 verifier 预算下，与自由文本、
   静态 schema、post-hoc validation 和不带证明边界的在线约束进行比较。

第四项必须等 confirmatory 实验完成后才能以过去时写入论文。

---

## 3. Problem Formulation

### 3.1 支持的 Tamarin fragment

形式定义论文实际支持的对象，不讨论任意 `.spthy`：

\[
\begin{aligned}
\tau &::= msg \mid fresh \mid pub \mid nat \\
t &::= x \mid c \mid \langle t,t\rangle \mid f(t) \mid g(t,t) \\
F &::= k(t_1,\ldots,t_n) \\
r &::= [F^*] \;--[F^*]\!\!\to [F^*].
\end{aligned}
\]

补充 fact kind、ordinary/persistent、`Fr/In/Out` 固定形状、binder、rule lifecycle
以及 required-action contract。明确 lemma 任意文本、raw term 和 raw `.spthy` 不在
trusted generation surface 内。

### 3.2 部分状态

定义：

\[
S=(D,R_s,R_c,\Gamma,\mathcal O,C,H),
\]

其中 `D` 是声明表，`R_s` 是当前 draft，`R_c` 是 committed/sealed rules，
`Γ` 是 binder/sort 环境，`O` 是开放义务，`C` 是外部协议契约，`H` 是哈希链证据。

### 3.3 动作语言

\[
a\in\mathcal A=
\{DeclareFact,OpenRule,DeclareVariable,AddPremise,AddAction,
AddConclusion,SealRule,Finish\}.
\]

`RequireAction` 是 host-only action，不属于模型动作域。

### 3.4 在线检查接口

论文的核心接口定义为：

\[
Check(S,a)\rightarrow(D,S',C',O,E),
\]

其中：

- `D` 为 `ACCEPT | PROPOSAL_REJECTED | BRANCH_REJECTED | FINISH_READY`；
- `S'` 是接受后的新状态；拒绝提案时要求 `S'=S`；
- `C'` 是下一轮状态相关 closed schema；
- `O` 是开放义务；
- `E` 是诊断或 Lean 可验证的稳定证书。

### 3.5 三种失败必须区分

- **暂时缺失：** draft 中变量尚未补 binder，可通过未来动作修复；
- **非法提案：** 当前 action 与 schema/状态不相容，状态不变但可重试；
- **稳定错误：** 已封存内容在所有扩展中保留，因此任何完成都无法满足目标。

### 3.6 静态可补全与有限目标

\[
StaticViable(S)\triangleq \exists T.\ Extends(S,T)\land StaticGood(T).
\]

对附加有限目标 `goal`：

\[
ViableFor(goal,S)\triangleq
\exists T.\ Extends(S,T)\land StaticGood(T)\land goal(T).
\]

这里不声称判定任意、无界 Tamarin theory 的完整可补全性。

---

## 4. Online Semantic Constraint Generation

### 4.1 动态 closed schema

每轮根据状态删除不允许的 operation，把可用 fact、binder、sort 和目标对象收窄为
枚举，并显式提供推荐的下一操作。推荐只影响模型选择，不绕过 schema、状态转移
或 Lean 判定。

### 4.2 原子状态转移

描述每个 action 的前置条件、状态更新和诊断。建议用 Table 1 汇总：

| Action | 主要前置条件 | 状态变化 | Lean checkpoint |
|---|---|---|---|
| `DeclareFact` | 名称、arity、kind 合法且一致 | 扩展声明表 | 否 |
| `OpenRule` | 无其他开放 draft | 创建 draft | 否 |
| `DeclareVariable` | rule 开放、sort 合法 | 扩展局部 binder | 否 |
| `AddPremise/Action/Conclusion` | occurrence 与签名/位置一致 | 扩展 draft | 否 |
| `SealRule` | 局部不变量成立 | draft 变 immutable rule | 是 |
| `Finish` | 全局静态条件与 contract 成立 | 产生完整 theory | 是 |

### 4.3 九类稳定证书

按“为什么未来动作无法修复”组织，而不是只罗列错误代码：

1. 同名 fact arity 冲突；
2. 同名 fact persistence 冲突；
3. occurrence 参数数量不匹配；
4. 特殊 fact 位于非法 rule position；
5. action fact 不是 ordinary linear fact；
6. sealed rule 中变量未绑定；
7. fresh 变量没有同规则 `Fr` 来源；
8. action/conclusion 变量没有 premise provider；
9. `Fr/In/Out` 形状不合法。

强调“线性 premise 暂无 producer”只阻塞 Finish，不触发 branch rejection，因为未来
规则仍可产生该 fact。这是 proof-driven design 的代表性案例。

### 4.4 协议契约

自然语言请求不能由 LLM 自己解释并自行宣布满足。宿主先注册有限 required-action
contract；模型不能调用 `RequireAction`，`Finish` 只有在 contract witness 存在时
才可见。讨论 contract-relative safety，不宣称自然语言完整等价。

### 4.5 Canonical rendering 与外部验证

只有完成的 typed state 才能由 backend-owned renderer 生成 `.spthy`。最终证据绑定：

- state digest；
- contract digest；
- rendered source digest；
- Lean verdict；
- Tamarin version、退出状态和输出 digest。

真实 Tamarin syntax/wellformedness 和安全 lemma 证明应作为外部 verifier 结果单独
报告，不能与 Lean 的结构定理混为一谈。

---

## 5. Formalization and Metatheory

### 5.1 信任基与机械化范围

列出 Lean 版本、模块、构建命令、定理数量、公理审计和代码 hash。当前工件记录为
126 个 theorem、126 个 `#print axioms`、0 个 `sorry/admit/项目 axiom`；投稿前必须
在冻结 artifact 上重新生成数字。

### 5.2 定理 1：原子提交保持不变量

\[
PartialInvariant(S)\land CommitAllowed(S,r)
\Rightarrow PartialInvariant(commitRule(S,r)).
\]

对应 Lean：`commitRuleChecked_preserves_invariant`、
`directBoundaryStep_preserves`、`direct_boundary_runs_preserve`。

### 5.3 定理 2：稳定证书健全性

\[
verifyStableErrorCert(S,e)=true
\Rightarrow \forall T.\ Extends(S,T)\Rightarrow\neg StaticGood(T).
\]

对应 Lean：`verifyStableErrorCert_iff`、`stable_error_certificate_sound`、
`rejection_sound`。

### 5.4 定理 3：相对于声明目标的 prefix tolerance

\[
ViableFor(goal,S)\Rightarrow\neg Rejects(S).
\]

对应 Lean：`no_false_rejection_prefix_tolerance`、`no_false_rejection_for_goal`。
准确措辞应为“已验证稳定拒绝不会剪掉存在静态良构目标扩展的状态”，不是“搜索
一定找到所有完成”。模型概率、调用预算和有限 beam 仍可能错过合法路径。

### 5.5 定理 4：可执行 Finish 健全与完备

\[
finishChecked(S)=some(T)\Rightarrow StaticGood(T),
\]

以及：

\[
ReadyToFinish(S)\Rightarrow\exists T.\ finishChecked(S)=some(T).
\]

对应 Lean：`readyToFinishB_iff`、`finishChecked_sound`、
`finishChecked_complete`、`direct_generated_finish_sound`。

### 5.6 定理 5：有限协议契约与最终接受

\[
finalAcceptB(S,C,E)=true
\Rightarrow StaticGood(T)\land ContractCovered(T,C)\land Verified_E(T).
\]

对应 Lean：`contractCoveredB_iff`、`finalAcceptB_sound`。必须列出
`BoundVerifier.sound` 是具体 Tamarin adapter 的外部前提。

### 5.7 推论：搜索不削弱安全性

任何 beam/backtracking 排序只要不能绕过同一 transition relation，则所有返回完成
都继承 Finish safety。对应 `direct_boundary_beam_inherits_safety`。该结论不证明
有限 beam 完备或成功率单调。

### 5.8 未闭合的证明义务

必须在正文的 Threats/Limitations 和 artifact README 中同时出现：

1. Python direct AST/状态与 Lean `PartialTheory` 的完整 refinement；
2. renderer 对声明 fragment 的 conformance 或 parser/render round-trip；
3. 具体 Tamarin 进程结果到 `BoundVerifier.sound` 的证据解释；
4. constructability、producer/consumer、lemma guardedness 的更完整证书族；
5. 若重新采用 trace-preserving 标题，则需实际 forward/reverse observable simulation。

---

## 6. Implementation

### 6.1 语义内核

介绍 typed terms、facts、rules、partial state、action transition、stable certificate、
obligation engine 和 canonical renderer。给出代码量、语言组成和依赖规模，数字在
artifact freeze 后自动统计。

### 6.2 双层检查

- Python 层负责低延迟 schema 和重复的快速语义判定；
- Lean 层只在 `SealRule`、稳定 branch rejection 和 `Finish` 等影响论文安全结论的
  边界执行；
- Tamarin 层负责其自身 syntax/wellformedness、可执行性和安全性质证明。

### 6.3 LLM 生成循环

每轮保存 request、完整状态摘要、动态 schema、模型响应、token usage、诊断、前后
状态 hash 和 Lean/Tamarin evidence。说明闭源 API 不提供 logits，因此本系统属于
action-level/typed-hole constrained generation，而非 token-level logits masking。

### 6.4 服务与界面

异步 workflow 提供创建、轮询、取消、持久化和恢复；界面显示 action trace、开放
约束、拒绝原因、Lean 检查次数、token/call 成本和 canonical output。

### 6.5 可信计算基

建议用 Table 2：

| 组件 | 是否可信 | 失败影响 | 缓解方式 |
|---|---:|---|---|
| Lean kernel | 是 | 定理错误 | 小型 kernel、公理审计 |
| Lean formal model | 是 | 模型与预期不符 | 明确 fragment、测试见证 |
| Python↔Lean projection | 当前是 | refinement 漂移 | 封闭投影、差分测试；待证明 |
| Canonical renderer | 当前是 | 输出语义改变 | 无 raw escape、conformance corpus |
| Tamarin executable | 外部可信 | verifier 结论错误 | 版本/hash/output 绑定 |
| LLM/DeepSeek | 否 | 提案质量下降 | 不能绕过 schema 与检查器 |
| Web UI/API | 否 | 展示或调度错误 | 最终证据以内容 hash 为准 |

---

## 7. Evaluation

### 7.1 研究问题

- **RQ1 Effectiveness：** 在线语义约束能否在等预算下提高 strict completion rate？
- **RQ2 Prefix behavior：** 它能否尽早拒绝死前缀，同时不误剪 gold continuation？
- **RQ3 Proof boundary：** Lean 检查带来多少时间开销，是否改变端到端成本收益？
- **RQ4 Robustness：** 效果能否迁移到未见协议族、不同请求复杂度和不同 LLM？
- **RQ5 Ablation：** dynamic schema、稳定证书、host contract、Lean boundary 和重试反馈
  各自贡献多大？
- **RQ6 Security outcome：** 结构/静态成功能否进一步转化为 Tamarin executability、
  非空洞性质和安全目标证明成功？

### 7.2 数据集设计

任务至少覆盖：密钥交换、challenge-response、对称认证、公钥认证、签名协议、
stateful/多阶段协议和带 compromise exception 的协议。按协议族而非 prompt 随机切分：

- development split：只用于调试 prompt/schema；
- confirmatory split：冻结后一次性运行；
- OOD split：未见协议族或更复杂 rule/action 数；
- adversarial prefix suite：九类稳定错误及相近可修复对照；
- gold-prefix suite：由人工/公开正确模型线性化得到每一步合法 continuation。

每个任务需冻结自然语言需求、host contract、允许 fragment、seed、模型版本、预算、
gold/reference 和数据来源许可。

### 7.3 对照组

在同一模型和预算下比较：

1. **Raw text：** 直接生成 `.spthy`；
2. **Static schema：** 只保证固定 JSON/AST 结构；
3. **Post-hoc semantics：** 完整候选后运行同一静态检查；
4. **Online-local：** 动态 semantic actions，但不调用 Lean 边界；
5. **Online-proof-backed：** 完整系统；
6. **Online-proof-backed + bounded retry/search：** 使用拒绝诊断继续生成。

不能让不同组使用不同模型、额外调用或更大的 Tamarin 预算。Lean 调用应计入总时间，
但与付费 LLM token 和 Tamarin calls 分项报告。

### 7.4 主要指标

预注册一个分层 strict-success 漏斗：

1. schema/parse valid；
2. fragment static valid；
3. canonical rendering 成功；
4. Tamarin syntax/wellformedness 成功；
5. positive/honest trace executability；
6. host contract coverage；
7. non-vacuous property；
8. 声明的 security lemma 证明成功。

主要终点建议为：

\[
StrictSuccess = StaticGood \land ContractCovered \land
TamarinAccepted \land PositiveTrace \land SecurityGoals.
\]

辅助指标：proposal rejection、branch rejection、第一次错误发现深度、repair rounds、
model calls、prompt/completion/cached tokens、Lean calls、Tamarin calls、wall time、成本、
candidate diversity 和 state replay determinism。

### 7.5 Prefix 正确性指标

- **Gold-prefix false rejection rate：** 有已知合法 continuation 的前缀被稳定拒绝比例；
- **Gold next-action coverage：** 动态 schema 是否保留至少一个 gold next action；
- **Dead-prefix detection recall/precision：** 对构造的不可修复状态能否正确稳定拒绝；
- **Repairable-control accuracy：** 对未 sealed binder/producer 缺失等可修复状态不误剪。

理论定理不能替代这些 implementation-level differential tests，因为 Python refinement
尚未机械化。

### 7.6 统计方法

- 使用相同 task/seed 的 paired comparison；
- 二元 strict success 报告 paired bootstrap 置信区间和 McNemar 检验；
- token、调用和时间报告中位数、IQR 与 paired effect size；
- 多协议族使用分层/混合效应模型，task 和 protocol family 作为随机效应；
- 预先声明 development runs 不进入 confirmatory 统计；
- 报告 success-cost Pareto frontier，而不只报告最佳成功率。

### 7.7 必需结果表

**Table 3：主结果**

| Method | Static valid | Tamarin accepted | Positive trace | Security proved | Strict success | Calls | Tokens | Time |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Raw text | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |
| Static schema | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |
| Post-hoc | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |
| Online-local | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |
| Online-proof-backed | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |

**Table 4：Prefix benchmark**

| Method | Gold next-action coverage | False stable rejection | Dead-prefix recall | Detection depth |
|---|---:|---:|---:|---:|
| Static schema | TBD | TBD | TBD | TBD |
| Post-hoc | TBD | TBD | TBD | TBD |
| Online-local | TBD | TBD | TBD | TBD |
| Online-proof-backed | TBD | TBD | TBD | TBD |

**Table 5：消融**

| Variant | Strict success | Rejected proposals | Model calls | Lean time | Total cost |
|---|---:|---:|---:|---:|---:|
| Full | TBD | TBD | TBD | TBD | TBD |
| - dynamic schema | TBD | TBD | TBD | TBD | TBD |
| - diagnostic feedback | TBD | TBD | TBD | TBD | TBD |
| - host contract | TBD | TBD | TBD | TBD | TBD |
| - stable branch pruning | TBD | TBD | TBD | TBD | TBD |
| - Lean boundary | TBD | TBD | TBD | TBD | TBD |

### 7.8 当前开发性证据

以下内容可以放在 implementation validation 或 artifact sanity check，不能替代主实验：

| 项目 | 当前结果 | 论文中允许的表述 |
|---|---:|---|
| Lean build / axiom audit | 通过，0 placeholder/custom axiom | 机械化工件可构建 |
| 九类证书 Python↔Lean | 同判 | 边界实现通过差分测试 |
| Direct generator focused tests | 通过 | 实现回归通过 |
| API/UI | 异步闭环、构建和交互通过 | 工具可运行 |
| 真实 DeepSeek 最小任务 | 5 calls，0 reject，2 Lean checks | 最小闭环存在性见证 |
| 复杂协议生成效果 | 未评估 | 不得声称可靠提升 |

---

## 8. Results 写作顺序

结果出来后按下面顺序写，避免只展示总体成功率：

1. **端到端漏斗：** 各方法在哪一层失败；
2. **等预算 strict success：** 回答 RQ1；
3. **prefix benchmark：** 回答无误剪与早发现；
4. **开销分解：** LLM、Python、Lean、Tamarin 各占多少；
5. **消融：** 证明提升来自语义在线化，而非仅来自更多调用或更长 prompt；
6. **跨协议族/OOD：** 讨论泛化；
7. **失败案例：** 至少分析模型循环选择声明分支、contract 解释错误、超出 fragment、
   Tamarin 安全证明失败四类情况。

每个 RQ 小节以一句直接答案结尾，并同时报告 effect size、置信区间和代价。

---

## 9. Related Work

正式投稿前使用一手论文和官方工具文档重新检索，当前只保留主题槽位：

1. **Grammar- and schema-constrained decoding：** 区分语法闭包与状态相关语义约束；
2. **Neural program synthesis with type/semantic guidance：** 比较 typed holes、partial
   programs、proof-guided synthesis 和 verifier feedback；
3. **LLM generation of formal specifications/proofs：** 讨论 Lean/Coq/Isabelle 与协议
   模型生成，但避免把 proof generation 与 specification faithfulness 混同；
4. **Security-protocol verification and Tamarin tooling：** 说明 Tamarin 的 symbolic trace
   semantics、wellformedness 和 security proof 角色；
5. **Incremental and proof-carrying validation：** 对比 certified checker、proof-producing
   diagnostics、incremental type checking；
6. **Verifier-guided search and repair：** 说明搜索提升发现概率但不自动提供 safety；
7. **Formal refinement and verified compilation：** 用于定位尚未完成的 Python/renderer
   refinement 与 trace preservation。

Related Work 的差异句应保持克制：本文的新组合是“模型不可绕过的动作级生成面 +
状态相关 closed schema + 对稳定拒绝/Finish 的 Lean 可执行边界 + Tamarin 特定 fragment”，
是否为首次必须由最终系统文献检索确认。

---

## 10. Threats to Validity and Limitations

### 10.1 Construct validity

`StaticGood` 不等于协议安全；contract coverage 不等于自然语言需求完整；Tamarin
证明也可能因 action 不可达而空洞。必须保留 positive trace 和 non-vacuity 指标。

### 10.2 Internal validity

不同方法必须使用相同模型、prompt 信息上限、调用/token/time/Tamarin 预算；开发
prompt 不能在 confirmatory tasks 上继续调参。

### 10.3 External validity

direct fragment 不覆盖任意 Tamarin lemma、equational theory、multiset rewriting
技巧和任意 raw syntax。DeepSeek 单模型结果不能直接外推到所有 LLM。

### 10.4 Formal assurance boundary

Lean 证明的是形式模型；Python projection、renderer 和具体 Tamarin adapter 尚未完整
refine。测试和哈希绑定降低风险，但不能写成端到端全栈证明。

### 10.5 Search completeness

动态 schema 保留合法操作不代表有限预算的 LLM 一定选择它；beam/backtracking 也不
完备。安全性与找到解的能力必须分别报告。

### 10.6 Economic validity

动态 schema 会增加 prompt token；Lean 会增加检查时间。必须报告总成本，而不能只
报告减少了多少错误候选。

---

## 11. Conclusion

结论只重申三个层次：

1. 结构化在线动作把语义错误发现前移到生成过程；
2. Lean 机械化明确了哪些错误可稳定剪枝，以及何时可以安全 Finish；
3. Tamarin 与有限协议契约仍是独立的外部语义/安全边界。

如果主实验显示 strict success 显著提升，可加“同时改善等预算生成效果”；若只减少
无效提案或成本，则只主张搜索效率改善，不能扩大为复杂协议合成能力提升。

---

## 12. Claim--Evidence Matrix

| ID | 候选论文主张 | 当前证据 | 状态 | 投稿前要求 |
|---|---|---|---|---|
| C1 | 系统实现真实 LLM 逐动作在线生成 | DeepSeek 最小闭环、API/UI、持久化 | 已支持（最小 fragment） | 冻结可复现实验 |
| C2 | 已检查动作序列保持部分状态不变量 | Lean preservation 定理 | 已机械化 | 绑定 artifact hash |
| C3 | 稳定拒绝不剪掉静态可补全目标 | Lean certificate/prefix 定理 | 抽象模型已支持 | Python refinement 或强差分语料 |
| C4 | Finish 输出满足 fragment 的 `StaticGood` | Lean `finishChecked_sound` | 已机械化 | 明确 fragment |
| C5 | 模型不能弱化 host-owned contract | schema 隐藏 + 本地拒绝 + Lean coverage | 已支持 | 增加攻击测试 |
| C6 | 最终接受意味着 Tamarin 安全目标成立 | 条件 `finalAcceptB_sound` | 条件支持 | 具体 `BoundVerifier.sound` 适配 |
| C7 | 在线方法提高复杂协议 strict success | 仅最小单例 | 未支持 | held-out 等预算实验 |
| C8 | 在线方法降低总体成本 | 尚无总体对照 | 未支持 | token/call/time/cost 统计 |
| C9 | 实际输出与抽象语义 trace-preserving | 只有条件 simulation theorem | 未支持 | 实际双向 simulation/refinement |
| C10 | 方法适用于任意 Tamarin | fragment 明确有限 | 不应主张 | 保持边界或显著扩展 fragment |

---

## 13. 建议图表与附录

### 正文图

- Figure 1：端到端在线动作闭环与三个验证边界；
- Figure 2：`Draft -> Sealed -> Finished` 状态机及 proposal/branch rejection；
- Figure 3：动态 schema 随部分状态收窄的示例；
- Figure 4：strict-success 漏斗；
- Figure 5：success-cost Pareto frontier。

### 正文表

- Table 1：动作、前置条件、更新和 Lean checkpoint；
- Table 2：可信计算基；
- Table 3：等预算主结果；
- Table 4：prefix benchmark；
- Table 5：消融；
- Table 6：不同协议族/OOD 结果。

### 附录

- Appendix A：fragment 完整语法与静态判断；
- Appendix B：九类证书的定义和证明映射；
- Appendix C：主要定理完整陈述及 Lean 文件/行号；
- Appendix D：prompt、动态 schema 和模型响应样例；
- Appendix E：benchmark 构建与数据治理；
- Appendix F：每任务完整结果及失败分类；
- Appendix G：artifact 安装、Lean/Tamarin 版本和一键复现；
- Appendix H：安全与隐私说明，API key 不进入 artifact。

---

## 14. 写作与开发优先级

### P0：决定论文是否成立

1. 建立 gold-prefix benchmark，并测量 Python 实现的 false stable rejection；
2. 建立等预算 raw/schema/post-hoc/online 对照；
3. 使用真实 Tamarin 跑 canonical outputs，并区分 syntax、executability、lemma proof；
4. 冻结 confirmatory split、预算、模型版本、prompt 和统计方案；
5. 完成至少两个复杂度层次、多个协议族的真实 LLM 运行。

### P1：提高到强 TACAS/CAV 版本

1. Python projection 到 Lean state 的 refinement；
2. renderer conformance corpus 或受限 parser/render theorem；
3. 具体 `BoundVerifier` 证据解释；
4. producer/consumer 与 constructability 证书扩展；
5. 第二个模型或生成后端验证方法不依赖 DeepSeek 特性。

### P2：可选增强

1. bounded beam/backtracking 与 semantic action kernel 集成；
2. 更丰富 Tamarin term/equational theory fragment；
3. 若完成实际双向 simulation，再恢复 trace-preserving 标题与相关主张；
4. 用户研究或错误诊断可理解性实验。

### 最小可投稿闭环

```text
明确 fragment 与 theorem
→ 冻结 benchmark/预算
→ 等预算基线与完整系统运行
→ gold-prefix 与 dead-prefix 评估
→ 真实 Tamarin 结果
→ 统计与消融
→ claim-evidence 审计
→ artifact freeze
→ 完成正文
```
