# 论文 B：面向协议规格的在线语义约束生成

> 2026-08-24 工程链接：Paper B 的生产生成/修复 workflow 已在 audit 阶段接入
> Paper A 原生 fail-closed certification。三条件实验固定并重放同一初始候选，
> Sylph-TR 保存调用、预算和 Tamarin 证据，Paper A 重新计算 strict success，
> 不信任生成器自身 verdict。首轮六族单模型预确认运行的 6/6 初始化候选均在
> requirement-analysis/Typed DSL 阶段失败，因此只构成 Stage-0 attrition 和
> 端到端接线证据，不能用于声称语义反馈有效或无效。详见
> `docs/research/paper-a-main-experiment-integration.md`。

## 1. 论文定位

候选题目：

> **Trace-Preserving Semantic Constrained Generation for Security-Protocol Specifications**

程序语言版本：

> **Typed Prefix Semantics for Generating Verifiable Protocol Programs**

首选投稿方向：

- 在线语义系统、形式定义和验证工具完整：TACAS；
- 算法与证明很强、具备更广泛验证价值：CAV；
- 主要是工程增益和生成评测：ASE；
- 有通用 partial-program calculus、机械化元理论和跨 DSL 结果：PLDI；
- 只有形成持久且广泛的 PL 理论贡献才考虑 POPL。

## 2. 核心问题

JSON grammar/schema 只保证结构合法；post-hoc validator 要等完整候选生成后才能拒绝错误。安全协议生成需要在生成过程中维护变量、类型、角色知识、线性状态、访问权限、密码学构造、开放义务和观察历史。

论文的核心不能是“beam search + validator”，而应是：

> 为部分协议程序定义静态与操作语义，构造 sound、并在明确有限边界内 prefix-tolerant 的增量约束器，使生成器只选择语义允许的 typed actions。

## 3. 理论设想

定义 AST action language：

\[
a\in\mathcal U=
\{DeclareRole,DeclareState,OpenTransition,BindFresh,
ConsumeState,ConstructTerm,EmitAction,CloseTransition,Finish,\ldots\}.
\]

增量状态：

\[
\Sigma=(\Gamma,K,\Delta,\rho,\mathcal O,H),
\]

其中：

- \(\Gamma\)：局部 binder、变量和类型；
- \(K\)：各角色当前可构造知识；
- \(\Delta\)：线性、persistent、terminal state；
- \(\rho\)：state owner 与 access capability；
- \(\mathcal O\)：尚未满足的声明、witness 和 property obligations；
- \(H\)：partial AST 与 observable history。

状态转移：

\[
\Sigma' = \delta(\Sigma,a).
\]

前缀可补全：

\[
Viable(p)\triangleq\exists q.\ WF(pq).
\]

精确下一动作：

\[
Next^*(p)=\{a\mid Viable(pa)\}.
\]

工程实现可以使用近似，但必须分别讨论：

- safety：成功 `Finish` 的输出一定通过声明的静态语义；
- prefix tolerance：仍可合法完成的前缀不会因错误的全局规则全部消失；
- search incompleteness：finite beam、模型概率和预算可能找不到保留的合法路径。

最低定理套件：

1. α-renaming invariance；
2. action preservation 和明确的 stuck diagnosis；
3. `Finish` soundness；
4. batch validator 与 incremental validator 一致性；
5. 有界 fragment 上的 prefix tolerance；
6. typed-hole safe pruning；
7. DSL→Tamarin observable trace preservation，至少覆盖论文声明 fragment。

## 4. Protocol DSL 的必要语义

- 不同 transition/rule 中变量属于局部作用域；状态衔接比较字段位置、类型和显式 mapping，不比较变量名。
- actionless internal transition 解释为 \(\tau\)，不要求虚构 action。
- 至少一个 canonical exists-trace witness 完整覆盖 honest trace 的 observable actions；其他 focused witness 可为有序子序列。
- state 默认只有 owner 可访问，只有显式 `access_roles` 才允许其他角色。
- 非 persistent state 无 consumer 时，`terminal=true` 才合法；terminal 后再消费要报矛盾或使用清晰定义。
- 未声明变量、作用域、arity、类型、密码学 operand、不安全 receive destructor 和未声明引用仍是硬错误。

## 5. 研究问题

- RQ1：online semantic constraints 是否优于 JSON/schema 和 post-hoc validation？
- RQ2：对 gold prefixes 的错误剪枝率是多少？
- RQ3：同模型、token、调用和 Tamarin 预算下，strict success 是否提升？
- RQ4：减少多少 invalid tokens、repair rounds、Tamarin calls 和 wall time？
- RQ5：能否迁移到未见协议族、不同模型和不同生成后端？
- RQ6：生成时保证的性质经过 compiler 后是否保持到 Tamarin fragment？

## 6. 实现入口与架构

重点审计：

- `src/sylph_tr/generation/online_state.py`
- `src/sylph_tr/generation/online_actions.py`
- `src/sylph_tr/generation/protocol_dsl.py`
- `src/sylph_tr/generation/json_schema.py`
- `src/sylph_tr/generation/deterministic_codegen.py`
- `src/sylph_tr/generation/test_time_search.py`
- `src/sylph_tr/generation/verifier_search.py`
- `tests/test_online_generation.py`
- `tests/test_protocol_dsl.py`
- `tests/test_deterministic_codegen.py`
- `tests/test_test_time_search.py`

推荐三层结构：

1. **语义核心**：与 JSON、tokenizer、LLM SDK 无关的 partial AST、`step`、`allowed_next`、`can_finish`；
2. **生成适配器**：closed API 使用 typed-hole/enum/schema calls，open model 使用 production/token mask；
3. **搜索层**：beam、backtracking 和 CEGIS 只消费核心提供的动作与诊断，不复制验证规则。

必须把 batch 与 incremental checks 建成 single source of truth，避免两套规则漂移。

## 7. 实验方案

对照组：

1. unconstrained text/JSON；
2. JSON grammar/schema；
3. batch Typed DSL validation；
4. syntax + local type constraints；
5. full online semantic actions；
6. online semantics + beam/backtracking；
7. online semantics + bounded repair。

公平预算：相同模型、任务、协议族切分、最大 token、LLM calls、Tamarin calls 和 wall-clock cap；使用 paired tasks/seeds；搜索方法报告 success-cost Pareto frontier。

指标：

- JSON/schema validity；
- DSL static validity；
- compilability；
- honest-trace executability；
- Tamarin success；
- contract-relative strict success；
- gold-prefix false pruning；
- dead-prefix detection；
- token/call/Tamarin/time cost；
- candidate diversity。

关键反例：

- 一致 α-renaming 不改变 allowed-action class；
- `St(Na)`→`St(Nb)` 合法衔接不误剪；
- 字段位置或类型变化仍拒绝；
- actionless \(\tau\) 可继续；
- focused witness 子序列可继续，逆序不可继续；
- authorized shared state 可继续，unauthorized access 拒绝；
- terminal state 可结束，普通悬空线性 state 不可结束；
- 可由未来声明满足的 obligation 不应过早判死；
- 已完成的非法 destructor 不得用“未来可能修复”掩盖。

## 8. 可发表门槛与风险

TACAS/ASE 最低版本需要：真实接入生产生成路径的 typed-action decoder、batch/online 一致性、gold-prefix false-rejection 实验和等预算 strict-success 评估。

CAV/PLDI 增强版需要：独立于 JSON 表面的 calculus、非平凡 preservation/prefix-tolerance 定理、compiler trace theorem，最好有机械化 proof artifact 和第二 DSL/任务验证。

闭源 API 没有 logits 时只能称 typed-hole constrained generation；finite beam 永远不能称完备；如果 validity 提升但 strict success 不提升，论文只能主张减少无效搜索和成本。

## 9. 可直接交给 Codex 的主提示词

```text
你正在 D:\sylph-tr 仓库中负责论文 B：面向安全协议规格的在线语义约束生成。

目标：把当前 post-hoc Protocol DSL validator 重构为可复用的增量静态语义核心。模型通过 typed AST actions 构造协议；后端维护变量环境、角色知识、线性状态、访问权限、密码学构造、开放义务和观察历史，并给出 allowed_next_actions。对明确 fragment 证明成功 Finish 的候选 well formed，并尽量避免误删仍有合法完成的前缀。

先读：
- docs/research/semantic-constrained-generation-proof-report.md
- docs/variable-origin-and-state-lifecycle.md
- docs/unified-generation-pipeline.md
- src/sylph_tr/generation/online_state.py
- src/sylph_tr/generation/online_actions.py
- src/sylph_tr/generation/protocol_dsl.py
- src/sylph_tr/generation/json_schema.py
- src/sylph_tr/generation/deterministic_codegen.py
- src/sylph_tr/generation/test_time_search.py
- 相关 tests

强制约束：
1. 检查 online actions 是否真正进入模型生成路径；原型 builder 不能冒充 production decoder。
2. JSON schema、beam、RAG、repair 和 verifier feedback 本身不是理论创新。
3. 不得过滤 violation、吞掉 failure 或削弱变量作用域、类型和密码学检查。
4. 跨规则局部变量按 alpha-equivalence、字段位置和类型处理，不比较名字。
5. 正确保留 actionless tau、focused witness、access_roles 和 terminal state。
6. closed API 只能实现 typed-hole 时明确标注；只有真实 logits mask 才称 token-level decoder。
7. finite beam 和预算不完备，不声称找到所有合法协议。
8. 保留用户未相关改动；搜索优先 rg，编辑使用 apply_patch。

工作包：
A. 定义独立于 JSON 的 Protocol AST、partial AST、typed holes、actions 和 Sigma=(Gamma,K,Delta,rho,O,H)。
B. 将 batch validator 核心提取为纯 transition/check，建立 batch/incremental single source of truth。
C. 实现 step、allowed_next_actions、diagnose_stuck、can_finish、finish；诊断包含 code、path、actual、expected、semantic impact。
D. 维护作用域、类型、constructability、state capability、线性资源、action signature、witness 和 terminal invariants。
E. 为 open obligations 设计 prefix-tolerant 规则：只有不可逆破坏语义时硬剪枝。
F. 接入一个真实 typed-hole closed-API backend；若接口允许，再实现 production/token automaton。
G. 让 beam/backtracking/CEGIS 只使用 allowed actions，并记录可重放剪枝证据。
H. 证明 alpha-invariance、action preservation、Finish soundness、batch/incremental consistency、bounded prefix tolerance 和 typed-hole pruning safety。
I. 为 DSL->Tamarin 核心 fragment建立 forward simulation、reverse provenance 和 observable trace preservation。
J. 完成等预算生成实验和 gold-prefix false-pruning benchmark。

必要测试：
- property-based alpha-renaming；
- incremental 与 batch differential；
- 每个 gold prefix 至少保留一条 gold continuation；
- 字段位置/类型、crypto operand、unsafe destructor、重复线性消费立即拒绝；
- 局部变量改名、tau、focused witness、shared access、terminal lifecycle；
- 核心 fragment DSL/Tamarin trace 检查；
- 相同 tasks/seeds/budgets 的 unconstrained/schema/post-hoc/online/search 对照。

验收：
- 语义核心不依赖 LLM SDK 和 JSON serializer；
- 至少一个真实生成后端逐步调用 allowed actions；
- 所有成功 Finish 候选通过 batch validator；
- gold prefixes 不被旧式变量名等规则误剪；
- 硬错误不能被未来补全掩盖；
- 分层报告 validity、strict success、false pruning 和成本；
- 定理与明确代码 fragment/version/hash 绑定；
- 输出 implementation map、proof obligations、实验 artifact、claim-evidence matrix 和剩余边界。

执行顺序：先做只读审计与 gap map；确定最小 fragment；实现 single-source semantic core；接入真实生成后端；逐项测试；最后运行完整测试。不要在缺乏实验时宣称生成能力已经提升。
```

## 10. 通用研究纪律

- 时效性文献、novelty 和会议 scope 使用一手来源核实；禁止虚构引用。
- 测试通过不是证明；有限 fragment 定理不能外推到完整 DSL。
- 保存 prompt、model/version、seed、budget、raw candidate、pruning trace、environment 和 hash。
- development、confirmatory 和 OOD 结果严格分开。
- 每项 claim 建立 `Claim / Assumptions / Evidence / Artifact / Status / Limitations` 矩阵。
