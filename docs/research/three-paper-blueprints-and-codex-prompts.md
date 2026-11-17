# Sylph-TR 三篇论文的研究设想与 Codex 主提示词

> 用途：把 Sylph-TR 拆成三个彼此独立、可以分别投稿的研究任务，并为每个任务提供一段可直接交给 Codex 执行的主提示词。  
> 原则：三篇共享工程基础，但不能重复计算同一项核心贡献；所有结论必须区分“已实现”“测试支持”“条件定理”“待证明”和“待实验”。

## 0. 总体拆分

| 论文 | 一句话问题 | 独占核心贡献 | 首选社区 |
|---|---|---|---|
| A：相关语义漂移 | 为什么模型和性质都生成错了，却仍能通过内部检查和 Tamarin？ | 相关漂移 fault model、内生 gate 不可区分边界、候选独立契约证书 | ASE/ICSE；理论加强后 CAV/TACAS |
| B：在线语义约束生成 | 如何在生成过程中只保留语义上仍可完成的协议前缀？ | typed partial AST、增量静态语义、prefix viability、sound pruning | TACAS/CAV；通用化后 PLDI/POPL |
| C：模型到实现 refinement | 如何把已验证模型的安全结论有条件地传递到可运行实现？ | 可追踪 refinement chain、模型—I/O—实现观察对应、proof-carrying artifact | CAV/TACAS/CSF；真实系统充分时 USENIX Security/CCS/NDSS |

三篇论文之间的边界：

- A 研究“最终候选是否忠实于独立需求”，不把在线解码算法作为核心贡献。
- B 研究“生成前缀的静态语义与搜索”，不声称解决任意自然语言需求充分性。
- C 研究“形式模型到具体实现的 refinement”，不把 Tamarin proof 直接等同于实现安全。
- A 可以把 B 当作一种 intervention；B 可以把 A 的 strict adequacy 当作一个评测指标；C 可以消费 A/B 产生的模型，但三者的主定理和主要实验必须不同。

---

# 论文 A：相关模型—性质漂移与候选独立认证

## A.1 暂定题目

工程/实证版本：

> **When Verified Is Wrong: Detecting Correlated Semantic Drift in LLM-Generated Security-Protocol Specifications**

形式方法版本：

> **Candidate-Independent Certification of Correlated Model–Property Drift in Generated Protocol Specifications**

## A.2 中心论点

LLM 同时生成协议模型 \(M\) 和安全性质 \(\Phi\) 时，可能对同一需求元素产生匹配的相关错误。由于模型和性质仍然自洽，类型检查、接口检查甚至 \(M\models\Phi\) 都可能通过。只观察候选内部信息的 gate 无法区分某些需求正确和需求错误的候选，因此必须引入不依赖候选生成过程的需求契约 \(C_R\)。

论文不是泛泛证明“规格也可能错”，而是研究以下窄问题：

1. 模型和性质由同一生成流程联合产生；
2. 两侧出现相关、匹配的语义漂移；
3. 漂移保持内部接口甚至 verifier result；
4. 独立需求契约能够检测声明范围内的漂移。

## A.3 形式对象与预期理论结果

定义候选 artifact：

\[
A=(M,\Phi).
\]

定义需求无关的内生观察：

\[
E(A)=(Schema(A),Types(A),Interface(A),Verify(A)).
\]

若 gate 只能写成 \(G(A)=g(E(A))\)，并且存在 \(A_1,A_2\) 满足：

\[
E(A_1)=E(A_2),\qquad
Adeq_R(A_1)\ne Adeq_R(A_2),
\]

则该 gate 无法同时正确分类二者。这个结论必须限定在明确给出的观察抽象 \(E\) 上，不能写成“所有 internal gate 都无法检测所有 drift”。

联合变异定义为：

\[
\mu=(\mu_M,\mu_\Phi).
\]

重点刻画以下变异族：

- model-only；
- property-only；
- joint；
- interface-preserving；
- verifier-preserving；
- requirement-breaking；
- compromise-boundary weakening；
- authentication-strength weakening；
- payload/session/identity binding erasure。

候选独立契约建议定义为：

\[
C_R=(T^+,T^-,B,X),
\]

其中 \(T^+\) 是 required traces，\(T^-\) 是 forbidden traces，\(B\) 是必要绑定，\(X\) 是 compromise exceptions。证书只对声明的有限义务和变异族相对健全，不宣称理解任意自然语言。

最低理论结果：

1. 指定内生观察抽象下的不可区分性定理；
2. 相关变异的 preservation/violation 分类定理；
3. 各核心 evaluator 对相应轨迹谓词的 soundness；
4. 有界证书的 contract-relative acceptance soundness；
5. 明确列出证书无法覆盖的需求和威胁模型。

## A.4 研究问题

- **RQ1 Prevalence**：在自然生成且 Tamarin 验证通过的候选中，contract-inadequate 比例是多少？
- **RQ2 Correlation**：joint mutation 是否比匹配的单边 mutation 更容易绕过内生 gate？
- **RQ3 Detection**：各 certificate component 在固定 gold false-rejection rate 下贡献多少 drift recall？
- **RQ4 Generalization**：检测能力能否迁移到未见协议族、密码原语、威胁模型和第二种形式语言？
- **RQ5 Intervention**：契约反馈能否提高 frozen/OOD 上的 strict semantic success，而不只是提高拒绝率？

## A.5 系统实现设想

优先复用和审计：

- `src/sylph_tr/adequacy/contracts.py`
- `src/sylph_tr/adequacy/certificate.py`
- `src/sylph_tr/adequacy/gate.py`
- `src/sylph_tr/adequacy/mutations.py`
- `src/sylph_tr/adequacy/annotation.py`
- `src/sylph_tr/adequacy/experiment.py`
- `src/sylph_tr/adequacy/source_certificate.py`
- `tests/test_semantic_adequacy.py`
- `tests/test_natural_drift_audit.py`

需要补齐的研究级能力：

1. 需求与候选分离的 annotation workflow；
2. 双人候选盲标注、冲突裁决和 agreement 记录；
3. contract、candidate、compiler、Tamarin 和 verdict 的 hash binding；
4. model-only/property-only/joint 的 2×2 factorial runner；
5. 冻结初始候选与等预算 intervention；
6. protocol-family clustered bootstrap 和 paired exact test；
7. 自然错误与人工 mutation 的覆盖映射；
8. fail-closed 的缺失、unknown 和 oracle provenance 处理。

## A.6 实验设计

### 数据

- 至少覆盖对称加密传输、公钥传输、签名认证、challenge-response、认证 DH、密钥泄露、三方密钥分发、重放防御和一个 stateful/group 协议族。
- 完整协议族划分 train/dev/test/OOD，禁止同协议改名后跨集合。
- 至少包含一个 frontier proprietary model、一个强 open model、一个偏代码/形式化模型和项目当前生产模型。
- 主结果使用冻结提示词、模型版本、seed、预算和 Tamarin 版本。

### 基线

- schema/Typed DSL only；
- Tamarin + exists-trace；
- vacuity checks；
- generic mutation testing；
- round-trip natural-language comparison；
- same-model LLM judge；
- cross-model LLM judge；
- independent contract only；
- contract + protocol-specific mutation discrimination。

### 指标

- parse/compile/Tamarin pass 分层报告；
- prover-pass-but-inadequate rate；
- strict semantic success；
- mutation recall；
- gold false rejection；
- natural-error coverage；
- cost、latency、Tamarin calls；
- protocol-family clustered confidence interval。

### 必要消融

- model mutation × property mutation 的 2×2 factorial；
- 去掉 required trace、forbidden trace、binding、compromise exception；
- candidate-visible 与 candidate-blind contract；
- proof-only feedback 与 adequacy-aware feedback；
- natural candidates 与 synthetic mutants 分开报告。

## A.7 最低可发表版本与顶会版本

最低可发表版本：有清晰 fault model、候选盲契约、自然案例、受控 mutation 和可复现实验，可考虑 ASE/ICSE/FSE 或 TACAS 工具/研究论文。

顶会增强版还必须有：

- 自然相关漂移不是个别案例的可靠证据；
- 指定抽象下的不可区分性定理；
- evaluator soundness；
- frozen/OOD 上 adequacy-guided intervention 的严格提升；
- 如果投安全顶会，还要展示现实协议中的安全后果或 false assurance。

## A.8 主要风险与降级路线

- 如果自然 prevalence 很低：把论文定位为 assurance/adversarial robustness，而不是普遍性测量。
- 如果 certificate false positive 高：缩窄 contract fragment，并明确相对健全范围。
- 如果 intervention 不提升生成成功率：只保留 measurement/detection 主张，不把“提高生成能力”写入摘要。
- 如果理论无法闭合：优先投 ASE/ICSE 实证路线，不伪装成 CAV 理论论文。

## A.9 可直接交给 Codex 的主提示词

```text
你正在 D:\sylph-tr 仓库中负责论文 A：相关模型—性质漂移与候选独立认证。

研究目标：
研究 LLM 联合生成协议模型 M 与安全性质 Phi 时出现的 correlated model–property drift。重点不是一般的“规格可能有 bug”，而是模型与性质产生匹配错误后，Schema、类型、接口和 Tamarin verifier result 仍可能保持不变。建立 candidate-independent requirement contract 和可审计 certificate，在声明的有限契约义务与 mutation family 上检测这种 false assurance。

必须遵守：
1. 先完整审计 docs/research/semantic-adequacy-paper-outline.md、docs/research/formal-results.md、docs/research/global-literature-methodology-validation-report.md、src/sylph_tr/adequacy/、tests/test_semantic_adequacy.py 和 tests/test_natural_drift_audit.py。
2. 不要把现有文档、测试和 pilot 数字当成已发表事实；检查实现和原始 artifact 后再下结论。
3. 严格区分：已实现、测试支持、经验假设、条件定理、待证明、待实验。
4. 不得声称“所有 joint drift 都能绕过所有 internal gates”。定理必须限定 gate 的观察抽象 E(A)。
5. 不得把 mutation score 100% 写成对自然错误的完备性，也不得把 Tamarin proof 写成需求或实现安全。
6. candidate-independent contract 不得由看到候选的同一模型直接生成；实现候选盲标注、provenance 和 hash binding。
7. 不要为提高数字而过滤 violation、吞掉 unknown、跳过失败样本或改变冻结测试集。
8. 保留未声明变量、作用域、类型、arity、密码学 operand、receive destructor 和未声明引用等硬错误。

需要完成的工作包：
A. 建立形式定义：A=(M,Phi)、需求 R、内生观察 E、E-等价、joint mutation、requirement-breaking、verifier-preserving、contract C_R=(T+,T-,B,X) 和 Adeq_R。
B. 给出并检查不可区分性定理：若两个 artifact 在 E 下等价但 Adeq_R 不同，则任何只依赖 E 的 deterministic gate 无法同时正确分类二者。写明假设、证明和反例边界。
C. 审计每个 adequacy evaluator，把其接受条件对应到明确的 trace predicate；能证明 soundness 的给证明，不能证明的标为 heuristic，不能混用。
D. 实现或完善候选盲双标注、adjudication、hash-bound certificate、fail-closed gate、2×2 joint mutation runner 和 frozen paired intervention。
E. 构建自然生成实验：按 protocol family 切分，冻结 prompts/models/seeds/budgets，保留原始候选、Tamarin 输出、contract 和 verdict。
F. 实现分析：prover-pass-but-inadequate、strict success、drift recall、gold false rejection、clustered bootstrap、paired exact McNemar 和成本。
G. 增加单元、属性、metamorphic 和 end-to-end tests。重点测试 candidate independence、consistent renaming、single-sided 与 joint controls、missing evidence fail-closed、artifact replay。
H. 更新论文 outline、方法、定理、实验协议、limitations 和 reproducibility instructions。

建议执行顺序：
1. 用 rg 建立实现—测试—文档映射，报告当前事实和缺口。
2. 给出分阶段计划；不要立即大改架构。
3. 先闭合定义和最小反例，再修改 evaluator 和 experiment runner。
4. 每个工作包完成后运行最小相关测试；最后运行完整测试。
5. 任何实验结果都输出机器可读 JSON、manifest、版本/hash 和生成脚本。

验收标准：
- 至少有一个可复现的 E-equivalent / adequacy-different 反例族；
- 2×2 factorial 能区分 model-only、property-only 和 joint drift；
- contract provenance 证明生成器没有看到 private oracle；
- certificate 对声明 obligation 的诊断包含 code、path、actual、expected 和 semantic impact；
- 缺证与 unknown 不会被接受；
- frozen/OOD 结果与 development pilot 明确分开；
- 论文所有数字都能追溯到 artifact manifest；
- 报告完整测试命令、通过/失败/跳过数量及剩余限制。

最终交付：
1. 可运行代码与测试；
2. 形式定义和 proof notes；
3. 冻结实验配置与分析脚本；
4. 论文级 outline/abstract/contributions/RQs；
5. claim-evidence matrix，逐条指出每个论文主张由什么定理、测试或实验支持。
```

---

# 论文 B：面向协议规格的在线语义约束生成

## B.1 暂定题目

形式方法版本：

> **Trace-Preserving Semantic Constrained Generation for Security-Protocol Specifications**

程序语言版本：

> **Typed Prefix Semantics for Generating Verifiable Protocol Programs**

## B.2 中心论点

JSON grammar 或 schema 只能保证结构合法，post-hoc validator 只能在完整候选生成后拒绝错误。协议生成需要在生成过程中维护变量环境、角色知识、线性状态、访问权限、密码学 constructability、开放义务和可观察事件，使模型只能选择不会立即破坏不变量、并尽可能保留合法完成路径的 typed actions。

关键不应是“用了 beam search”，而应是：

> 定义部分协议程序的静态与操作语义，并构造一个 sound、在明确有限边界内 prefix-tolerant 的增量约束器。

## B.3 形式对象与预期理论结果

不直接在 JSON 字符上定义语义，而定义 AST action language：

\[
a\in\mathcal U=
\{DeclareRole,DeclareState,OpenTransition,BindFresh,
ConsumeState,ConstructTerm,EmitAction,CloseTransition,Finish,\ldots\}.
\]

增量状态可以定义为：

\[
\Sigma=(\Gamma,K,\Delta,\rho,\mathcal O,H),
\]

其中：

- \(\Gamma\)：变量、类型和 binder；
- \(K\)：各角色可构造知识；
- \(\Delta\)：线性/persistent/terminal state 资源；
- \(\rho\)：state owner/access capability；
- \(\mathcal O\)：尚未满足的声明、witness 和 property obligations；
- \(H\)：部分 AST 与可观察历史。

状态转移：

\[
\Sigma' = \delta(\Sigma,a).
\]

前缀可补全性：

\[
Viable(p)\triangleq\exists q.\ WF(pq).
\]

精确 allowed-next：

\[
Next^*(p)=\{a\mid Viable(pa)\}.
\]

实现可以采用保守近似，但必须分别说明：

- safety：不会接受非法完整输出；
- prefix tolerance：不会因为旧式全局规则误删所有合法扩展；
- search completeness 不成立的条件，例如 finite beam、预算和模型概率。

最低定理套件：

1. α-renaming invariance；
2. action preservation/progress 或明确的 stuck diagnosis；
3. `Finish` soundness；
4. incremental validator 与 batch validator 的一致性；
5. 有界 fragment 上的 prefix tolerance；
6. typed-hole safe pruning；
7. DSL→Tamarin observable trace preservation，至少覆盖论文声明的 fragment。

## B.4 研究问题

- **RQ1 Validity**：online semantic constraints 是否比 JSON/schema 和 post-hoc validation 提高完整语义合法率？
- **RQ2 False pruning**：约束器对 gold prefixes 的错误剪枝率是多少？
- **RQ3 Strict success**：在相同模型、token、调用和 Tamarin 预算下，strict end-to-end success 是否提升？
- **RQ4 Search efficiency**：约束器减少多少无效 token、repair rounds、Tamarin calls 和 wall time？
- **RQ5 Generality**：语义动作是否可迁移到未见协议族、不同模型和不同生成后端？
- **RQ6 Proof correspondence**：生成器保证的静态性质经过 compiler 后能否对应到 Tamarin fragment？

## B.5 系统实现设想

优先审计：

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

推荐分三层实现：

1. **语义核心层**：与 JSON、tokenizer、LLM SDK 无关的 partial AST 和 `step/allowed_next/finish`；
2. **后端适配层**：closed API 使用 typed-hole/enum/schema calls，open model 使用 production/token mask；
3. **搜索层**：beam/backtracking/CEGIS 只消费语义核心的允许动作和诊断，不复制验证规则。

Protocol DSL 的合理语义必须保留：

- 跨规则变量只按字段位置与类型衔接，不按变量名比较；
- actionless internal transition 通过 \(\tau\) 处理；
- canonical witness 覆盖全部 observable actions，focused witness 允许有序子序列；
- state access 使用 owner + 显式 `access_roles`；
- `terminal=true` 允许线性状态无 consumer，但之后再消费必须有清晰语义或报冲突；
- 变量作用域、类型、arity、密码学 operand、receive destructor 和未声明引用仍是硬错误。

## B.6 实验设计

### 对照组

1. unconstrained text/JSON generation；
2. JSON grammar/schema constrained generation；
3. 完成后 batch Typed DSL validation；
4. syntax + local type constraints；
5. full online semantic actions；
6. online semantics + beam/backtracking；
7. online semantics + bounded repair。

### 公平预算

- 同一基础模型与模型版本；
- 同一任务与协议族切分；
- 同一最大 token、LLM calls、Tamarin calls 和 wall-clock cap；
- 主分析使用 paired tasks/seeds；
- 搜索方法报告 success-cost Pareto frontier，而不只报告 pass@k。

### 指标

- JSON/schema validity；
- DSL static validity；
- compilability；
- honest-trace executability；
- Tamarin property success；
- contract-relative strict success；
- gold-prefix false pruning；
- dead-prefix detection precision/recall；
- token/call/Tamarin/time cost；
- candidate diversity。

### 必要反例测试

- α-renaming 不改变 allowed actions；
- 合法的 `St(Na)`→`St(Nb)` 不被误剪；
- 真正的字段位置/类型变化被剪掉；
- actionless \(\tau\) transition 可继续；
- focused witness 子序列可继续，逆序不可继续；
- authorized shared state 可继续，unauthorized access 被拒；
- terminal state 可结束，普通悬空线性 state 不可 `Finish`；
- 还未声明但未来可声明的 forward obligation 不应被过早判死；
- 已完成的非法 destructor 不得因“未来可能修复”继续通过。

## B.7 最低可发表版本与顶会版本

最低可发表版本：真正接入生产生成路径的 typed-action decoder、batch/online 一致性、gold-prefix false-rejection 实验和等预算 strict-success 提升，适合 TACAS/ASE。

CAV/PLDI 级增强：

- 独立于协议 JSON 表面的 partial-program calculus；
- 非平凡的 preservation 与 bounded prefix-tolerance 定理；
- compiler trace theorem；
- 最好存在 Lean/Coq/Isabelle proof artifact；
- 展示语义框架可扩展到第二个 DSL 或另一个安全规格任务。

POPL 级要求更高：理论必须对广泛的 typed synthesis/constrained generation 有持久意义，不能只是 Tamarin 专用工程。

## B.8 主要风险与降级路线

- 如果闭源模型无法 token masking：明确称为 typed-hole constrained generation，不冒充 token-level decoder。
- 如果约束提升 validity 但不提升 strict success：论文聚焦错误预算与搜索效率，不能声称提升语义正确性。
- 如果 prefix viability 难以精确决定：限定 finite fragment，提供 sound under-approximation/over-approximation 的方向和损失。
- 如果 compiler theorem过大：先声明并机械化一个核心 fragment，不对完整 DSL 做无证据泛化。

## B.9 可直接交给 Codex 的主提示词

```text
你正在 D:\sylph-tr 仓库中负责论文 B：面向安全协议规格的在线语义约束生成。

研究目标：
把当前 post-hoc Protocol DSL validator 重构为可复用的增量静态语义核心。模型不直接自由生成完整 JSON，而是选择 typed AST actions；后端维护变量环境、角色知识、线性状态、访问权限、密码学构造、开放义务与观察历史，并给出 allowed_next_actions。目标是在明确 fragment 内证明所有可 Finish 的候选都 well formed，并尽量避免误删仍有合法完成的前缀。

必须遵守：
1. 先审计 docs/research/semantic-constrained-generation-proof-report.md、docs/variable-origin-and-state-lifecycle.md、docs/unified-generation-pipeline.md、src/sylph_tr/generation/online_state.py、online_actions.py、protocol_dsl.py、json_schema.py、deterministic_codegen.py、test_time_search.py 及相关测试。
2. 不要把现有 online action builder 自动称为 production constrained decoder；必须检查它是否真的进入模型生成路径。
3. 不要把 JSON schema、beam search、RAG、repair 或 Tamarin feedback 本身写成理论创新。
4. 不得通过过滤 violation、忽略 validator failure 或降低变量作用域、类型和密码学检查来提高通过率。
5. 不同 transition/rule 的局部变量按 alpha-equivalence、字段位置和类型处理，不跨规则比较变量名。
6. actionless internal transition、focused witness、access_roles 和 terminal state 必须遵守当前合理语义。
7. 对 closed API 只能实现 typed-hole/enum/schema action 时，要明确写出限制；只有真实 logits/token mask 才称 token-level constrained decoding。
8. finite beam 和有限预算不完备，不能声称找到所有合法协议。

需要完成的工作包：
A. 定义不依赖 JSON 的 Protocol AST、partial AST、typed holes、semantic action 和状态 Sigma=(Gamma,K,Delta,rho,O,H)。
B. 把 batch validator 的核心判断提取为纯函数 transition/check，建立 batch 与 incremental 的 single-source-of-truth，避免规则漂移。
C. 实现 step(partial,state,action)、allowed_next_actions、diagnose_stuck、can_finish 和 finish；所有诊断包含 code、JSON/AST path、actual、expected 和 semantic impact。
D. 建立局部不变量：作用域、类型、constructability、state capability、线性资源、action signature、witness obligations 和 terminal semantics。
E. 为 open obligations 设计 prefix-tolerant 规则：只有已经不可逆地破坏语义时才硬剪枝；仍可由未来声明/绑定满足的义务继续保留。
F. 先接入 typed-hole closed-API backend，再视本地模型接口实现 production/token automaton；两个后端共用同一语义核心。
G. 让 beam/backtracking/CEGIS 使用 allowed actions，不复制 validator 规则；记录每次剪枝的可重放证据。
H. 对论文 fragment 写形式语义，并证明 alpha-invariance、action preservation、Finish soundness、batch/incremental consistency、bounded prefix tolerance 和 typed-hole pruning safety。
I. 为 DSL→Tamarin 的核心 transition/action/state fragment建立 forward simulation、reverse provenance 和 observable trace preservation；不能完成的部分明确排除。
J. 实现等预算实验和 gold-prefix false-pruning benchmark。

必要测试：
- property-based：任意一致 alpha-renaming 不改变 verdict 和 allowed-action class；
- differential：完整 action sequence 的 incremental verdict 等于 batch validator；
- prefix：每个 gold protocol 的每个前缀至少保留一条 gold continuation；
- negative：字段位置/类型、非法 crypto operand、unsafe destructor、重复消费线性状态立即拒绝；
- lifecycle：合法局部变量改名、actionless tau、focused witness、shared access、terminal state；
- compiler：核心 fragment 的 DSL/Tamarin observable traces 做差分或 proof-artifact 检查；
- end-to-end：相同 tasks/seeds/budgets 下比较 unconstrained、schema、post-hoc、online semantic 和 search variants。

执行方式：
1. 先输出 current-state audit 和 claim gap，不急于改代码。
2. 给出最小 fragment 和非目标；经代码事实确认后实现。
3. 每次改动保持 batch/online validator 一致，并补回归测试。
4. 使用 rg 查找规则，不做盲目批量替换；保留用户已有未相关改动。
5. 运行定向测试、属性测试、完整测试，并报告真实命令和结果。
6. 所有实验输出 machine-readable records、model/version/seed/budget、git state 和 artifact hashes。

验收标准：
- 语义核心不依赖 LLM SDK 与 JSON serializer；
- 至少一个真实生成后端逐步调用 allowed actions；
- 合法 gold prefix 不因跨规则变量名等旧规则被误剪；
- 所有成功 Finish 的候选通过 batch validator；
- 核心硬错误无法通过未来补全掩盖；
- 在同预算 paired experiment 中分层报告 validity、strict success 和成本；
- 定理只覆盖明确 fragment，证明与代码版本/hash 绑定；
- 最终给出 implementation map、proof obligations、experiment plan、claim-evidence matrix 和剩余反例边界。
```

---

# 论文 C：从 Tamarin 模型到可验证实现的可追踪 Refinement

## C.1 暂定题目

形式验证版本：

> **Proof-Carrying Refinement from Generated Protocol Models to Verified Implementations**

系统安全版本：

> **From Generated Security Models to Interoperable Implementations with Trace-Linked Assurance**

## C.2 中心论点

Tamarin 证明只针对符号模型；I/O specification generator 的成功也不等于实现已验证；实现 verifier 的成功仍依赖编码、密码库、网络、并发和威胁模型假设。论文 C 要建立一条有明确边界、可追溯、可复现的 refinement chain：

```text
requirement/contract
    -> canonical Protocol DSL
    -> deterministic Tamarin model
    -> verified symbolic properties
    -> generated I/O specification
    -> concrete implementation + crypto/network adapters
    -> implementation verification
    -> hash-bound proof-carrying artifact
```

真正创新不能只是“调用 Tamigloo”。现有工作已经研究从安全协议设计到互操作实现的 sound verification。Sylph-TR 必须把差异放在：

- 自动生成模型的来源与不可信边界；
- 独立 requirement contract 到实现 observation 的可追踪关系；
- DSL/compiler/refinement/implementation 各阶段的 provenance；
- refinement profile 不兼容的显式拒绝；
- 生成式错误、接口漂移和实现编码错误的联合检测。

## C.3 形式对象与预期理论结果

定义各层语义：

- \(Tr_D(P)\)：Protocol DSL 的可观察轨迹；
- \(Tr_T(C(P))\)：编译后 Tamarin 模型的可观察轨迹；
- \(Tr_I(S)\)：生成 I/O specification 的允许交互；
- \(Tr_E(E)\)：具体实现的外部可观察执行。

选择明确的观察投影 \(\pi\)，而不是比较内部步骤。理想链条是：

\[
\pi_T(Tr_T(C(P))) \approx \pi_D(Tr_D(P)),
\]

\[
\pi_I(Tr_I(S)) \preceq \pi_T(Tr_T(C(P))),
\]

\[
\pi_E(Tr_E(E)) \preceq \pi_I(Tr_I(S)).
\]

最终只给条件结论：在 Tamarin 符号模型、编译 fragment、generator correctness、实现 verifier、密码学库假设、序列化假设和环境模型均成立时，声明的 trace property 被传递。

最低理论结果：

1. DSL→Tamarin 核心 fragment 的 observable forward simulation；
2. Tamarin→I/O specification 的 profile adequacy 与来源映射；
3. generated spec→implementation verifier obligation 的 correspondence；
4. hash/provenance binding 的完整性命题；
5. 一个组合定理，把各层结果组合为明确条件下的 end-to-end trace refinement；
6. 对不支持的 Tamarin constructs、equational theories、state patterns 和 implementation effects 给出显式边界。

## C.4 研究问题

- **RQ1 Coverage**：自动生成且验证通过的模型中，有多少属于可 refinement fragment？主要不兼容原因是什么？
- **RQ2 Preservation**：跨 DSL、Tamarin、I/O specification 和实现的 required/forbidden observations 是否保持？
- **RQ3 Bug detection**：链式检查能发现多少 message encoding、role/state mapping、binding 和 crypto adapter 错误？
- **RQ4 Effort**：与人工编写 I/O specification 和 verification annotations 相比，减少多少工作量？
- **RQ5 Interoperability**：独立角色实现或不同语言实现能否互操作，同时保留声明性质？
- **RQ6 Trust boundary**：哪些安全结论依赖外部库、runtime、network 和 symbolic abstraction？

## C.5 系统实现设想

现有入口：

- `src/sylph_tr/refinement/artifact.py`
- `src/sylph_tr/refinement/__init__.py`
- `docs/protocol-refinement-artifact-integration.md`
- `tests/test_refinement_artifact.py`
- `third_party/protocol-verification-refinement/`

当前能力只足以称为 artifact integration：固定版本下载、SHA-256、解压树 hash、Tamigloo profile preflight、job preparation 和上游 generator 调用。下一步需要：

1. 定义 `RefinementProfile`，明确支持的 rule/state/action/term fragment；
2. 从 Protocol DSL 生成满足 backend profile 的专用 lowering，而不是削弱 DSL 全局语义；
3. 建立 DSL node→Tamarin span→I/O obligation→implementation annotation 的 source map；
4. 记录所有 tool versions、commands、hashes、proof outputs 和 assumptions；
5. 对 Gobra/VeriFast 的真实 verifier result 做解析和 fail-closed 处理；
6. 接入具体消息编码、tagging、serialization 和 crypto API adapter；
7. 生成 end-to-end certificate，但不得把多个“工具成功”简单拼接成无条件安全证明；
8. 选择 2–3 个上游真实支持的协议案例，再增加一个有状态或实现错误注入案例。

## C.6 实验设计

### 实例选择

- 先以官方 artifact 自带且可复现的 DH 等案例建立基线；
- 再选择 2–3 个经过 compatibility audit 的认证/密钥交换协议；
- 至少一个案例包含 compromise、state 或消息绑定；
- 不要先承诺某个大型真实协议，必须以工具链实际支持范围为准。

### 对照

- 上游官方 artifact 原始流程；
- Sylph-TR hash-bound automated refinement；
- 无 source mapping 的普通生成；
- 人工编写 I/O specification/annotation；
- 只做 Tamarin proof、不做 implementation verification。

### 错误注入

- message field swap/drop；
- missing domain-separation tag；
- identity/session/payload binding omission；
- role/state mapping error；
- parser ambiguity 或接受 trailing data；
- crypto API operand/key type mismatch；
- nonce reuse 或 freshness source replacement；
- wrong compromise boundary；
- implementation branch 与模型 action 不一致。

### 指标

- backend-compatible coverage；
- complete refinement success；
- injected bug detection；
- false rejection of gold implementations；
- manual annotation effort；
- proof/check time；
- source-map completeness；
- reproducibility rate；
- interoperability test pass；
- trusted computing base 与未证明代码规模。

## C.7 最低可发表版本与顶会版本

最低可发表版本：明确的 supported fragment、真实 generator/verifier 闭环、source map、可复现 artifact、多个协议案例和错误注入，适合 TACAS/CAV 工具或研究论文。

CSF/CAV 理论增强版：给出清晰 trace refinement 和组合定理，并对 assumptions 做严格建模。

USENIX Security/CCS/NDSS 版本还必须有：

- 真实、非玩具协议实现；
- 可运行且最好互操作的系统；
- 实质性安全后果或新发现；
- 大规模或高难度评估；
- 清晰说明为何现有 Tamarin→implementation 工作不能直接替代本系统。

## C.8 主要风险与降级路线

- 如果上游 backend fragment 很窄：把贡献定位为 checked compatibility + proof-carrying provenance，不声称通用编译器。
- 如果无法证明上游 generator：将其列入 TCB，并通过差分测试、source mapping 和版本固定降低风险。
- 如果实现 verifier 难以自动化：先完成一个语言/一个 verifier 的闭环，不同时铺开 Gobra 和 VeriFast。
- 如果没有现实部署：优先 TACAS/CAV/CSF，不勉强包装成系统安全论文。

## C.9 可直接交给 Codex 的主提示词

```text
你正在 D:\sylph-tr 仓库中负责论文 C：从生成的 Tamarin 协议模型到可验证实现的可追踪 refinement。

研究目标：
在当前 Tamigloo/Gobra/VeriFast artifact integration 基础上，建立一条有明确 supported fragment、观察语义、来源映射、工具版本、hash 和假设边界的 refinement chain：Protocol DSL -> deterministic Tamarin -> symbolic proof -> I/O specification -> concrete implementation -> implementation verification。目标是 proof-carrying、trace-linked assurance，不是把“多个工具都返回成功”误写成无条件端到端安全。

必须遵守：
1. 先审计 docs/protocol-refinement-artifact-integration.md、src/sylph_tr/refinement/、tests/test_refinement_artifact.py、deterministic compiler、Protocol DSL，以及 third_party/protocol-verification-refinement 中实际使用的上游文档和代码。
2. 区分官方上游能力、Sylph-TR 已接入能力和本论文新增能力；不要把上游贡献冒充本项目创新。
3. 不得声称任意 Tamarin 模型都能生成实现。先定义并检测 supported RefinementProfile。
4. backend 的局限不能反向削弱 Protocol DSL：不得撤销 access_roles、terminal state、actionless transition 等合理语义。
5. Tamarin proof、I/O generator success、Gobra/VeriFast success 和真实部署安全是不同证据层，必须分别记录。
6. 所有下载固定不可变版本并验证 SHA-256；所有生成物记录 content/tree hash；缺失版本、未知 verifier 状态或 source-map 断裂时 fail closed。
7. 不修改或删除用户已有未相关改动；不执行未经确认的破坏性操作。
8. 只对明确 threat model、equational theory、crypto abstraction、serialization 和 runtime assumptions 给条件结论。

需要完成的工作包：
A. 建立 current capability audit：上游支持哪些 Tamarin rule/state/term patterns，当前 preflight 只检查什么，真正 generator/verifier 路径缺什么。
B. 定义 machine-readable RefinementProfile、compatibility diagnostics 和 supported fragment；诊断包含 code、path/span、actual、expected、backend impact。
C. 实现 profile-specific lowering 或 adapter，使 canonical Protocol DSL 在不改变全局语义的前提下生成 backend-compatible artifact。
D. 建立端到端 source map：DSL node -> generated Tamarin source span -> I/O specification obligation -> implementation annotation/check result。
E. 设计 RefinementManifest/Certificate，绑定 requirement/contract、DSL、compiler、Tamarin、proof output、upstream generator、I/O specs、implementation、verifier、tool versions、commands、hashes 和 assumptions。
F. 实际运行上游 generator 和至少一个 implementation verifier；解析真实退出状态和输出，unknown/timeout/tool error 不得记为 verified。
G. 为至少一个语言/crypto library 明确消息编码、tag、parser、nonce/freshness、key type 和 network assumptions。
H. 选择经 compatibility audit 的 2-3 个协议；实现 gold pipeline、interoperability checks 和系统化 bug injection。
I. 定义各层 observable traces 和 refinement relations；至少对核心 fragment完成 DSL->Tamarin forward simulation、Tamarin->I/O correspondence、implementation conformance 的组合论证。
J. 写清 TCB、unsupported constructs、counterexamples 和 proof gaps。

必要测试：
- artifact：固定版本、SHA、tree hash、防目录穿越、离线 cache、manifest replay；
- profile：支持案例通过，unsupported rule/state/term 清晰拒绝；
- source map：每个声明 observation 能追踪到各阶段，断链 fail closed；
- verifier：success/failure/timeout/unknown/tool error 分层；
- mutation：field swap/drop、tag omission、binding omission、role mapping、parser ambiguity、wrong crypto operand、nonce reuse；
- compiler/refinement：canonical input 的可复现输出和 hash；
- end-to-end：真实 generator + implementation verifier + interoperability smoke；
- negative assurance：仅有 Tamarin proof 或 generator success 时，最终状态不得显示 implementation verified。

执行方式：
1. 先做只读审计，输出 upstream-vs-local contribution table 和 supported-fragment 草案。
2. 选择最小可闭环协议和单一 verifier，先跑通真实链路。
3. 然后增加 source map、manifest、错误注入和第二/第三协议。
4. 理论只覆盖实际实现 fragment；无法证明的上游步骤进入 TCB，不用测试冒充证明。
5. 每一阶段运行相关测试并保存命令、环境、stdout/stderr、版本和 hash。
6. 最后运行完整测试，报告所有失败、跳过和环境依赖。

验收标准：
- 至少一个协议从 DSL 到真实 implementation verifier 完整闭环；
- supported/unsupported fragment 可机器检查；
- 任一阶段缺证、unknown 或 hash mismatch 都无法得到最终 verified；
- source map 能把 contract observation 追踪到实现检查；
- 至少一组 gold implementation 和系统化 bug mutants；
- 论文不重复声称上游 Tamigloo 的已有贡献；
- 给出组合定理的精确假设、TCB 和反例边界；
- 最终交付代码、测试、reproducible artifact、formal notes、experiment report 和 claim-evidence matrix。
```

---

# 4. 推荐执行顺序与资源分配

## 第一阶段：先做论文 A

原因：现有 `adequacy` 模块、自然漂移审计、mutation、certificate 和 paper outline 最成熟。优先补足自然生成、候选盲标注、不可区分性定理和 frozen/OOD intervention。

阶段性停止条件：

- 如果自然漂移证据和 intervention 成立，形成 ASE/ICSE 主线；
- 如果理论 soundness 更强而规模较小，改投 TACAS/CAV；
- 如果现实协议安全后果充分，再评估安全顶会。

## 第二阶段：把论文 B 做成独立语义系统

不要只继续堆 prompt、RAG 和 beam。先建立 single-source-of-truth 的增量语义核心，再接入实际生成后端，最后补 compiler fragment proof。

阶段性停止条件：

- 只有工程提升：ASE；
- 有增量语义、前缀宽容和真实工具：TACAS；
- 有通用 calculus、机械化和跨 DSL 结果：CAV/PLDI。

## 第三阶段：论文 C 先做最小闭环

先选一个上游实际支持的协议和一个 verifier，形成真实闭环，再决定是否值得扩展成安全顶会规模。不要一开始同时承担多语言、多 verifier 和大型现实协议。

阶段性停止条件：

- 工具闭环与 provenance：TACAS tool paper；
- trace refinement 理论扎实：CAV/CSF；
- 现实系统、互操作、安全发现充分：USENIX Security/CCS/NDSS。

---

# 5. 三篇共同的 Codex 工作纪律

无论执行哪一篇，都应追加以下约束：

```text
通用研究纪律：
- 先读仓库事实再提出修改，不从论文设想反推“代码已经实现”。
- 搜索文件优先使用 rg/rg --files；编辑使用 apply_patch；保留用户已有未相关改动。
- 对时效性文献、会议 scope、工具版本和论文 novelty 必须检索一手来源核实。
- 论文 related work 只能引用真实可访问论文；记录 DOI/官方页面和检索日期，不生成虚构引用。
- 测试通过只是实现证据，不是数学证明；条件定理不是无条件系统保证。
- 所有实验必须保存 prompt/model/version/seed/budget/environment/raw output 和 hash。
- development、pilot、retrospective、confirmatory、OOD 结果必须分开，不得选择性汇报。
- 对失败、unknown、timeout、missing evidence 和 unsupported feature 使用 fail-closed 语义。
- 每项论文 claim 建立 claim-evidence matrix：Claim、Assumptions、Evidence、Artifact、Current status、Limitations。
- 每轮结束报告：改动文件、理论进展、实验进展、测试命令与结果、未解决风险、下一步最小任务。
```

