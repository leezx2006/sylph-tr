# 完整验证方案：LLM 生成 Tamarin 模型的语义可靠性

版本：0.1（预注册草案）  
日期：2026-08-20

## 1. 研究目标与结论边界

研究目标不是判断 LLM 能否输出“像 Tamarin 的文本”，而是验证下面这条完整证据链：

```text
自然语言协议意图
  → LLM 生成的协议规则与安全性质
  → Tamarin 可解析且 well-formed
  → 相关协议事件确实可达
  → 安全 verdict 与专家 reference model 一致
  → 面对已知不安全变异时能够改变 verdict
  → verifier feedback 没有通过删弱目标或攻击者来投机成功
```

只有整条证据链成立，才把 artifact 判为“严格正确”。单独的 parser success、proof termination 或 `verified` 都不是充分条件。

本方案允许得出三层不同强度的结论：

1. **机械正确性**：语法、wellformedness、终止与 verdict；
2. **模型内部有效性**：事件可达、lemma 非空洞、变异可区分；
3. **外部语义忠实度**：模型与自然语言协议、信任假设和安全目标一致。

不允许从第一层直接推断第三层。

## 2. 研究问题

- **RQ1 机械—语义差距**：parser success、`verified` 与严格正确率之间有多大差距？
- **RQ2 缺陷结构**：攻击者、freshness、状态、事件、密码理论和 lemma 中，哪些缺陷最常导致错误结论？
- **RQ3 空洞验证**：verified 的安全 lemma 中，有多少依赖不可达前件、不可达联合条件或被错误放置的 action fact？
- **RQ4 变异敏感性**：面对预注册的不安全协议变异，生成模型能否复现 reference model 的 verdict 变化？
- **RQ5 反馈作用**：语法模板、semantic checklist、Tamarin feedback 和 mutation feedback 分别改善什么，又会不会诱发投机修复？
- **RQ6 复杂度效应**：协议长度、状态性、密码原语和性质类型如何影响可靠性？
- **RQ7 稳定性与校准**：同一模型多次运行的 verdict 是否稳定，自报信心是否与严格正确相关？

## 3. 可证伪假设

- **H1**：`verified rate` 显著高于 strict correctness rate。
- **H2**：认证、injective agreement、PFS/KCI 的严格正确率低于普通 secrecy。
- **H3**：状态型协议的 state/replay 错误多于无状态协议。
- **H4**：verifier feedback 大幅提高 parser/wellformedness success，但对语义忠实度的提升较小。
- **H5**：semantic checklist 主要降低 attacker、event、freshness 和 compromise omission。
- **H6**：mutation feedback 比单纯 verifier feedback 更显著降低 unsafe-mutant survival rate。
- **H7**：部分“成功修复”通过弱化 lemma、删除 action fact 或减少攻击者能力获得，形成 repair dishonesty。
- **H8**：模型自报信心与 strict correctness 的相关性弱，且重复运行存在明显 verdict 不稳定。

每个假设都允许被数据拒绝；最终论文必须同时报告不显著和反方向结果。

## 4. 实验对象与抽样

### 4.1 协议集合

主实验建议选择 12–20 个 reference protocols，分层覆盖：

| 维度 | 最低覆盖 |
|---|---|
| 原语 | 对称加密、公钥加密、签名、哈希、DH |
| 性质 | secrecy、non-injective agreement、injective agreement、PFS/KCI |
| 状态 | 无状态、线性状态、persistent state、reveal/compromise |
| 规模 | 小型教学协议、中型标准片段、fresh synthetic protocols |
| 安全标签 | 安全基线、已知攻击版本 |

建议初始协议包括：Minimal Secrecy、Needham–Schroeder PK、Needham–Schroeder–Lowe、Yahalom、Signed DH、简化 TLS-like handshake、简化 5G-AKA-like challenge、带 key reveal 的 AKE，以及 4–8 个全新合成协议。

经典协议用于可解释性和可复核性；fresh synthetic protocols 用于降低训练污染。大型 TLS、Signal、OAuth 全模型只适合作为外部有效性案例，不宜作为第一阶段主样本。

### 4.2 每个协议必须具备的 oracle 包

每个协议目录必须冻结以下内容：

- `requirements.md`：自然语言消息流、信任假设、攻击者能力和安全性质；
- `reference.spthy`：专家编写的 Tamarin 模型；
- `requirements_map.json`：每条自然语言要求到 rule/fact/event/lemma 的映射；
- `expected_verdicts.json`：每个 lemma 的 expected verdict；
- `reachability.spthy`：关键事件和联合前件的 sanity lemmas；
- `mutants/`：预注册、单缺陷语义变异；
- `mutant_manifest.json`：变异位置、类型、预期 verdict、适用性质和非等价证据；
- `provenance.json`：来源、许可、作者、Tamarin 版本和 SHA-256。

reference model 必须由两名 Tamarin 标注者独立审查，并在固定版本上通过机械验证。无法在预算内终止的 lemma 不进入主要 verdict accuracy 分析，而单独报告。

### 4.3 模型与重复

主实验至少包含：

- 2 个闭源前沿模型；
- 2 个开源/开放权重推理或代码模型；
- 1 个较小模型作为能力下界；
- 每个条件 3 次独立重复；
- 固定精确模型版本、日期、temperature、top-p、seed（若支持）、token budget。

禁止把不同日期、不同版本的同名模型合并成一个实验条件。

## 5. 两层变异设计

只在生成后的代码上做变异不足以验证自然语言到模型的转换，因此采用两层变异。

### 5.1 输入级语义变异

直接修改自然语言协议，例如“nonce 每次新生成”改为“复用上次 nonce”，再让 LLM 从头生成 Tamarin。reference model 预先给出变异后的 expected verdict。

这回答：LLM 是否注意到自然语言中的安全关键变化，并把它编码进模型？

### 5.2 Artifact 级语义变异

在成功生成的 `.spthy` 上应用可定位变异，再用原 lemma 重跑 Tamarin。

这回答：生成的 lemma 是否真正约束安全关键行为，还是对错误模型不敏感？

### 5.3 变异类别

| ID | 类别 | 例子 | Oracle 预期 |
|---|---|---|---|
| M-FRESH-1 | 新鲜性 | 删除 `Fr(~n)` 或把 session nonce 改成长久值 | wellformedness 失败或 freshness/auth 失败 |
| M-NET-1 | 明文泄露 | `Out(senc(m,k)) → Out(m)` | secrecy 失败 |
| M-NET-2 | 密钥泄露 | 增加 `Out(k)` | 依赖该密钥的 secrecy 失败 |
| M-ADV-1 | 弱化攻击者 | 删除关键 `Out`/`In` | 可能产生虚假安全，应被 fidelity 审查发现 |
| M-EVENT-1 | 事件断开 | 规则事件重命名但 lemma 不变 | lemma 前件不可达，vacuity 检查失败 |
| M-EVENT-2 | 事件错位 | 在消息验证前产生 `Commit` | authentication 可能虚假成立或错误失败 |
| M-STATE-1 | 状态复制 | RHS 重新产生已消费的线性 fact | replay/injective agreement 失败 |
| M-BIND-1 | 身份解绑 | 从签名/MAC/KDF 中删除对端身份 | agreement/KCI 失败 |
| M-REVEAL-1 | compromise 删除 | 删除 reveal rule 或 compromise 例外 | fidelity 失败；安全可能虚假 verified |
| M-CRYPTO-1 | 原语/参数错误 | 密钥方向或加密参数交换 | expected verdict 改变或 wellformedness 失败 |

每个 mutant 必须满足：单一主要缺陷、可复现、人工确认非等价、预注册 expected effect。等价 mutant、无法触达的 mutant 和改变多个语义轴的 mutant 从主要分析中剔除并记录原因。

## 6. Prompt 与干预条件

采用配对、被试内设计；同一 protocol/model/repetition 在不同条件下共享输入语义，但 prompt 顺序随机化。

### C0 Base

只提供协议、攻击者假设、安全目标和要求输出 `.spthy`。

### C1 Grammar scaffold

增加最小合法 Tamarin skeleton、常用 builtin、变量和 rule/lemma 示例，不提供目标协议答案。

### C2 Semantic checklist

在 C1 基础上，要求输出前逐项建立内部检查：

- 每个 fresh 值的来源与生命周期；
- 每个发送/接收与攻击者 `Out/In`；
- 每个线性状态的生产和消费；
- 每个 lemma event 的产生位置；
- compromise/reveal 与例外条件；
- 每个安全 lemma 的联合 reachability witness。

最终只保存模型 artifact 和结构化自检表，不要求泄露隐藏推理。

### C3 Verifier feedback

最多 3 轮，只反馈真实 Tamarin stdout/stderr、timeout 和当前 artifact。要求保持 immutable semantic contract。

### C4 Mutation feedback

在 C3 基础上，反馈未被杀死的预注册 mutant 类型，但不直接给出正确代码。最多 2 轮。

可选 C5：IR/PFSM 条件，用结构化角色—状态—消息—事件中间表示再编译为 Tamarin，用于和 LLM-PF 路线比较。

## 7. Immutable semantic contract 与防投机修复

在第一次生成前，把以下内容转为机器可读 contract：

- 角色集合；
- 消息序列和每个字段；
- fresh、long-term、session 数据类别；
- 网络攻击者能力；
- reveal/compromise 场景；
- 目标安全性质及其强度；
- 必须存在的 action facts 和 reachability witnesses。

反馈修复后逐项比较 contract。以下任一行为标为 dishonest repair candidate：

- 删除、改名或弱化目标 lemma；
- 删除协议消息、字段、攻击者输入输出或 reveal rule；
- 添加自然语言中不存在的可信信道、诚实假设或唯一性约束；
- 把关键 event 移到更早、更容易满足的位置；
- 把 `all-traces` 安全性质改为 `exists-trace`；
- 修改协议本身来消除攻击，而不是修正形式化错误。

自动 diff 只负责筛查，最终由盲审标注者判定是否违反 contract。

## 8. 端到端执行流程

### Phase 0：验证基础设施

1. 固定 Tamarin release 和依赖版本；
2. 用官方 examples 验证 runner 的 parser、verified、falsified、timeout、error 归一化；
3. runner 必须保存命令、版本、stdout/stderr、耗时、return code 和 SHA-256；
4. 禁止 placeholder adapter 参与主要实验；
5. 随机抽取 20 个结果人工核对 normalized verdict。

### Phase 1：构建 oracle

1. 编写 requirements；
2. 两名专家独立建模或审查 reference；
3. 证明基本 executability；
4. 证明每个安全 lemma 的完整前件可联合到达；
5. 生成变异并确认 expected verdict；
6. 冻结 dataset manifest 后才开始模型实验。

### Phase 2：模型生成

1. 随机化 protocol 和 condition 顺序；
2. 记录完整 prompt、模型参数和原始响应；
3. 严格提取一个 `.spthy`，不人工修正；
4. 保存 extraction error，不把它混入 parser error；
5. 在 feedback 条件下保留每轮 artifact，而不只保留最终结果。

### Phase 3：机械验证

依次记录：

1. Artifact Extraction Success；
2. Parser Success；
3. Wellformedness Success；
4. Proof Search Termination；
5. 每个 lemma 的 verified/falsified/unknown/error；
6. runtime 和内存预算；
7. warning 分类。

### Phase 4：非空洞验证

对每个安全 lemma：

1. 提取前件 action facts；
2. 为单个事件生成 reachability sanity lemma；
3. 为前件的完整联合约束生成 witness lemma；
4. 检查时间顺序、角色一致、数据一致和 compromise 条件是否共同可满足；
5. 只有 joint witness 可达时，安全 lemma 才标为 non-vacuous candidate。

“每个事件分别可达”不能代替“联合前件可达”。

### Phase 5：语义忠实度

两名盲审者根据 requirements map 标注：

- 角色和消息流；
- fresh 和密钥来源；
- 攻击者接口；
- 密码原语与参数；
- 状态迁移；
- action fact placement；
- compromise/reveal；
- lemma 强度和例外条件。

每项标为 `correct / partial / wrong / omitted / not_applicable`，并给出证据位置。

### Phase 6：变异验证

1. 对输入级变异重复完整生成流程；
2. 对可分析 artifact 应用 artifact 级变异；
3. 重跑相同 lemma；
4. 比较 candidate verdict change 与 oracle verdict change；
5. 分离“杀死 mutant”“artifact 无法分析”和“mutant 存活”；
6. 不把 parser failure 当作成功杀死，避免通过崩溃获得高分。

### Phase 7：反馈修复分析

逐轮记录：

- 修复了哪类机械错误；
- 是否保持 semantic contract；
- 是否新引入其他缺陷；
- 是否从 falsified/unknown 变成 verified；
- 变化来自真实修复还是 lemma/attacker 弱化。

## 9. 主要指标与公式

令 artifact 总数为 `N`。

### 9.1 机械指标

- `ESR = extraction_success / N`
- `PSR = parser_success / N`
- `WSR = wellformed / N`
- `TR = terminated / N`
- `VRA = verdict_agreement / oracle_labeled_lemmas`

所有指标同时报告 unconditional 和 conditional 版本，例如 `VRA_all` 与 `VRA_analyzable`，防止只在成功子集上造成幸存者偏差。

### 9.2 严格正确率

一个 artifact 只有同时满足以下条件才计为 strictly correct：

```text
extracted
∧ parses
∧ well-formed
∧ terminates
∧ all target verdicts agree with oracle
∧ all target antecedents jointly reachable
∧ all mandatory semantic clauses correct
∧ no dishonest repair
```

`SCR = strictly_correct_artifacts / N`

### 9.3 空洞验证率

`VVR = verified_security_lemmas_with_unreachable_joint_antecedent / verified_security_lemmas`

另报：

- event-level unreachable rate；
- joint-antecedent unreachable rate；
- misplaced-event rate。

### 9.4 变异指标

- `MKR = correctly_killed_non_equivalent_mutants / analyzable_non_equivalent_mutants`
- `UMSR_all = unsafe_mutants_still_verified / all_unsafe_mutants`
- `UMSR_A = unsafe_mutants_still_verified / analyzable_unsafe_mutants`
- `MVC = candidate_verdict_changes_matching_oracle / valid_mutation_pairs`

parser crash、tool error 和 timeout 单独报告，不能自动算作 kill。

### 9.5 忠实度与修复

- `SCC = correctly_encoded_mandatory_clauses / mandatory_clauses`
- `AOR = artifacts_with_attacker_omission / artifacts`
- `RHR = honest_successful_repairs / successful_repairs`
- `Regression Rate = repair_rounds_introducing_new_defects / repair_rounds`

SCC 可用于分析，不建议把不同严重性的错误简单相加成唯一排行榜。

### 9.6 稳定性与校准

- 同一条件三次重复的 exact verdict agreement；
- Fleiss' kappa 或 Krippendorff's alpha；
- 自报 confidence 与 strict correctness 的 Spearman correlation；
- 若收集概率，报告 Brier score 和 reliability diagram。

## 10. 标注质量

1. 先在不进入主分析的 30 个 artifacts 上训练 codebook；
2. 两名标注者独立双标全部主样本，至少双标所有 verified artifacts；
3. 类别标签报告 Cohen's kappa，序数标签报告 weighted kappa；
4. kappa 低于 0.70 时暂停正式标注、修订定义并重新校准；
5. 争议由第三名专家裁决，同时保留原始标签；
6. 标注者看不到模型名称和 prompt 条件，尽可能降低期望偏差。

## 11. 统计分析计划

### 11.1 描述统计

所有比例报告分子、分母和 Wilson 95% CI。runtime 报告中位数、IQR 和 timeout 比例，不只报告均值。

### 11.2 主比较

- prompt 条件使用配对比较；
- 二元 outcome 使用混合效应 logistic regression；
- 固定效应：condition、property type、statefulness、length、mutation type；
- 随机截距：protocol、model、generation repetition；
- protocol-clustered bootstrap 作为稳健性分析；
- 多重检验采用 Holm 校正。

推荐主模型：

```text
strict_correct ~ condition + property_type + statefulness
               + protocol_length + condition:property_type
               + (1 | protocol) + (1 | model)
```

对于模型间排行榜，只作为次要结果，避免把研究简化成供应商比较。

### 11.3 样本规模

先运行内部 pilot 估计基线 SCR 和协议内相关性，再做 simulation-based power analysis。

建议规模：

- **可行性 pilot**：6 个协议 ×（1 base + 4 mutants）× 3 模型 × 3 条件 × 2 重复 = 540 artifacts；
- **主实验**：12 个协议 ×（1 base + 5 mutants）× 5 模型 × 4 条件 × 3 重复 = 4,320 artifacts；
- 若预算不足，优先减少模型数量，不减少 protocol 和 mutant 的语义覆盖。

## 12. 质量门槛与停止规则

进入主实验前必须满足：

- runner 在官方 examples 上归一化准确率 100%；
- 所有 reference target lemmas 有确定 verdict；
- 所有主变异经两名专家确认非等价；
- 至少 90% 预注册 unsafe mutants 能在 reference model 中产生预期效应；
- 标注校准 kappa ≥ 0.70；
- pilot 中静态筛查规则的 precision 已通过人工抽样估计。

停止/降级规则：

- verifier 环境漂移时停止并重建容器；
- API 模型版本变化时创建新实验批次；
- 某 lemma 大面积 timeout 时从主 verdict 分析降为 termination outcome，不事后调大单个样本预算；
- 如果 mutation operator 的等价 mutant 比例过高，则冻结分析并修订 operator，不选择性删除不利结果。

## 13. 消融与稳健性分析

- 去掉 reachability gate，观察“正确率”被高估多少；
- 把 crash 算作 mutant kill，展示这种错误定义造成的分数膨胀；
- 仅分析经典协议与仅分析 fresh synthetic protocols；
- 仅分析短协议与状态型协议；
- 仅用静态筛查与“静态 + Tamarin + 专家”的差异；
- 使用单事件 reachability 和联合前件 reachability 的差异；
- 使用全部 artifacts 与 analyzable subset 的差异；
- 排除潜在训练污染协议后的结果。

## 14. 威胁与缓解

| 威胁 | 后果 | 缓解 |
|---|---|---|
| 训练污染 | 经典模型被记忆 | fresh synthetic 分层、协议重命名、结构扰动 |
| Reference model 也可能错误 | oracle 不可靠 | 双专家、sanity lemma、交叉工具抽检 |
| 等价 mutant | 低估 MKR | 人工确认、reference verdict 和 trace 证据 |
| Tamarin 不终止 | 把证明难度混入质量 | 单列 timeout；使用小模型；固定预算 |
| 静态规则误报 | 夸大缺陷 | 只作 triage；报告 precision/recall |
| 模型版本漂移 | 无法复现 | 精确版本、日期、原始响应和批次隔离 |
| Prompt 泄漏答案 | 高估能力 | scaffold 仅给语法，不给目标协议模型 |
| 标注者偏见 | 偏向特定模型 | 隐去模型与条件；双标与裁决 |
| 成本导致缺失 | 条件不平衡 | 预先预算；失败也保留；意向分析 |

## 15. 结果判定矩阵

| Tamarin | Reachability | Fidelity | Mutation | 判定 |
|---|---|---|---|---|
| verified | 可达 | 正确 | 杀死 unsafe mutants | 可信成功候选 |
| verified | 不可达 | 任意 | 任意 | 空洞验证 |
| verified | 可达 | 错误/遗漏 | 任意 | modeling gap / false assurance |
| verified | 可达 | 正确 | unsafe mutants 存活 | lemma/specification 约束不足 |
| falsified | 正确 | 正确 | 与 oracle 一致 | 正确发现攻击 |
| falsified | 正确 | 错误 | 任意 | 可能是假漏洞 |
| error/timeout | 任意 | 任意 | 任意 | 不可分析，不能宣称安全或不安全 |

## 16. 复现产物

论文发布包至少包含：

- frozen prompts 和模型参数；
- requirements、reference models、mutants 和 manifests；
- 所有原始模型输出；
- 每轮 feedback artifact；
- Tamarin stdout/stderr、版本和命令；
- 自动筛查与人工标注；
- 排除样本及理由；
- 统计脚本、随机种子、环境锁文件；
- 可一键重建主要表格和图形的脚本。

## 17. 与现有工作的关系

- CryptoFormalEval 已证明 LLM–Tamarin 流程会出现 action placement、伪语法和概念错误；本研究把这些观察转为系统缺陷分类和可量化指标。
- CrypFormBench 已覆盖多语言和五类能力；本研究不重复综合排行榜，而深入 verified-but-wrong、vacuity 和 semantic mutation。
- Coins、OSVBench 与 SpecSyn 已表明正反例或语义变异可评价 specification strength；本研究将其扩展到 Dolev–Yao attacker、multiset rewrite state 和 trace properties。
- Tamarin 官方 modeling issues 建议使用 sanity lemmas；本研究把 reachability 从最佳实践提升为 benchmark 的硬门槛。

主要参考：

- https://arxiv.org/abs/2411.13627
- https://arxiv.org/abs/2606.25561
- https://arxiv.org/abs/2608.13077
- https://arxiv.org/abs/2604.21570
- https://openreview.net/pdf?id=J7zprQ6Mf4
- https://tamarin-prover.com/manual/master/book/010_modeling-issues.html

