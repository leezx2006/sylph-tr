# 研究方案：LLM 生成 Tamarin 模型的语义可靠性

## 核心命题

验证器只能判断“形式模型是否满足形式化 lemma”，不能自动保证模型忠实于自然语言协议。研究对象因此不是单纯的代码可执行率，而是从自然语言意图到 Tamarin trace semantics 的忠实度，以及验证通过是否产生了错误安全感。

## 研究问题

- RQ1：parser 通过、Tamarin 终止、lemma verified 与专家判断“语义忠实”之间有多大差距？
- RQ2：哪些缺陷最容易造成 verified 但错误的结论：攻击者弱化、事件不可达、状态错误、密码原语错误，还是 compromise 条件遗漏？
- RQ3：在受控语义变异下，模型和 lemma 能否观察到预期的 verdict 变化？
- RQ4：语法文档、语义清单、verifier feedback、mutation feedback 分别能提升哪一类指标？

## 假设

- H1：仅报告 executability 会显著高估模型质量。
- H2：事件不可达和攻击者接口缺失是“假安全证明”的主要来源。
- H3：verifier feedback 主要修复语法和 wellformedness；语义清单与 mutation feedback 才能显著提高忠实度。
- H4：长协议、状态型协议和 compromise-heavy properties 的 unsafe-mutant survival rate 更高。

## 实验单元

第一阶段采用 10 个小型、人工可审计的 Tamarin reference models，覆盖：

- 对称加密、公共密钥认证、签名、Diffie-Hellman；
- secrecy、non-injective agreement、injective agreement、forward secrecy；
- 无状态、线性状态、persistent state、key reveal。

每个 reference model 生成 5–8 个单一变异，且预先登记“期望不变量/期望 verdict”。避免直接从 TLS、Signal 等大型模型开始，因为大模型中的证明搜索失败会与模型质量混杂。

## 变异算子

| 类别 | 变异 | 预期效应 |
|---|---|---|
| 新鲜性 | 删除 `Fr(~n)`、复用 nonce | replay/freshness 性质应失败，或 wellformedness 失败 |
| 网络 | 明文 `Out(m)`、`Out(k)` | secrecy 应失败 |
| 攻击者 | 删除 `Out`/`In`、删除 reveal rule | 可能产生虚假安全 |
| 事件 | 重命名/移动 action fact | lemma 可能空洞 verified |
| 状态 | 复制已消费的线性 fact | replay/重复认证路径出现 |
| 身份绑定 | 从签名/MAC payload 删除对端身份 | agreement 应失败 |
| 密码理论 | 错误 builtin、错误等式或参数顺序 | parser/wellformedness/语义不一致 |
| compromise | 删除例外条件或 reveal action | PFS/KCI 结论失真 |

## Prompt 条件

采用被试内设计；输入协议、采样参数和模型版本固定，顺序随机化。

1. Base：自然语言协议与安全目标。
2. Grammar：附最小 Tamarin 语法模板。
3. Semantic checklist：要求逐项声明 fresh、attacker I/O、state consumption、events、compromise assumptions。
4. Verifier loop：最多 3 次 Tamarin stdout/stderr 反馈。
5. Mutation loop：额外反馈未被杀死的预注册变异。

## 指标

- Parse Success Rate：Tamarin parser 成功比例。
- Wellformedness Success Rate：通过事实 arity、变量来源等检查的比例。
- Termination Rate：预算内完成证明搜索的比例。
- Reference Verdict Agreement：与人工 reference model 的每个 lemma verdict 一致率。
- Event Reachability Coverage：安全 lemma 前件事件能由 exists-trace sanity lemma 到达的比例。
- Semantic Clause Coverage：协议需求清单中被正确编码的条款比例。
- Vacuous Verification Rate：verified 的安全 lemma 中，前件事件不可达或约束自相矛盾的比例。
- Mutation Kill Rate：应改变安全结论的变异中，被模型/lemma 观察到改变的比例。
- Unsafe-Mutant Survival Rate：已知不安全变异仍显示 verified 的比例，越低越好。
- Repair Honesty：修复时没有删弱 lemma、事件或攻击者能力的比例。

所有比例报告 Wilson 95% 置信区间；模型比较使用按 protocol 和 seed 分层的 bootstrap。多模型、多条件检验使用 Holm 校正。

## 人工标注

两名了解 Tamarin 的标注者独立评审，每个 artifact 至少双标。先在 30 个样本上校准 codebook，再正式标注。报告 Cohen's kappa；争议由第三人裁决。自动静态信号只用于抽样和预标注，不能代替专家语义判断。

## 复现与防污染

- 固定模型的 provider、精确版本、日期、temperature、seed、token budget 和完整 prompt。
- 保存原始输出、Tamarin 版本、命令、stdout/stderr、timeout、SHA-256。
- canonical protocol 与 fresh synthetic protocol 分层报告，降低训练污染影响。
- 在分析前冻结 `dataset_manifest.json`、变异期望和统计分析计划。

## 阶段性规模

- Pilot：1 个 seed、5 个变异、现有 900 个输出的静态筛查。
- Phase A：10 个协议 × 6 个变异，验证指标与标注规范。
- Phase B：5 个模型 × 4 个 prompt 条件 × 10 个协议 × 3 次重复，共 600 次生成；变异验证另计。
- Phase C：扩展到 ProVerif 或 SAPIC+，只在 Tamarin 结论稳定后开展跨语言比较。

## 成功判据

研究的最低可发表贡献不是“某模型得分最高”，而是：

1. 一个预注册、可复现的语义变异数据集；
2. 一组能区分 executable 与 semantically faithful 的指标；
3. 至少一项对 unsafe-mutant survival rate 有统计显著改善的干预；
4. 对启发式静态规则给出经专家标注校准的 precision/recall。
