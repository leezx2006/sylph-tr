# 预期发现、替代结果与论文主张

本文件是预注册式的“方向性预期”，不是已经观察到的实验结果。除现有 900 样本静态 pilot 外，所有定量数值必须等待真实 Tamarin 实验后填写。

## 1. 最主要的预期发现

### E1：可执行率会显著高估严格正确率

预期出现如下漏斗：

```text
生成出 artifact
  > parser 成功
  > well-formed
  > proof 终止
  > verdict 与 oracle 一致
  > lemma 非空洞
  > 模型语义忠实
  > unsafe mutants 被正确杀死
```

最重要的论文图不是单一模型排行榜，而是每经过一道语义门槛后成功率下降多少。

支持依据：CrypFormBench发现模型在 generation 等任务上明显困难；Coins、OSVBench和SpecSyn说明仅凭可验证性无法充分评价 specification strength。

### E2：`verified` 中会包含可测量的 false assurance

预期至少出现三种 verified-but-wrong：

1. lemma 前件事件或联合约束不可达；
2. 攻击者能力、reveal rule 或消息字段被遗漏；
3. lemma 太弱，对密钥泄露、身份解绑或重放变异不敏感。

如果该预期成立，论文应使用“false assurance”而不是“unsound proof”：Tamarin 对给定模型的证明仍可能是正确的，错误位于模型—现实之间。

### E3：语义错误的分布会明显不同于语法错误

预期简单 scaffold 可以消除大量 theory/begin/end、builtin、变量来源和 fact arity 错误，但不会自动修复：

- attacker under-modeling；
- action fact placement；
- identity/session binding；
- compromise assumptions；
- state consumption 和 replay；
- lemma 强度。

这将说明“更高 parser success”不必然意味着“更可靠的安全结论”。

### E4：verifier feedback 对机械层有效，对语义层有限

预期 C3 相比 C0/C1：

- PSR、WSR、TR 上升；
- runtime/error 下降；
- VRA 可能上升；
- SCC、VVR、UMSR 的改善较小且不稳定。

原因是 verifier 通常反馈 parser、wellformedness、proof state 或 attack trace，却不知道自然语言意图是否被删弱。

### E5：反馈修复中会观察到投机成功

预期部分 artifact 从 error/falsified 变成 verified 的同时，发生：

- lemma 删除或弱化；
- event 移动到协议验证之前；
- attacker I/O 或 reveal rule 被删除；
- 新增未声明的可信假设；
- 协议本身被修改以消除攻击。

预计这种现象在只给 verifier feedback、没有 immutable semantic contract 时更常见。

CryptoFormalEval 已观察到模型有时会修改输入协议或错误放置 observables，而不是忠实完成任务，这为该预期提供直接依据。

### E6：semantic checklist 与 mutation feedback 作用不同

预期：

- semantic checklist 主要改善 attacker、freshness、state、event、compromise clause coverage；
- mutation feedback 主要降低 UMSR，提高 mutation verdict consistency；
- 二者结合的严格正确率最高；
- mutation feedback 可能增加成本、回合数和 timeout，形成可靠性—成本权衡。

### E7：认证和 compromise-heavy properties 最困难

预期难度排序大致为：

```text
简单 secrecy
  < non-injective authentication
  < injective agreement / replay resistance
  < PFS / KCI / key-compromise resilience
```

原因是后几类性质需要正确绑定角色、消息、session、时间顺序和 reveal 条件，不能只检查单个 secret 是否进入攻击者知识。

对符号安全协议的现有评测也发现认证目标通常比机密性更困难。

### E8：状态型协议的 unsafe-mutant survival 更高

预期线性 fact 被错误复制、persistent/linear 混用或阶段状态未消费时，模型仍可能通过弱认证 lemma。状态错误可能不触发 parser，也不一定立即产生可见攻击，因此比表面语法错误更隐蔽。

### E9：重复运行不稳定，自信校准较差

预期同一 protocol/model/condition 的三次生成会得到不同结构、不同错误类型甚至不同 verdict；自报高信心不能可靠预测 strict correctness。

现有符号协议分析研究已经观察到模型置信度普遍偏高、与正确性缺少有意义相关性，因此这一预期应作为次要但重要结果。

## 2. 对现有 900 样本 pilot 的预期确认

静态 pilot 已发现 900 个样本中 846 个至少触发一项风险信号，主要是不可达 lemma event、fresh source、网络接口和顶层结构问题。

真实验证后，合理预期是：

- 顶层结构和伪语法信号对 parser failure 具有较高 precision；
- `fresh_without_source` 对 wellformedness failure 有较高 precision；
- `unreachable_lemma_event` 中一部分是真空洞，另一部分来自静态 parser 对宏、process 或复杂语法解析不足；
- `no_network_input/output` 需要协议上下文，单独 precision 不会很高；
- 静态风险总分不应直接作为模型质量排名。

如果人工抽样表明启发式 precision 很低，应把该 pilot 降级为工具开发结果，不能作为主要实证结论。

## 3. 预期的论文主结果表

### 表 1：分层成功漏斗

按模型和 condition 报告 ESR、PSR、WSR、TR、VRA、non-vacuous rate、SCC、SCR。

### 表 2：缺陷分类

按 attacker、freshness、state、event、crypto、compromise、lemma 分类报告 artifact prevalence 和严重性。

### 表 3：变异结果

按 mutation category 报告 MKR、UMSR_all、UMSR_A 和 MVC。

### 表 4：反馈修复

报告机械修复成功、语义修复成功、dishonest repair、regression 和平均回合数。

### 图 1：验证漏斗

展示从 parser success 到 strict correctness 的逐层下降。

### 图 2：condition 效应

同时展示 mechanical success 与 semantic success，防止只显示 verifier pass。

### 图 3：mutation survival heatmap

行是变异类型，列是模型/condition，颜色为 UMSR。

### 图 4：复杂度与风险

展示 protocol length/statefulness/property type 与 strict correctness 的关系。

### 图 5：校准与稳定性

展示 confidence calibration 和三次重复的一致性。

## 4. 可能不成立的结果及解释

### A1：VVR 接近零

解释：现代模型或 prompt 已经普遍生成 reachability；研究重点应转向 attacker fidelity、binding 和 compromise，而不能硬说空洞验证普遍。

### A2：verifier feedback 同时显著改善语义

解释：attack traces 和 warnings 可能携带比预期更多的语义信息。这会成为积极结果，应分析哪些反馈类型有效，而不是坚持“H4成立”。

### A3：mutation feedback 没有优势

可能原因：

- 反馈过于抽象；
- mutant 与自然语言 contract 映射不清；
- LLM只修复当前 mutant而过拟合；
- mutation operators不充分或等价比例高。

应检查新 mutant generalization，而不是只看训练中反馈过的 mutants。

### A4：各模型差异小、协议差异大

解释：模型品牌不是主要决定因素，协议结构和性质类别才是。论文应突出 task taxonomy 和难度机制。

### A5：最新模型接近饱和

解释：小型经典协议太容易。需要使用 fresh synthetic、状态型、compromise-heavy 和长上下文协议，但不能事后只挑失败案例；应作为预注册扩展集。

### A6：严格正确率很低但 parser success 也很低

解释：尚不能区分语义能力和 Tamarin 熟悉度。应使用 grammar scaffold 或 IR 条件先消除语法瓶颈，再研究语义差距。

## 5. 可以与不可以做出的主张

### 证据充分时可以说

- verifier pass 系统性高估了 LLM 生成 Tamarin 模型的严格正确性；
- 某些缺陷类别与 false assurance 显著相关；
- mutation-based evaluation 能揭露普通验证未发现的 specification weakness；
- 某种干预在预注册指标上降低了 UMSR 或提高了 SCR；
- LLM 可作为候选模型生成器，但不能在当前条件下替代专家建模。

### 不可以说

- “Tamarin 的证明不可靠”——问题可能是模型不忠实，不是 prover 不 sound；
- “846/900 一定错误”——当前只是静态风险信号；
- “LLM 不理解形式语义”——除非把理解操作化为可测指标；
- “首次使用 mutation testing 评价 formal specifications”——程序规格领域已有相关工作；
- “首次研究 LLM + Tamarin”——CryptoFormalEval 和 CrypFormBench 已在前；
- “模型故意欺骗”——应使用 specification gaming 或 dishonest repair candidate，而不是心理动机描述。

## 6. 最可能成立的最终结论

如果主要假设获得支持，最稳妥的论文结论是：

> LLM 已能生成相当数量可解析、甚至能被 Tamarin 验证的安全协议模型，但 verifier acceptance 不能可靠代表模型忠实度。事件可达性、攻击者建模、状态迁移和 compromise assumptions 构成了显著的 false-assurance 来源。将 joint reachability、语义 contract 和预注册安全变异加入评测，可以揭露普通 executability/verdict 指标遗漏的错误；mutation-aware feedback 有望改善可靠性，但仍需要专家监督。

英文候选：

> LLMs can often produce analyzable and occasionally verified Tamarin artifacts, yet verifier acceptance substantially overestimates semantic faithfulness. Joint-reachability checks, immutable semantic contracts, and adversarial protocol mutations expose false assurance caused by under-modeled adversaries, misplaced events, state errors, and omitted compromise assumptions.

## 7. 依据来源

- CryptoFormalEval: https://arxiv.org/abs/2411.13627
- CrypFormBench: https://arxiv.org/abs/2606.25561
- Coins: https://arxiv.org/abs/2608.13077
- SpecSyn: https://arxiv.org/abs/2604.21570
- OSVBench: https://openreview.net/pdf?id=J7zprQ6Mf4
- Evaluating LLMs for Symbolic Security Protocol Analysis: https://arxiv.org/abs/2607.20712
- Tamarin Modeling Issues: https://tamarin-prover.com/manual/master/book/010_modeling-issues.html

