# 相关工作与研究空位（检索截至 2026-08-20）

## 直接相关

| 工作 | 已解决问题 | 与本研究的边界 |
|---|---|---|
| CrypFormBench (2026) | 700 个实例、7 种验证语言，评测 interpretation/generation/completion/transformation/correction | 当前 D 盘项目即其代码与数据；重点是综合能力和 executability，不专门估计 verified-but-semantically-wrong |
| CryptoFormalEval (2024) | LLM agent 与 Tamarin 交互，在人工构造的脆弱协议中寻找漏洞 | 已观察到 event placement、伪语法和概念错误；目标是漏洞发现，不是系统的 specification faithfulness/mutation score |
| LLM-PF (2026) | 从 RFC/自然语言经中间表示生成协议流与形式模型 | IR 路线与本文互补；本文关注输出模型和 lemma 是否对语义变异敏感 |

## 方法学邻域

| 工作 | 可借鉴点 |
|---|---|
| Coins / How Powerful Are LLMs in Generating Formal Program Specifications? (2026) | 用可信测试案例实例化候选 specification，避免只看“能否证明”；对应本研究的预注册协议变异 |
| Talk is Cheap, Logic is Hard (2026) | 自动生成测试可揭露原本会被接受的错误 formalization；支持 mutation-based validation |
| OSVBench (2026) | 把完整 specification generation 作为状态/迁移综合任务，强调长上下文与规格完整性 |
| Tamgram (2024) | 对 Tamarin 高层前端到 multiset rewrite 给出 sound/complete 翻译；表明 IR/DSL 可以降低状态建模负担 |
| SAPIC+ (USENIX Security 2022) | 单一前端到 Tamarin/ProVerif/DeepSec 的 sound translation；可作为后续跨验证器对照 |

## 研究空位

当前最清晰、也最可证伪的空位是：

> 对 LLM 生成的安全协议模型，系统测量“验证器通过但自然语言意图没有被忠实表达”的比例，并用预注册语义变异测试模型/lemma 是否真正约束了目标行为。

本研究不宣称静态规则能证明模型错误。静态规则只筛查高风险样本；最终证据链必须同时包含真实 Tamarin 运行、reachability sanity lemma、变异响应，以及专家盲审。

## 一手资料

- CryptoFormalEval: https://arxiv.org/abs/2411.13627
- CrypFormBench: https://arxiv.org/abs/2606.25561
- Tamgram: https://arxiv.org/abs/2408.13138
- Coins: https://arxiv.org/abs/2608.13077
- Talk is Cheap, Logic is Hard: https://arxiv.org/abs/2603.17193
- Tamarin selected publications: https://tamarin-prover.com/publications.html
- SAPIC+: https://www.usenix.org/conference/usenixsecurity22/presentation/cheval
