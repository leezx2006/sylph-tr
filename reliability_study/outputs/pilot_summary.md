# CrypFormBench Tamarin 生成样本：静态筛查试点

> 重要：下表是启发式风险信号，不是 Tamarin 验证结论，也不是模型真实错误率。

| 模型 | 样本 | 有信号 | 含严重信号 | 平均风险分 |
|---|---:|---:|---:|---:|
| claude-3-5-sonnet-coder | 100 | 79 | 58 | 35.20 |
| deepseek-coder | 100 | 97 | 72 | 39.86 |
| deepseek-r1-250528 | 100 | 90 | 64 | 34.58 |
| gemini-2.5-pro-exp-03-25 | 100 | 100 | 18 | 44.15 |
| glm-4-airx | 100 | 100 | 4 | 40.98 |
| gpt-4o | 100 | 99 | 38 | 40.81 |
| gpt-4o-mini | 100 | 100 | 1 | 38.69 |
| grok-3-re | 100 | 86 | 63 | 28.40 |
| llama4-maverick-instruct-basic | 100 | 95 | 50 | 34.91 |

## 总体信号

- 样本数：900
- 至少一项信号：846
- 高频信号：

  - `unreachable_lemma_event`: 948
  - `fresh_without_source`: 423
  - `no_network_input`: 389
  - `missing_begin`: 367
  - `no_network_output`: 363
  - `missing_end`: 343
  - `no_lemma`: 342
  - `missing_reachability_lemma`: 340
  - `missing_theory`: 334
  - `lemma_without_trace_event`: 220

## 下一步确认流程

1. 用真实 `tamarin-prover` 分离 parser failure、wellformedness failure、timeout 与 verified/falsified。
2. 对 lemma 事件做可达性 sanity lemma；不可达事件对应的安全证明标为空洞候选。
3. 对通过模型注入受控语义变异，计算 mutation kill rate 和 unsafe-mutant survival rate。
4. 抽样双人盲审，报告一致率与 Cohen's kappa，并校准静态规则的 precision/recall。
