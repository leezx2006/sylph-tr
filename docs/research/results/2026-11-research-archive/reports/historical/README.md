# AutoSM-18 历史实验报告与原图

这批实验于 2026 年 11 月 24 日汇总，覆盖需求解译、计划交接、Tamarin 模型生成、文件判定与反馈修复。不同配置使用的模型、协议准入条件和评分单位有所差异。11 月 25 日固定生成器的四组消融另有独立报告。[历史实验总报告（英文 PDF）](../../../autosm18-20261124/Experimental_Results.pdf) · [三项实验的设计与结论（中文）](../../../../autosm18-three-experiments-zh.md) · [四组消融](../../../autosm18-module-ablation-20261125/README.md)

## 论文图表

| 历史实验 | 图 | 配套表 |
| --- | --- | --- |
| 英文原文到解译和交接 | [PNG](figures-en/fig1-representation.png) · [PDF](figures-en/fig1-representation.pdf) · [SVG](figures-en/fig1-representation.svg) | [数据](../../../autosm18-20261124/representation.csv) · [LaTeX](figures-en/table1-ir-evidence.tex) |
| 18 个协议的模型生成和验证结果 | [PNG](figures-en/fig2-protocol-outcomes.png) · [PDF](figures-en/fig2-protocol-outcomes.pdf) · [SVG](figures-en/fig2-protocol-outcomes.svg) | [数据](../../../autosm18-20261124/generation.csv) · [LaTeX](figures-en/table2-generation.tex) |
| 已编辑草稿的修复前后变化 | [PNG](figures-en/fig3-repair-transitions.png) · [PDF](figures-en/fig3-repair-transitions.pdf) · [SVG](figures-en/fig3-repair-transitions.svg) | [数据](../../../autosm18-20261124/repair.csv) · [LaTeX](figures-en/table3-repair.tex) |

[术语、模型设置和计分单位（英文）](figures-en/experiment-notes.md) · [实验一独立 PDF](../../../autosm18-20261124/experiment-1.pdf) · [实验二独立 PDF](../../../autosm18-20261124/experiment-2.pdf)

中文分析给出同口径的文件级生成分和逐协议留一分析。在这批历史运行中，移除 Otway–Rees 后，直接生成与计划条件下生成的文件级分数相同。[中文报告（PDF）](analysis-zh/experimental-analysis.pdf) · [PNG](analysis-zh/protocol-modeling.png) · [矢量 PDF](analysis-zh/protocol-modeling.pdf) · [SVG](analysis-zh/protocol-modeling.svg) · [18 次留一重算](analysis-zh/deletion-sensitivity.csv)

## 各配置的实验报告

| 评测配置 | 报告与逐项结果 |
| --- | --- |
| GPT-6.2 Sol 复现 AutoSM 解译流程 | [16 个实际尝试协议](experiments/autosm-sol.md) |
| GPT-6.2 Sol 直接生成 Tamarin | [18 个协议的生成及性质评分](experiments/direct-sol.md) · [与 AutoSM 的逐协议对照](experiments/direct-sol-comparison.md) |
| GPT-6.2 Astra 根据计划和检索上下文生成，再返修 | [首稿与修复后整文件判定](experiments/astra-verification-repair.md) · [Astra 与 V8 逐协议评分工作簿](experiments/astra-v8-protocol-scores.xlsx) |
| 审校后的六视图输入与 V8 生成 | [结构准入、生成结果与原文抽查](experiments/reviewed-plans-v8.md) |
| V8 结构检查和独立校订回放 | [18 个协议的逐项结果](experiments/v8-generation.md) |
| V8 的 CrypFormBench 文件级评分 | [逐协议评分与评分依据（Excel）](experiments/v8-crypformbench.xlsx) · [逐协议 CSV](experiments/v8-crypformbench.csv) |

跨运行工作簿同时列出共同协议和各自全样本的分数，并保留原实验的逐条性质评分及计分口径。主表前六行限定同一批 12 个有参考标签的协议。[完整工作簿](cross-run/protocol-comparisons.xlsx) · [同口径汇总图](cross-run/summary.png) · [历史性质评分图](cross-run/historical.png)

协议建模改进另有两份案例分析。[三项已验证的改进](../contributions/verified-improvements.md) · [技术挑战与方法贡献](../contributions/technical-contributions.md)
