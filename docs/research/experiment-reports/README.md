# Sylph-TR 实验报告总目录

本次核对截至 2026 年 11 月 26 日。725 条来源记录对应 **674 个可直接打开的文件**，其中正文、分册及综合报告载体 359 个，单列机读结果 89 个，附表、图件及其他配套材料 226 个。原有路径复用 90 个，本目录补充 584 个。相同内容可以服务于多份报告；这些数目按文件计算，同一份实验的中英文稿、PDF、Word 和数据表有各自的记录。

## 常用报告

| 研究问题 | 报告 |
| --- | --- |
| 六视图如何组织英文协议要求？ | [六视图与 AutoSM 中间表示的比较](files/artifacts/protocol-view-comparison-20261109/research_report_zh.pdf) |
| 18 个描述如何逐句标注？ | [逐句分析附录](files/output/reports/autosm-linguistic-analysis/autosm-complete-sentence-analysis.pdf) |
| DeepSeek 生成的 λ-DSL 出现了哪些偏差？ | [复现论文](files/artifacts/autosm18-lambda-deepseek-20261119/paper/AutoSM_semantic_fidelity.pdf) |
| 如何逐协议复核这批偏差？ | [评委附录，含 λ-DSL 行号与标注](files/artifacts/autosm18-lambda-deepseek-20261119/judges/annotated_review.pdf) |
| 实验一、二、三如何交接？ | [英文原合订本](../results/autosm18-20261124/Experimental_Results.pdf) |
| 直接生成、返修和 V8 怎样计分？ | [V8 逐协议评分](files/artifacts/autosm18-v8-crypformbench-scores-20261124/V8-CrypFormBench%E8%AF%84%E5%88%86.xlsx) |
| 六视图与检索分别起什么作用？ | [18 个协议、四种条件的首稿消融](files/artifacts/autosm18-module-ablation-20261125/%E7%BB%93%E6%9E%9C%E6%8A%A5%E5%91%8A.md) |
| 开发集的结果在新协议中怎样变化？ | [开发集复核与新协议补充报告](files/artifacts/supplement-20261125/README.md) |
| 签名挑战响应的受限返修表现如何？ | [早期真实返修试运行](files/artifacts/requirement-repair-live-pilot-20261020-174704/%E5%AE%9E%E9%AA%8C%E6%8A%A5%E5%91%8A.txt) |
| 竞赛报告如何陈述实验？ | [正式实验章与验证附录](files/competition/competition-report-experimental-chapter-and-appendices.pdf) |
| V8 的训练结果来自哪一阶段？ | [V8 训练曲线与协议族补充](files/competition/v8-training-and-protocol-families.pdf) |

## 分主题查阅

| 目录 | 正文与分册 | 机读结果 | 附表与材料 |
| --- | ---: | ---: | ---: |
| [协议解译、候选生成与评分](catalog/topic-01.md) | 43 | 6 | 24 |
| [协议语料、六视图与 λ-DSL](catalog/topic-02.md) | 16 | 4 | 28 |
| [形式化检查与证明](catalog/topic-03.md) | 8 | 9 | 7 |
| [微调、训练语料与样本质量](catalog/topic-04.md) | 211 | 60 | 121 |
| [检索与知识库](catalog/topic-05.md) | 7 | 1 | 2 |
| [消融、复核与补充实验](catalog/topic-06.md) | 5 | 0 | 23 |
| [综合实验与工程验证](catalog/topic-07.md) | 45 | 1 | 7 |
| [需求保持、诊断与返修](catalog/topic-08.md) | 24 | 8 | 14 |

## 数据口径与核对记录

- AutoSM 的 18 个协议在方法开发中使用过。单列的补充报告保留 8 个新协议族的交付条件、模型评阅和人工裁决状态。
- 历史性质级评分与整份模型评分的分母和正类不同。41.59 属于六视图、计划和 RAG 条件下的 GPT-6.2 文件级评测，V8 LoRA 的结果在独立行中登记。
- 11 月的 λ-DSL 偏差明细和精简表使用同一批 38 条判定。早期 V8 训练记录、数据集版本与模型检查点分别登记。语料构建的累计数量不能跨版本求和。

逐条来源、发布路径、内容变更说明及 SHA-256 见[机器清单](manifest.json)。[遗漏核查](AUDIT.md)列出了核对范围、历史压缩包和仍然缺少正文的阶段。
