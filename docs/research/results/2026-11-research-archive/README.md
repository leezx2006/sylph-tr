# Sylph-TR 实验报告与结果图

本页汇集 2026 年 11 月 24 至 26 日这组协议建模实验的报告、论文插图和可下载结果。18 个 AutoSM 开发协议和后续 8 个新协议族采用了不同的解译交付条件，应分别阅读。

## 实验报告

| 研究问题 | 报告与材料 |
| --- | --- |
| 解译计划和检索各对首稿有多大影响？ | [18 个协议、四种配置的消融报告](../autosm18-module-ablation-20261125/README.md) · [72 份首稿的逐协议结果](../autosm18-module-ablation-20261125/protocol-results.csv) · [配对效应](../autosm18-module-ablation-20261125/paired-effects.csv) |
| 开发集上的原文保留率如何？模块收益能否迁移到新协议？ | [三项补充实验完整报告](reports/supplement/README.md) · [实验方案](reports/supplement/design.md) |
| RAG 库中的规则、函数声明和等式声明如何重叠？哪些片段被送入生成器？ | [2,658 个来源模型的分类报告](../autosm18-module-ablation-20261125/rag-classification/README.md) · [逐模型分类](../autosm18-module-ablation-20261125/rag-classification/models.csv) · [实际检索位置](figures/additional-en/retrieval-exposure.csv) |
| Sylph-TR 和 AutoSM 的检查能定位哪些遗漏？ | [对照实验报告、设计与分项记录](reports/omission/README.md) · [54 次消息删除的结果](figures/additional-en/omission-coverage.csv) |
| V8 LoRA 的训练样本和监控集覆盖了什么？ | [训练样本质量审计](reports/v8-quality/README.md) · [按家族划分的监控集重合度](figures/additional-en/lora-monitor-families.csv) |
| 历史管线的生成、验证与修复结果如何？ | [各管线的分项报告与历史图](reports/historical/README.md) · [英文完整报告 PDF](../autosm18-20261124/Experimental_Results.pdf) · [实验一 PDF](../autosm18-20261124/experiment-1.pdf) · [实验二 PDF](../autosm18-20261124/experiment-2.pdf) |
| 哪些实例和已执行检查支持建模方法的设计？ | [方法贡献报告的正文、PDF 和 Word](reports/contributions/README.md) · [三项已验证的协议建模改进](reports/contributions/verified-improvements.md) |

开发集单次首稿实验中，固定生成器后，严格加载通过数从仅原文的 7/18 增至双开的 13/18。后续预登记的新协议实验使用自动解译；加入自动解译的严格加载率变化为 −27.08 个百分点。两批实验的协议、计划交付过程和重复次数见各自报告。[开发集消融](../autosm18-module-ablation-20261125/README.md) · [新协议与检索对照](reports/supplement/README.md)

## 结果图与下载

[逐张浏览全部 23 组图](figures/README.md) · [带英文图注的三页排版预览](figures/paper-en/figure-proof.pdf) · [历史结果图](reports/historical/README.md)

| 图集 | 内容 | 下载 |
| --- | --- | --- |
| 中文图 | 消融、配对变化、检索库分类、验证阶段、生成成本、LoRA 监控和遗漏对照 | [7 组 PNG 和 PDF](downloads/sylph-tr-figures.zip) |
| 英文论文图 | 6 幅正文图，另附主图的两个独立面板 | [论文图与 LaTeX 图注](downloads/sylph-tr-paper-figures-en.zip) |
| 配对结果与统计分布 | 通过状态流图、四组结果模式、通过率变化的重采样分布 | [3 组图与源数据](downloads/sylph-tr-editorial-figures.zip) |
| 高密度消融主图 | 逐协议验证阶段、通过率效应及其区间、额外输入 token 的分布 | [双栏主图与复算数据](downloads/ablation-overview.zip) |
| 四项扩展分析 | 遗漏定位、检索来源与复用、LoRA 数据重合、历史修复轮次和证明结局 | [4 组图、6 份 CSV 和绘图脚本](downloads/additional-figures-and-data.zip) |

![18 个协议的验证阶段、严格加载率变化与首稿输入成本](figures/dense-en/ablation-overview.png)
