# 消息遗漏与原文定位实验

16 个协议片段共选定 54 条消息。从原文对应草案逐次删去一条，SylphTR 新增了 23 次准确定位的待审问题。事先指定的 16 个末条删除包含在这 54 次测量中，其中 5 次得到准确定位。[扩大实验报告](expanded-results.md) · [可下载的 HTML 报告](expanded-results.html)

| 文档 | 内容及数据 |
| --- | --- |
| [实验设计](design.md) · [HTML 版](design.html) | 研究问题、计分、对照条件和待验证主张。 |
| [五条消息先导对照](pilot.txt) | 一个自拟片段的两种写法。[SylphTR 结果](data/pilot-localization.json) · [AutoSM 结果](data/pilot-knowledge.json) |
| [原文逐项删除](single-deletions.txt) | 16 个选段与 54 次单消息删除。[已选消息、行号与原文](data/selected-messages.csv) · [逐次删除数据](data/single-deletions.csv) · [原文条件汇总](data/original-text-deletions.json) |
| [原文识别检查](source-recognition.txt) | 18 份基准的候选计数和文件哈希，另含六个选段的人工行级核读。[逐协议计数](data/source-screen.json) · [行级核读](data/source-spot-check.json) |
| [真实草案知识诊断](natural-drafts.txt) | 18 份已生成草案与 38 项历史偏差的复核。[逐协议计数](data/natural-drafts-protocols.csv) · [逐项核读](data/natural-drafts-witnesses.json) · [汇总](data/natural-drafts-summary.json) |

扩大实验还记录了符号化箭头和英文改写的[逐协议、逐条件结果](data/paired-protocol-results.csv)，以及模型从四份原文中直接抽取引文的[试测结果](data/cli-trials.csv)。原始说明文末的复核路径对应工作归档，本页链接指向此次发布的测量记录。
