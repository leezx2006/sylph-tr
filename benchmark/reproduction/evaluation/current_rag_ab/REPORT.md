# 当前混合 RAG 在 CrypFormBench Tamarin-generation 上的配对评测

- 任务：官方公开的全部 51 条 Tamarin generation 描述。
- 模型：`deepseek-chat`，temperature=0；每条任务分别运行无 RAG 和混合 RAG。
- 验证器：`tamarin-prover 1.12.0, (C) David Basin, Cas Cremers, Jannik Dreier, Simon Meier, Ralf Sasse, Benedikt Schmidt, 2010-2023`，单文件超时 30s。
- 评测集、旧 benchmark 和 CrypFormBench 下载副本均从 RAG 索引中硬排除。
- 所有百分比均以每组 51 条任务为分母，生成失败不会被剔除。

| 指标 | 无 RAG | 混合 RAG | 配对提升 | 95% bootstrap CI | McNemar p |
|---|---:|---:|---:|---:|---:|
| 完整代码生成率 | 92.2% | 90.2% | -2.0 pp | [-13.7, +9.8] pp | 1.0000 |
| 通过解析并进入验证率 | 13.7% | 49.0% | +35.3 pp | [+17.6, +52.9] pp | 0.0005 |
| 无 warning 完成分析率 | 3.9% | 3.9% | +0.0 pp | [-7.8, +7.8] pp | 1.0000 |
| 已验证 exists-trace 率 | 2.0% | 2.0% | +0.0 pp | [-5.9, +5.9] pp | 1.0000 |

## Tamarin 状态

- 无 RAG：`{'parse_error': 40, 'wellformed_error': 5, 'analyzed': 2, 'generation_error': 4}`
- 混合 RAG：`{'wellformed_error': 19, 'timeout': 4, 'parse_error': 21, 'generation_error': 5, 'analyzed': 2}`

## 解释边界

公开 artifact 没有完整逐样本语义标签和原始验证日志，因此这些结果衡量生成代码能否进入并完成真实 Tamarin 验证。
即使 lemma 显示 verified，也仍可能存在空洞证明或协议建模偏差，不能直接称为完整语义正确率。
