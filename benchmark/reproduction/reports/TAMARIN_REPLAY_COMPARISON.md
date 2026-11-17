# CrypFormBench Tamarin 真实回放

- 输入：Claude-3.5-Sonnet-Coder / generation / SPTHY，共 100 个官方模型输出。
- 完整性：100/100 个回放文件的 SHA-256 与提取 manifest 一致。
- 工具：`tamarin-prover 1.12.0, (C) David Basin, Cas Cremers, Jannik Dreier, Simon Meier, Ralf Sasse, Benedikt Schmidt, 2010-2023`
- 命令：`tamarin-prover candidate.spthy --quit-on-warning --prove`，单文件超时 30s，4 路并发。

| 观测 | 数量 |
|---|---:|
| 无 warning 完成 | 5 |
| 良构检查失败 | 18 |
| 解析失败 | 75 |
| 超时 | 2 |
| 工具错误 | 0 |
| 解析已接受或进入超时 | 25 |

官方聚合文件记录 `num_analysis=24`、`num_timeout=2`；真实回放得到可进入 Tamarin 后续阶段或超时的文件 25 个、超时 2 个，分别相差 +1 和 +0。

发布仓库没有逐样本期望标签、原始 Tamarin 日志和真实 adapter 命令，因此不能从公开材料诚实恢复同一套 TP/TN/FP/FN。本结果验证的是发布候选在 Tamarin 1.12.0 下的覆盖率与可执行路径，不把近似覆盖率当作语义正确率。
