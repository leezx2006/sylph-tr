# CrypFormBench 复现层

复现分为两个层次：

1. **Artifact-level reproduction**：审计发布数据，并从 `calculated_results/*.json` 独立重算论文公式和排行榜。
2. **Verifier replay**：从 `model_outputs` 提取真实 SPTHY 候选，交给本机或虚拟机中的真实 `tamarin-prover` 执行。

两层证据不能混用。第一层证明“公开计数可否推出论文结果”；第二层证明“发布的模型输出在当前 Tamarin 版本下是否可解析/良构”。由于发布数据没有完整的逐样本期望标签和原始 Tamarin 日志，第二层不能诚实地重建全部 TP/TN/FP/FN。

## 命令

```powershell
python tools/crypformbench/reproduce.py audit
python tools/crypformbench/reproduce.py score
python tools/crypformbench/reproduce.py extract-tamarin
```

真实验证结果写入 `tamarin/<model_task>/verification/`，至少应包含工具版本、超时、逐文件状态、源码 SHA-256 和日志。

