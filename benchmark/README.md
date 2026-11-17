# 当前 Benchmark：CrypFormBench

本目录现在承载论文 *CrypFormBench* 的可审计复现。官方仓库快照与本项目生成的复现证据严格分离，避免修改上游数据或把占位代码误认为真实验证结果。

## 目录

- `upstream/`：官方仓库在提交 `b5540654533dbb7a491ece75e50c8da67defc604` 的只读式源码快照，不含嵌套 `.git`。
- `reproduction/reports/`：数据完整性审计、论文评分重算、CSV/JSON 机器可读证据。
- `reproduction/tamarin/`：从官方模型输出提取的 SPTHY 文件和真实 Tamarin 回放结果。
- `PROVENANCE.json`：来源、提交、tree、许可和本地导入信息。
- `../benchmarks/sylph_tr_legacy/`：原 Sylph-TR 四层 benchmark 的完整归档，仍可独立运行。

## 一键重算

```powershell
python tools/crypformbench/reproduce.py all
python tools/crypformbench/reproduce.py extract-tamarin
```

评分重算只依赖 Python 标准库，不安装上游 `code/requirements.txt`。官方快照中的生成器、七个验证器 adapter 和聚合器含占位实现，因此本项目不会调用它们来宣称端到端复现。

## 评测隔离

`benchmark/upstream/`、`benchmarks/sylph_tr_legacy/` 以及先前下载的 `knowledge_base/sources/crypformbench/` 都是评测保留集，不进入默认 RAG 建库来源。这样可以避免模型检索到题目、参考答案或官方模型输出后产生 benchmark 泄漏。
