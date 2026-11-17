# Sylph-TR Paper A Core

这是从 `D:\sylph-tr` 抽取的论文 A 独立开发副本，研究 jointly generated
protocol model/property 的 correlated semantic drift，以及 candidate-independent
requirement certification。

## 范围

- `src/sylph_tr/adequacy/`：contract、certificate、gate、mutation、annotation、实验设计和结果分析；
- `src/sylph_tr/generation/`：论文 A 所需的 Typed Protocol DSL 校验和确定性 Tamarin 编译；
- `src/sylph_tr/rag/`：历史 raw `.spthy` 审计所需的结构分类器；
- `tests/`：semantic adequacy 和 natural retrospective audit；
- `tools/research/`：开发实验、分析、annotation 和 artifact 核验工具；
- `benchmarks/semantic-drift/`、`artifacts/research/`：历史开发快照；
- `extraction-baseline-manifest.json`：抽取时源文件与副本文件的 SHA-256 绑定。

历史 artifacts 只作为 development/retrospective evidence，不能视为当前代码的
confirmatory 结果。后续重放应创建新版本，不覆盖旧快照。

## 运行测试

```powershell
$env:PYTHONPATH='src'
python -m unittest -v tests.test_semantic_adequacy tests.test_natural_drift_audit
```

## 开发顺序

1. fail-closed contract、annotation 和 evidence envelope；
2. 限定 `E(A)` 的不可区分性定理与可复现 witness；
3. 显式 `C_R=(T+,T-,B,X)`；
4. 完整四格 mutation runner；
5. requirement-level 统计与冻结 confirmatory 实验。
