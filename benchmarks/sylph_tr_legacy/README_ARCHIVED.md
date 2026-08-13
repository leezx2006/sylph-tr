# Sylph-TR 原 Benchmark 归档

这是切换到 CrypFormBench 前的 Sylph-TR 自建四层 benchmark。它从原路径 `benchmark/` 完整迁移到 `benchmarks/sylph_tr_legacy/`，没有删除案例。

- 参考案例：7 个
- 漏洞变体：6 个
- 归档文件：72 个
- 内容摘要：`256c546d7797defdc90de0bd57b4eeaf735f6997f59f562afb8473d12d947a6c`

仍可运行：

```powershell
sylph-tr benchmark validate benchmarks/sylph_tr_legacy/cases
sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases --include-variants
```

该目录属于评测保留集，默认不得进入 RAG 检索语料。

