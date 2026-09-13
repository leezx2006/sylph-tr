# Tamarin 混合检索

这是 Sylph-TR 生成后端实际使用的检索层。`POST /api/rag/retrieve`、普通生成请求和 LangGraph 生成工作流均调用 `hybrid-tamarin-rag-v3-model-first`。

## 七路检索

1. 模型级 FTS 候选、结构/语义重排与块选择；
2. 已验证安全性质模板 FTS5/BM25；
3. 可复现的双语安全概念向量；
4. 全库神经向量检索（34,093 条，FAISS 精确余弦）；
5. 31,425 个结构化代码块 FTS5/BM25；
6. 2,658 个模型的可信目录 FTS5/BM25；
7. obligation-aware BM25。

七路结果使用加权 Reciprocal Rank Fusion 合并。默认只允许 `verified_pair` 性质模板和允许生成的可信 T1/T2 数据进入生成上下文。每条结果保留来源、SHA-256、验证状态、通道排名和融合贡献。

神经向量查询先用安全性质分类结果做查询扩展，再分别过滤模板、模型和代码块。确定性的概念向量仍作为互补通道，用于约束安全术语和中英文别名，避免让神经模型单独决定性质路由。

## 构建与验证

```bash
python tools/rag/build_security_property_templates.py
python tools/rag/build_hybrid_semantic_index.py
python tools/rag/build_full_vector_store.py
python tools/rag/evaluate_hybrid_retrieval.py
python tools/rag/run_live_hybrid_backend_smoke.py
```

- `semantic_vectors.sqlite3`：双语安全概念向量索引；
- `../vector_store/`：全量神经向量库及模型缓存；
- `evaluation_cases.json`：固定的性质路由开发/回归用例；
- `evaluation_report.json`：BM25 单路与完整混合检索的消融结果；
- `live_backend_smoke.json`：真实 VM 后端、LLM 和 Tamarin 端到端证据。

固定用例是开发回归集，不是独立盲测，因此其结果不能冒充未知任务上的代码生成正确率。
