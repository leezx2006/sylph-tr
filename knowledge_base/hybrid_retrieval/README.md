# Tamarin 混合检索

这是 `POST /api/rag/retrieve` 的全库诊断检索层。兼容工作流仍可使用它；当前 canonical 生成流程使用宿主授权的公开子集，须先执行来源隔离和适用条件检查。全库命中及历史成绩不能作为 canonical 实际入模证据。新窗口编码、部署和评测边界见 [RAG 改进合同](../../docs/development/rag-upgrade-20261017.md)。

## 七路检索

1. 模型级 FTS 候选、结构/语义重排与块选择；
2. 已验证安全性质模板 FTS5/BM25；
3. 可复现的双语安全概念向量；
4. 全库神经向量检索（34,093 个父文档；窗口及共享向量数量以当前部署 manifest 为准，FAISS 精确余弦）；
5. 31,425 个结构化代码块 FTS5/BM25；
6. 2,658 个模型的可信目录 FTS5/BM25；
7. obligation-aware BM25。

七路结果使用加权 Reciprocal Rank Fusion 合并。全库候选按 `verified_pair` 性质模板及既有来源治理过滤；这一资格不替代 canonical 的宿主公开目录策略。每条结果保留来源、SHA-256、验证状态、通道排名和融合贡献。

原始查询分别驱动神经、模型和义务通道；最多两个性质假设只补充稀疏召回。同一引擎的相关查询不会对同一候选重复投票。确定性的概念向量仍提供安全术语和中英文别名证据，性质路由单独保留可审计提示。

## 构建与验证

```bash
python tools/rag/build_security_property_templates.py
python tools/rag/build_hybrid_semantic_index.py
python tools/rag/build_windowed_vector_store.py --output .local/rag-next/vector --model-cache knowledge_base/vector_store/model_cache
python tools/rag/validate_vector_store.py --root .local/rag-next/vector
python tools/rag/build_public_rag_snapshot.py --output .local/rag-next/public
python tools/rag/evaluate_hybrid_retrieval.py --output-dir .local/rag-next/property-routing
```

- `semantic_vectors.sqlite3`：双语安全概念向量索引；
- `../vector_store/`：冻结历史清单及模型缓存；当前向量位置由部署配置选择；
- `evaluation_cases.json`：固定的性质路由开发/回归用例；
- `evaluation_report.json`：历史性质路由开发结果；新结果写入独立输出目录；
- `live_backend_smoke.json`：历史 VM/LLM/Tamarin 工作流证据，不是本轮严格有／无 RAG 对照。

固定用例是开发回归集，不是独立盲测，因此其结果不能冒充未知任务上的代码生成正确率。
