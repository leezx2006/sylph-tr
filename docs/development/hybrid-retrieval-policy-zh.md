# Hybrid 检索通道与上下文限制

全库 `HybridTamarinRetriever` 与默认生成流程的公开知识检索是不同入口。本页说明全库检索的行为；生成流程仍须先经过任务来源和隐藏评测隔离，再将建议送给模型。检索分数和图路径都不授予需求修改、证明或严格接受资格。

`channel_mode` 在调用引擎前确定通道，也控制模板查询扩展的来源：

| 模式 | 实际调用 |
| --- | --- |
| `hybrid` | 模型优先、性质模板 BM25、语义向量、神经向量、结构块 BM25、模型目录 BM25、义务 BM25 |
| `bm25_only` | 性质模板、结构块、模型目录、义务的 BM25；不初始化或调用向量及神经引擎 |
| `vector_only` | 语义向量、神经向量 |
| `chunk_only` | `hybrid` 中除模型优先外的通道 |

`model_first_enabled=false` 另行关闭模型优先通道。`enabled_channels` 和 `channels` 分别记录实际开启通道与各通道返回的原始候选数；未开启的通道计数为零。模板查询扩展只使用开启通道的合规命中。图扩展是独立设置，做严格 BM25 消融时还应显式设置 `graph_enabled=false`，命令行对应 `--no-graph`。

`POST /api/rag/retrieve` 接受同一组检索控制，先验证再调用底层引擎：

| JSON 字段 | 缺省值 | 接受范围 |
| --- | --- | --- |
| channel_mode | hybrid | hybrid、bm25_only、vector_only、chunk_only |
| context_token_budget | 6000 | 整数 0 至 120000；0 表示最终不返回上下文 |
| max_chunks_per_model | 2 | 整数 0 至 30；0 排除模型代码块，性质模板仍可保留 |
| model_first_enabled | true | JSON 布尔值 |

省略字段使用上述缺省值；显式 null、字符串数字、浮点数、布尔值代替整数、非法模式或超界数值返回 HTTP 400，且不触发检索。已有 `graph_enabled`、`graph_rerank` 开关保留。HTTP 请求的预算与每模型限制作用于图扩展后的最终结果。

例如以下 JSON 通过稀疏通道检索，禁止模型优先，并关闭独立图扩展。接口仍使用本地控制台原有鉴权与请求头要求：

```json
{
  "query": "signature authentication",
  "channel_mode": "bm25_only",
  "context_token_budget": 500,
  "max_chunks_per_model": 1,
  "model_first_enabled": false,
  "graph_enabled": false
}
```

向量和神经资源按需加载；请求缺失的通道会明确报错。`stats()` 的 `available` 表示索引文件存在，`loaded` 表示神经资源已经初始化；文件存在不等于编码器可以运行。BM25 检索仍需要分发的 SQLite、来源治理、模型和图索引，以及派生的性质模板索引。派生索引没有纳入 Git 是分发策略，不能据此判断克隆缺失。

在仓库根目录，安装项目后运行以下离线命令即可构建性质模板索引，不改写模板或分发清单：

```powershell
python tools/rag/build_property_template_index.py
python tools/rag/query_hybrid_rag.py "WireGuard authentication forward secrecy" --channel-mode bm25_only --top-k 5 --context-token-budget 500 --max-chunks-per-model 1
```

其他派生索引和可选模型的定义、来源哈希与模型固定版本见 `knowledge_base/distribution-manifest.json`。需要全库向量通道时使用 `tools/rag/build_hybrid_semantic_index.py`；神经索引使用 `tools/rag/build_full_vector_store.py`，需要额外的 `vector` 依赖和清单指定的嵌入模型。构建脚本会写入相应派生索引及其清单，应复核输入、输出哈希并保留历史分发证据。本轮回归验证不下载模型、不重建神经索引。

融合规则是每个“通道＋候选”只记录一次最佳排名贡献。同一代码块由神经模型展开和直接块检索同时命中时，不重复加分。`score` 等于公开 `fusion.channels` 贡献之和；图扩展自身的分数和原检索分数都可审计，原候选的图排序增量另记在 `graph_rerank_contribution` 和 `retrieval_score`。

图扩展与图排序先产生候选池，再统一执行最终限制：命中数、上下文估算预算、每模型块数、每来源仓库最多三块，以及块身份、规范化内容的去重。`max_total_hits=1`、零预算等小值也会遵守，不会暗中提升到最小二项或 128 单位预算。结果同时返回 `effective_max_total_hits`，其内部上限为 30。

`context_policy.estimated_context_tokens` 为最终返回的各 `hit.text` 的拉丁词和中文相邻双字计数之和；每项同时带 `estimated_tokens`。这是一致的确定性成本估算，不是模型提供器 tokenizer 的计费值，也不包含提示词外壳或其他上下文。最终图路径、文档列表、扩展数及 `graph_context_hash` 都在限制执行后重新生成，因此不会包含已经被拒绝的图命中。

公开子集词法分析器升级到 `sylph-tr.crypto-lexical-analyzer/1.1`：中文术语采用受控英文对齐；私钥与公钥、签名与验签、MAC 与哈希、普通与可恢复消息签名保留区别。该对齐仅提供相关度信号，不代表原语或等式理论兼容。`knowledge` 只投影已声明的语义字段与公开假设，来源哈希、审计、证明标签和私有字段不影响排序。历史 `overlap` 分词和证据语义保留。

离线回归包括真实分发 SQLite、治理和图检索，以及固定引擎响应和资源失败桩；不含真实 LLM 或 Tamarin 端到端验证：

```powershell
python -m pytest tests/unit/test_rag_channel_budget_regressions.py tests/unit/test_crypto_lexical_analyzer.py tests/unit/test_unified_retrieval_ranking.py -q
```
