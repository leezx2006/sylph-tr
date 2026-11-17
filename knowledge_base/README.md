# Sylph-TR Tamarin RAG 知识库

`active/` 是面向 LLM 生成、补全、纠错、转换和解释 Tamarin/SPTHY 的生产检索库。数据构建沿用 CrypFormBench（arXiv:2606.25561v1）的核心原则：项目级采集、规范化去重、结构化切块、任务能力分类、属性分类、验证证据分层和少样本多样性检索。

## 当前规模

- 1,691 个内容去重后的模型，25,601 个结构块。
- 167,534 条 `规则→事实→规则`、`规则→action→lemma` 依赖边。
- 15 个登记来源族；新增真实协议覆盖包括 SecureDrop、Olvid、iMessage PQ3、AKMA+、V2X、BPMN、OpenID4VCI、TamRL 和 Tamgram。
- 1,237 个模型允许进入默认生成上下文；T3/T4 必须显式开启。
- 活动知识库约 665 MiB；已清理约 10.225 GiB 的下载缓存、通用语料、PDF 缓存和超大证明导出。

## 信任层级

- `T1_analyzed_reference`：430 个，带上游 Tamarin 分析证据。
- `T2_trusted_unreproduced`：834 个，来自官方或论文工件，但尚未在本机复现。
- `T3_teaching_or_unverified`：212 个，教学或实验生成数据；默认生成检索不可见。
- `T4_negative_or_invalid`：215 个，攻击、失败修复、含反例或无效样本；仅用于纠错和攻击分析。

`static_status` 只是结构 lint，不等于 Tamarin 解析或证明结果。`local_tamarin_level`、`upstream_evidence_level` 和静态检查分别存储，避免把来源声誉误当成本地验证。

## 分类维度

模型目录按以下顺序做硬过滤与重排：

1. 验证证据和 T1–T4 信任层；
2. generation/completion/correction/transformation/interpretation 任务能力；
3. 完整 theory、include 片段和负例等产物类型；
4. A–K 安全属性族及具体 lemma 形状；
5. 攻击者、泄露能力和泄露时机；
6. 密码原语、协议原型、角色和拓扑；
7. 规则、事实、action 与 lemma 依赖；
8. attack/fixed/failed-fix/heuristic 等变体组；
9. 复杂度、来源、许可证和上下文成本。

普通生成查询对同一变体组最多返回一个模型；correction 查询可返回同组最多三个互补变体，以便同时看到漏洞、失败修复和正确修复。

## 主要产物

- `active/tamarin_rag.sqlite3`：SQLite FTS5/BM25 结构块索引。
- `active/chunks.jsonl`：可审计的块级导出。
- `active/model_catalog.sqlite3`：模型级硬过滤和 FTS 目录。
- `active/models.jsonl`：每个去重模型的完整分类记录。
- `active/dependency_edges.jsonl`：模型依赖图。
- `active/manifest.json`、`active/model_catalog_summary.json`：构建与覆盖统计。
- `active/taxonomy.json`、`active/model_taxonomy.json`：分类与检索策略。
- `security_property_templates/`：经过正反例配对验证的安全性质模板、fixture 和独立检索索引。
- `hybrid_retrieval/`：五路混合检索向量索引、消融评测和真实后端冒烟证据。
- `source_registry.json`：来源、版本/校验值、许可证和清洗记录。
- `SOURCE_AUDIT_2026-08-10.md`：本轮全网搜索与收录/拒绝审计。

## 构建与查询

```bash
python tools/rag/build_paper_aligned_tamarin_kb.py
python tools/rag/build_tamarin_model_catalog.py --jobs 4
python tools/rag/build_security_property_templates.py
```

```bash
python tools/rag/query_tamarin_model_catalog.py \
  "mutual authentication with Diffie-Hellman under eCK" \
  --capability generation --property-family A --property-family C \
  --attacker eck --crypto diffie_hellman \
  --protocol authenticated_key_exchange --top-k 5
```

负例默认关闭。只有纠错/攻击分析才使用 `--include-negative`，并应同时请求 `correction` 能力。

## 规模策略

目前 1,691 模型 / 25,601 块位于推荐的 1,000–3,000 模型、15,000–40,000 结构块区间。下一轮不建议按容量盲目扩张；只应针对评测暴露的属性或协议空白补充，并继续要求许可证、版本、验证证据和负例隔离。

Windows 宿主机未直接安装 `tamarin-prover`，协议模型目录中的 `local_tamarin_level` 因此仍按逐模型证据记录，不能把上游分析证据冒充本地复现结果。安全性质模板库则已通过本机 VirtualBox Linux VM 中的真实 Tamarin 1.12.0 完成 20 个正反 fixture 验证；两类证据相互独立，不作混用。

## 全量向量库（2026-08-11）

`vector_store/` 包含 27,302 个真实神经向量，完整覆盖 25,601 个代码块、1,691 个模型和 10 个已验证安全性质模板。生产后端使用精确 FAISS 余弦检索，并按文档类型、安全性质族、任务能力和信任等级过滤；详情见 `vector_store/README.md`。混合检索现在共六路，详见 `hybrid_retrieval/README.md`。
