# 六模块检索：去除 JSON 格式词的可选排序投影

查询投影 1.7 解决了 A 路重复对象详情导致的预算遗漏，但旧词法排序仍把整个查询 JSON 当成普通字符串。这样 `status`、`source_unspecified`、`object_ids`、事实 ID 和对象 ID 都会成为检索词。它们是交接格式或局部身份，不是密码协议知识。这个问题影响实际排序输入，即使 `omitted_fact_ids` 与 `omitted_relation_ids` 均为空也不会自动消失。

新增可选 `query_analysis_revision="1.1"`。它要求六模块查询投影 1.7，解析同一份查询文本，仅把事实类型、明确的文本字段值、关系类型、六模块摘要和去重后的派生问题交给词法分析。对象/事实 ID、未知原因、字段状态、来源标记和通道名称不进入排序词。它不改变六模块交接、原始查询文本、来源覆盖或知识适用性判断；检索卡仍须先通过宿主来源/协议族隔离。查询、排序记录和 A/B/C 比较分别绑定分析版本，旧版本 1.0 继续按原算法重放。这个清洗只改善词法输入卫生，不是 λ-DSL 的结构匹配或密码语义判定。

[离线预览 v13](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v13.json)使用 v12 待审 RFC 候选、同一开发知识目录、同一 A/B/C 查询文本及 24,000 字符预算，并绑定[投影 1.7 的 v12 预览](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v12.json)哈希。两案三路均无遗漏事实或关系。DPoP 的 B/C 入选卡片集合不变，但顺序从“状态资源、JWS 公钥信任”变为“JWS 公钥信任、状态资源”；TOTP 和 DPoP A 的入选顺序不变。对整体查询单独做词法分析时，TOTP 的主词出现次数从 1,582 降至 367，DPoP 从 2,293 降至 575；这是格式噪声减少的检查，不是检索相关性或生成质量指标。

复现命令：

```powershell
python tools/evaluation/run_rfc_rag_abc_preview.py --candidate-revision v12 --query-revision 1.7 --query-analysis-revision 1.1
```

正式 A/B/C 请求规格也可显式写入 `layer1_query_revision="1.7"` 和 `query_analysis_revision="1.1"`，三路必须一致。默认分析版本仍为 1.0；若未先建立可独立审核的正确第一层输入和知识发布，本预览仍为零模型/零证明器调用，不能据此启用新默认或声称 RAG 收益。
